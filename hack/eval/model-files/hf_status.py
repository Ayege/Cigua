#!/usr/bin/env python3
"""Adds Hugging Face's own verdict to a table that score.py wrote (ROUND-2.md; stdlib and curl only).

    python3 -I hf_status.py add TABLE.tsv [FILES] > TABLE-hf.tsv   # adds the columns hf and hf-any
    python3 -I hf_status.py same TABLE-hf.tsv > TABLE-same.tsv     # only the rows the Hub gave a verdict on

For the current revision of a public repository, the Hub lists the files in
which its scanners found an issue, each with a level. A file is flagged by
Hugging Face (column hf) when it is listed with the level "unsafe"; another
level is written as its name. In hf-any a file listed at any level is flagged.

The verdict is about the scored file only when the file of the current revision
has the same contents: the same git blob as at the revision the table names,
or, for a file taken from an archive, the same SHA-256 (a file kept in large
file storage) or the same git blob as the bytes in FILES (any other). A file in
FILES is only hashed, never loaded. Rows without a verdict say why: changed,
not scanned, gone, or not read (the Hub did not list the files of a revision).
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402

API = "https://huggingface.co/api"
PACE = 0.7            # seconds between requests: the Hub limits what one address may ask
TRIES = 5
UNSAFE = "unsafe"
NO_VERDICT = ("changed", "not scanned", "gone", "not read")
COMMIT = re.compile(r"[0-9a-f]{40}")

Row = dict[str, str]
Entry = dict[str, object]


def call(url: str, *args: str) -> tuple[int, bytes]:
    """The HTTP status and body. A run stops when the Hub does not answer: a verdict is never guessed."""
    for attempt in range(TRIES):
        time.sleep(PACE)
        done = subprocess.run(["curl", "-sL", "--max-time", "60", "-A", fetch.AGENT, "-w", "\n%{http_code}",
                               *args, url], capture_output=True, check=False)
        body, _, code = done.stdout.rpartition(b"\n")
        status = int(code) if code.isdigit() else 0
        if done.returncode == 0 and status != 429 and 200 <= status < 500:
            return status, body
        time.sleep(30 * (attempt + 1))
    raise SystemExit(f"no answer from {url}")


def repository(source: str) -> str:
    """The Hub's address of a table's source: model/X and dataset/X, or X for a model."""
    kind, _, rest = source.partition("/")
    if kind == "dataset":
        return f"datasets/{rest}"
    return f"models/{rest if kind == 'model' else source}"


def files(repo: str, revision: str, paths: list[str]) -> dict[str, Entry] | None:
    """The entries of paths at a revision (a path that is not there has none), or None when they cannot be read."""
    form = [a for p in paths for a in ("--data-urlencode", f"paths={p}")]
    status, body = call(f"{API}/{repo}/paths-info/{revision}", "-X", "POST", *form)
    if status != 200:
        return None
    return {e["path"]: e for e in json.loads(body) if e.get("type") == "file"}


def blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def kept(files_dir: str, row: Row) -> bytes | None:
    """The bytes fetch.py kept for a row: the one file of its directory."""
    d = os.path.join(files_dir, row["group"], row["dir"])
    names = os.listdir(d) if os.path.isdir(d) else []
    if len(names) != 1:
        return None
    with open(os.path.join(d, names[0]), "rb") as f:
        return f.read()


def same(row: Row, now: Entry | None, then: Entry | None, data: bytes | None) -> bool:
    """Whether the file of the current revision holds what the table scored."""
    if now is None:
        return False
    if COMMIT.fullmatch(row["revision"]):
        return then is not None and now.get("oid") is not None and now.get("oid") == then.get("oid")
    lfs = now.get("lfs")
    if isinstance(lfs, dict):
        return lfs.get("oid") == row["sha256"]
    return data is not None and now.get("oid") == blob(data)


def verdict(row: Row, info: dict | None, now: Entry | None, then: Entry | None, data: bytes | None) -> tuple[str, str]:
    """The columns hf and hf-any of one row."""
    if info is None:
        return "gone", "gone"
    status = info.get("securityRepoStatus") or {}
    if not status.get("scansDone"):
        return "not scanned", "not scanned"
    if not same(row, now, then, data):
        return "changed", "changed"
    levels = {f.get("path"): f.get("level") for f in status.get("filesWithIssues") or []}
    if row["path"] not in levels:
        return "clean", "clean"
    level = str(levels[row["path"]])
    return ("flagged" if level == UNSAFE else level), "flagged"


def add(table: str, files_dir: str | None) -> None:
    with open(table, encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    sources: dict[str, list[Row]] = {}
    for r in rows:
        sources.setdefault(r["source"], []).append(r)
    answers: dict[int, tuple[str, str]] = {}
    for n, (source, group) in enumerate(sources.items(), 1):
        repo = repository(source)
        status, body = call(f"{API}/{repo}?securityStatus=true")
        info = json.loads(body) if status == 200 else None
        now: dict[str, Entry] = {}
        then: dict[str, Entry] = {}
        unread: set[str] = set()  # revisions whose files the Hub did not list
        scanned = info is not None and (info.get("securityRepoStatus") or {}).get("scansDone")
        current = all(r["revision"] == (info or {}).get("sha") for r in group)
        if scanned and current:  # taken at the current revision: its files are the ones that were scored
            now = {r["path"]: {"oid": "current"} for r in group}
        elif scanned:
            paths = sorted({r["path"] for r in group})
            for rev in [info["sha"], *sorted({r["revision"] for r in group if COMMIT.fullmatch(r["revision"])} - {info["sha"]})]:
                got = files(repo, rev, paths)
                if got is None:
                    unread.add(rev)
                elif rev == info["sha"]:
                    now = got
                else:
                    then.update({f"{rev} {p}": e for p, e in got.items()})
        for r in group:
            if unread and unread & {info["sha"], r["revision"]}:
                answers[id(r)] = ("not read", "not read")
                continue
            entry = now.get(r["path"])
            before = entry if r["revision"] == (info or {}).get("sha") else then.get(f"{r['revision']} {r['path']}")
            small = entry is not None and not isinstance(entry.get("lfs"), dict)
            data = kept(files_dir, r) if files_dir and small and not COMMIT.fullmatch(r["revision"]) else None
            answers[id(r)] = verdict(r, info, entry, before, data)
        print(f"{n} of {len(sources)} {source}", file=sys.stderr)
    print(*rows[0], "hf", "hf-any", sep="\t")
    for r in rows:
        print(*r.values(), *answers[id(r)], sep="\t")
    print(dict(Counter(answers[id(r)][0] for r in rows)), file=sys.stderr)


def keep_same(table: str) -> None:
    with open(table, encoding="utf-8") as f:
        lines = f.read().splitlines()
    head = lines[0].split("\t")
    column = head.index("hf")
    print(lines[0])
    for line in lines[1:]:
        if line.split("\t")[column] not in NO_VERDICT:
            print(line)


def main() -> int:
    args = sys.argv[1:]
    if args[:1] == ["add"] and len(args) in (2, 3):
        add(args[1], args[2] if len(args) == 3 else None)
    elif args[:1] == ["same"] and len(args) == 2:
        keep_same(args[1])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
