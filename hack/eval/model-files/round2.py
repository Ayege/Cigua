#!/usr/bin/env python3
"""The second round of the fresh-file test: safe files only (ROUND-2.md; stdlib and curl only).

    python3 -I round2.py known RUN... > seen-templates.sha256   # the chat templates of earlier runs, and of the scanner's tests
    python3 -I round2.py fetch OUT seen-templates.sha256 USED...  # USED: lists of repositories, or the tables of earlier runs
    python3 -I round2.py tables SAFE.tsv SEEN...                # after score.py OUT SAFE.tsv; SEEN: files with SHA-256 values

fetch takes pickles and other model files of the models after the first
FIRST_RANK by downloads, and chat templates whose text was not seen before.
Nothing is loaded. OUT has the layout of fetch.py's, so score.py reads it.
"""

from __future__ import annotations

import ast
import collections
import concurrent.futures
import csv
import hashlib
import json
import os
import re
import struct
import sys
from collections.abc import Callable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import tables  # noqa: E402

FIRST_RANK = 8_000     # the models the first round was taken from
PAGES = 40             # of 1,000 models each
GGUF_PAGES = 5
FORMATS = (".onnx", ".h5", ".keras", ".pb", ".tflite")
QUOTAS = {"pickle": 700, "format": 100, "template": 200, "gguf": 150}
TEMPLATES = ("template", "lookup", "gguf")  # the groups whose files are read for a chat template; round4.py makes "lookup"
HEAD = 10_000_000      # bytes of a GGUF file that are fetched: its metadata comes first
AFTER = 1 << 20        # bytes kept after the metadata, as a real file has tensors there
TESTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), *[os.pardir] * 3, "plugins", "pickle-scanner", "test_scanner.py")
SCALARS = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}


def gguf_templates(data: bytes) -> tuple[list[str], int]:
    """The chat templates of a GGUF file, and where its metadata ends. ValueError when the metadata is not whole."""
    if data[:4] != b"GGUF" or len(data) < 24:
        raise ValueError("not a GGUF file")
    order = "<" if struct.unpack_from("<I", data, 4)[0] < 1 << 16 else ">"

    def number(fmt: str, pos: int) -> int:
        try:
            return struct.unpack_from(order + fmt, data, pos)[0]
        except struct.error:
            raise ValueError("cut") from None

    def skip(kind: int, pos: int) -> int:
        if kind == 8:
            return pos + 8 + number("Q", pos)
        if kind == 9:
            inner, n, pos = number("I", pos), number("Q", pos + 4), pos + 12
            if inner in SCALARS:
                return pos + n * SCALARS[inner]
            for _ in range(n):
                pos = skip(inner, pos)
            return pos
        if kind not in SCALARS:
            raise ValueError("unknown type")
        return pos + SCALARS[kind]

    out, pos = [], 24
    for _ in range(number("Q", 16)):
        start, pos = pos + 8, skip(8, pos)
        key, kind = data[start:pos], number("I", pos)
        start, pos = pos + 4, skip(kind, pos + 4)
        if pos > len(data):
            raise ValueError("cut")
        if b"chat_template" in key and kind == 8:
            out.append(data[start + 8:pos].decode("utf-8", "replace"))
    return out, pos


def config_templates(data: bytes) -> list[str]:
    """The chat templates of a tokenizer_config.json."""
    try:
        found = json.loads(data).get("chat_template")
    except (ValueError, AttributeError):
        return []
    if isinstance(found, list):
        found = {str(n): t.get("template") for n, t in enumerate(found) if isinstance(t, dict)}
    found = found.values() if isinstance(found, dict) else [found]
    return [t for t in found if isinstance(t, str)]


def templates(name: str, data: bytes) -> list[str]:
    low = name.lower()
    if low.endswith(".jinja"):
        return [data.decode("utf-8", "replace")]
    if low.endswith(".gguf"):
        return gguf_templates(data)[0]
    return config_templates(data) if low.endswith(".json") else []


def digest(text: str) -> str:
    """One value for a template whatever the space around it: a file ends with a newline where a GGUF key does not."""
    return hashlib.sha256(text.strip().encode("utf-8", "replace")).hexdigest()


def known(runs: list[str]) -> None:
    seen = set()
    with open(TESTS, encoding="utf-8") as f:  # every text in the tests that has a block
        seen |= {digest(n.value) for n in ast.walk(ast.parse(f.read()))
                 if isinstance(n, ast.Constant) and isinstance(n.value, str) and "{" in n.value}
    for run in runs:
        for d, _, files in os.walk(run):
            for f in files:
                if f.lower().endswith((".jinja", ".gguf", ".json")):
                    with open(os.path.join(d, f), "rb") as h:
                        try:
                            seen |= {digest(t) for t in templates(f, h.read())}
                        except ValueError:
                            print("not read:", os.path.join(d, f), file=sys.stderr)
    print(*sorted(seen), sep="\n")


def repositories(paths: list[str]) -> set[str]:
    """The repositories of earlier runs: the column "source" of a table, or else the first column."""
    out = set()
    for p in paths:
        with open(p, encoding="utf-8") as f:
            rows = [line.rstrip("\n").split("\t") for line in f]
        at = rows[0].index("source") if "source" in rows[0] else 0
        out |= {r[at].removeprefix("model/") for r in rows}
    return out


def picks(models, used: set[str], rank: int = 0) -> list[tuple[str, str, str, str]]:
    """(kind, repository, revision, path) of the files to try, in order of downloads."""
    out = []
    for n, m in enumerate(models):
        if m["id"] in used or m.get("gated"):
            continue
        files = sorted(s["rfilename"] for s in m.get("siblings") or [])
        take = [("template", f) for f in files if os.path.basename(f) == "chat_template.jinja"][:1]
        take = take or [("template", f) for f in files if os.path.basename(f) == "tokenizer_config.json"][:1]
        if n >= rank:
            take += [("pickle", f) for f in files if f.lower().endswith(fetch.PICKLES)][:fetch.PER_MODEL]
            take += [("format", f) for f in files if f.lower().endswith(FORMATS)][:1]
        out += [(kind, m["id"], m.get("sha") or "main", f) for kind, f in take]
    return out


def gguf_picks(models, used: set[str]) -> list[tuple[str, str, str, str]]:
    """(kind, repository, revision, path) of the first GGUF file by name of each model, in order of downloads."""
    return [("gguf", m["id"], m.get("sha") or "main", f) for m in models if m["id"] not in used and not m.get("gated")
            for f in sorted(s["rfilename"] for s in m.get("siblings") or [] if s["rfilename"].lower().endswith(".gguf"))[:1]]


def collect(store: fetch.Store, jobs: list, seen: set[str], quotas: dict[str, int],
            have: collections.Counter | None = None, classify: Callable[[str, str, bytes], str] | None = None,
            families: dict[str, tuple[str, ...]] | None = None, args_max: int = fetch.TRAINING_ARGS,
            ready: Callable[[], None] | None = None) -> None:
    """Keeps files of jobs in their order until each kind has its quota. A template counts once, whatever holds it.
    have: the files of each kind already kept, and of them "args" training_args.bin, for a run that goes on.
    classify(kind of the job, path, bytes) gives the kind a file counts as, read from its bytes; a file of a kind
    that has no quota is left out. families: the kinds that a job of one kind can turn into, so that a job is fetched
    while any of them has room (round4.py); by default a job is of the kind it was listed as.
    ready is called before each request, and stops the run by raising (round6.py: the space free on the disk)."""
    have = collections.Counter() if have is None else have
    families = families or {}
    room = lambda k: any(have[f] < quotas.get(f, 0) for f in families.get(k, (k,)))  # noqa: E731

    def get(job):
        kind, repo, sha, path = job
        if ready:
            ready()
        limit = ["-r", f"0-{HEAD - 1}"] if kind == "gguf" else ["--max-filesize", str(fetch.MAX_FILE)]
        return job, *fetch.request(fetch.address(repo, sha, path), *limit, timeout=120)

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        at = 0
        while at < len(jobs) and any(have[k] < q for k, q in quotas.items()):
            args = lambda j: os.path.basename(j[3]) == "training_args.bin"  # noqa: E731
            batch = [j for j in jobs[at:at + 64] if room(j[0]) and not (args(j) and have["args"] >= args_max)]
            at += 64
            for job, code, data in pool.map(get, batch):
                kind, repo, sha, path = job
                if not data:
                    store.skip(repo, path, "too large" if code == fetch.TOO_LARGE else f"curl exit {code}" if code else "empty")
                    continue
                if args(job) and have["args"] >= args_max:
                    continue
                texts: set[str] = set()
                if kind in TEMPLATES:
                    try:
                        if kind == "gguf":
                            data = data[:gguf_templates(data)[1] + AFTER]
                        texts = {digest(t) for t in templates(path, data)}
                    except ValueError as e:
                        store.skip(repo, path, f"GGUF metadata: {e}")
                        continue
                    if not texts - seen:
                        store.skip(repo, path, "template seen before" if texts else "no template")
                        continue
                kind = classify(kind, path, data) if classify else kind
                if kind not in quotas:
                    store.skip(repo, path, f"counts as {kind}, which is not wanted here")
                    continue
                if have[kind] >= quotas[kind]:
                    continue
                seen |= texts
                have[kind] += 1
                have["args"] += args(job)
                store.keep(kind, repo, sha, path, data)


def safe(out: str, seen_file: str, used_files: list[str]) -> None:
    used = repositories(used_files)
    with open(seen_file, encoding="utf-8") as f:
        seen = set(f.read().split())
    jobs = picks(fetch.listing(PAGES), used, FIRST_RANK)
    gguf = gguf_picks(fetch.listing(GGUF_PAGES, "&filter=gguf"), used)
    store = fetch.Store(out)
    with open(os.path.join(out, "candidates.tsv"), "w", encoding="utf-8") as f:
        print("kind", "repository", "revision", "path", sep="\t", file=f)
        for j in jobs + gguf:
            print(*j[:3], fetch.plain(j[3]), sep="\t", file=f)
    collect(store, jobs, seen, {k: q for k, q in QUOTAS.items() if k != "gguf"})
    collect(store, gguf, seen, {"gguf": QUOTAS["gguf"]})
    store.close()


def counted(rows: list[tables.Row], seen_files: list[str]) -> list[tables.Row]:
    """The rows that count: no SHA-256 value of seen_files, and each content once."""
    seen: set[str] = set()
    for p in seen_files:
        with open(p, encoding="utf-8") as f:
            seen |= set(re.findall(r"\b[0-9a-f]{64}\b", f.read()))
    once: dict[str, tables.Row] = {}
    for r in rows:
        if r["sha256"] not in seen:
            once.setdefault(r["sha256"], r)
    return list(once.values())


def report(safe_file: str, seen_files: list[str]) -> None:
    every = tables.read(safe_file)
    tools, rows = [c for c in every[0] if c not in tables.FIELDS], counted(every, seen_files)
    print(f"files left out, used before or the same content again: {len(every) - len(rows)} of {len(every)}")
    name = lambda r: f"{r['source']} {r['path']}"  # noqa: E731
    tables.by(rows, "HEADLINE. Safe files", name, tools, "flagged")
    tables.by([r for r in rows if r["pickle"] == "yes"], "Those that hold a pickle", name, tools)
    tables.by([r for r in rows if r["group"] in TEMPLATES], "Those that hold a chat template", name, tools)
    for g in dict.fromkeys(r["group"] for r in rows):
        tables.by([r for r in rows if r["group"] == g], f"Files taken as {g}", name, tools)


def main() -> int:
    args = sys.argv[1:]
    if args[:1] == ["known"] and len(args) > 1:
        known(args[1:])
    elif args[:1] == ["fetch"] and len(args) > 3:
        safe(args[1], args[2], args[3:])
    elif args[:1] == ["tables"] and len(args) > 2:
        report(args[1], args[2:])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
