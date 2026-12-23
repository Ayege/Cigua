#!/usr/bin/env python3
"""Fetches the fresh set of PROTOCOL.md: two repositories each in Python, TypeScript and Go (stdlib and curl only).

    python3 -I fetch.py OUT                  # OUT/repos/OWNER_NAME, and OUT/repositories.tsv with every repository looked at
    python3 -I fetch.py OUT --from PICK.tsv  # the repositories PICK.tsv answers "taken", at its commits

A repository is a directory of text files that are only read: nothing in it is
run, and links in the archive are left out.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import urllib.parse

ENDINGS = {"Python": (".py",), "TypeScript": (".ts", ".tsx"), "Go": (".go",)}
RULE = "topic:llm language:{} stars:1000..5000 pushed:>2026-11-01 archived:false"
MAX_KB = 40_000     # GitHub's size of the repository
MIN_FILES = 50      # in the language
MAX_BYTES = 400 << 20


def curl(url: str, *more: str) -> bytes:
    return subprocess.run(["curl", "-sfL", "--retry", "2", "--max-time", "300", "-A", "curl", *more, url],
                          check=True, capture_output=True).stdout


def unpack(archive: str, out: str) -> int:
    """Writes the regular files of the archive below out, without the top directory, and returns their size."""
    size = 0
    with tarfile.open(archive, "r:gz") as tar:
        for m in tar:
            rel = os.path.normpath(m.name.partition("/")[2])
            if not m.isfile() or rel.startswith(("..", "/")) or rel == ".":
                continue
            size += m.size
            if size > MAX_BYTES:
                raise ValueError("too large unpacked")
            path = os.path.join(out, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(tar.extractfile(m).read())
    return size


def fetch_picked(out: str, pick: str) -> int:
    """Fetches each taken row of pick at its commit, and fails when its file count differs from the pick's."""
    os.makedirs(os.path.join(out, "repos"))
    with open(pick, encoding="utf-8") as f:
        rows = [line.rstrip("\n").split("\t") for line in f][1:]
    for lang, name, _, _, commit, count, answer in rows:
        if answer != "taken":
            continue
        tmp, to = os.path.join(out, "archive.tar.gz"), os.path.join(out, "repos", name.replace("/", "_"))
        curl(f"https://codeload.github.com/{name}/tar.gz/{commit}", "-o", tmp)
        with tarfile.open(tmp, "r:gz") as tar:
            files = sum(m.isfile() and m.name.lower().endswith(ENDINGS[lang]) for m in tar)
        if files != int(count):
            raise ValueError(f"{name}: {files} {lang} files in the archive, {count} in the pick")
        unpack(tmp, to)
        os.remove(tmp)
    return 0


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[2] == "--from":
        return fetch_picked(sys.argv[1], sys.argv[3])
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = sys.argv[1]
    os.makedirs(os.path.join(out, "repos"))
    with open(os.path.join(out, "repositories.tsv"), "w", encoding="utf-8") as log:
        print("language", "repository", "stars", "kilobytes", "commit", "files", "answer", sep="\t", file=log)
        for lang, ends in ENDINGS.items():
            query = urllib.parse.urlencode({"q": RULE.format(lang), "sort": "stars", "order": "desc", "per_page": 50})
            taken = 0
            for r in json.loads(curl("https://api.github.com/search/repositories?" + query))["items"]:
                if taken == 2:
                    break
                name, commit, files, answer = r["full_name"], "", "", "too large"
                if r["size"] < MAX_KB:
                    head = curl(f"https://github.com/{name}/info/refs?service=git-upload-pack").split(b"\n")
                    commit = next(h for h in head if b" HEAD\0" in h or h.endswith(b" HEAD")).split(b" ")[0][-40:].decode()
                    tmp, to = os.path.join(out, "archive.tar.gz"), os.path.join(out, "repos", name.replace("/", "_"))
                    curl(f"https://codeload.github.com/{name}/tar.gz/{commit}", "-o", tmp)
                    with tarfile.open(tmp, "r:gz") as tar:
                        files = sum(m.isfile() and m.name.lower().endswith(ends) for m in tar)
                    answer = "taken" if files >= MIN_FILES else "too few files"
                    if answer == "taken":
                        unpack(tmp, to)
                        taken += 1
                    os.remove(tmp)
                print(lang, name, r["stargazers_count"], r["size"], commit, files, answer, sep="\t", file=log, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
