#!/usr/bin/env python3
"""Runs the scanners of PROTOCOL.md on every file fetch.py kept, each file alone in its directory.

    python3 -I score.py FILES OUT.tsv --cigua BIN [--picklescan CMD] [--modelscan CMD] [--jobs N]

A tool flags a file when its command exits 1 (cigua: the default gate fails).
Any other exit code but 0 is an error, kept apart. picklescan also flags a
file when it prints a dangerous import; a file it could not read is an error,
and one it does not look at is "not supported", as for modelscan.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import os
import re
import shlex
import subprocess
import sys


def verdict(tool: str, cmd: list[str], d: str) -> str:
    try:
        r = subprocess.run([*cmd, d], capture_output=True, text=True, errors="replace", timeout=300, check=False, cwd=os.sep)
    except subprocess.TimeoutExpired:
        return "error"
    text = r.stdout + r.stderr
    if tool == "picklescan":
        if r.returncode == 1 or re.search(r"dangerous import '", text):
            return "flagged"
        if r.returncode != 0 or re.search(r"(?i)\berror\b.*(parsing|reading)", text):
            return "error"
        return "not supported" if re.search(r"Scanned files: 0\b", text) else "clean"
    if tool == "modelscan":
        if r.returncode == 1 or re.search(r"Total Issues: [1-9]", text):
            return "flagged"
        return {0: "clean", 3: "not supported"}.get(r.returncode, "error")
    return {0: "clean", 1: "flagged"}.get(r.returncode, "error")


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("files")
    ap.add_argument("out")
    ap.add_argument("--cigua", required=True)
    ap.add_argument("--picklescan")
    ap.add_argument("--modelscan")
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    tools = {"cigua": [a.cigua, "scan"]}
    if a.picklescan:
        tools["picklescan"] = [*shlex.split(a.picklescan), "-p"]
    if a.modelscan:
        tools["modelscan"] = [*shlex.split(a.modelscan), "-p"]
    with open(os.path.join(a.files, "manifest.tsv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    jobs = [(t, i) for t in tools for i in range(len(rows))]
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        got = pool.map(lambda j: (j, verdict(j[0], tools[j[0]], os.path.join(a.files, rows[j[1]]["group"], rows[j[1]]["dir"]))), jobs)
        for (t, i), v in got:
            rows[i][t] = v
    with open(a.out, "w", encoding="utf-8") as f:
        print(*rows[0], sep="\t", file=f)
        for r in rows:
            print(*r.values(), sep="\t", file=f)
    for g in dict.fromkeys(r["group"] for r in rows):
        group = [r for r in rows if r["group"] == g]
        print(g, len(group), "files,", len({r["source"] for r in group}), "sources")
        for t in tools:
            print("  ", t, dict(collections.Counter(r[t] for r in group)),
                  "sources with a flagged file:", len({r["source"] for r in group if r[t] == "flagged"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
