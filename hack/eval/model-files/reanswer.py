#!/usr/bin/env python3
"""Answers again from what a scanner printed, for a table that score.py wrote (stdlib only).

    python3 -I reanswer.py TABLE.tsv TABLE.tsv.raw.jsonl TOOL... > NEW.tsv

score.py keeps the exit code and the whole output of every run next to its table. When the way an answer is read from
them was wrong (ROUND-4.md: fickling exits 1 on a crash as well as on its verdict), the answers of the named tools are made
again from the kept output, with score.py's present functions, and nothing is run again. A run that timed out has no exit
code and keeps its answer. The columns of the other tools are copied as they were.
"""

from __future__ import annotations

import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score  # noqa: E402


def reanswer(rows: list[dict[str, str]], raw: list[dict], tools: list[str]) -> int:
    """Sets rows[...][tool] from raw for each tool; returns the number of answers that changed."""
    index = {(r["group"], r["dir"]): r for r in rows}
    changed = 0
    for rec in raw:
        if rec["tool"] in tools and rec["code"] is not None:
            row = index[(rec["group"], rec["dir"])]
            now = score.ANSWER[rec["tool"]](rec["code"], rec["out"], rec["err"])
            changed += row[rec["tool"]] != now
            row[rec["tool"]] = now
    return changed


def main() -> int:
    if len(sys.argv) < 4 or any(t not in score.ANSWER for t in sys.argv[3:]):
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    with open(sys.argv[2], encoding="utf-8") as f:
        raw = [json.loads(line) for line in f]
    changed = reanswer(rows, raw, sys.argv[3:])
    print(*rows[0], sep="\t")
    for r in rows:
        print(*r.values(), sep="\t")
    print(f"{changed} answers changed", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
