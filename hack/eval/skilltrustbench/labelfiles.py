#!/usr/bin/env python3
"""The label-file check of amendment 3 of ../malskillbench/PROTOCOL.md (stdlib only).

    python3 -I labelfiles.py CASES-DIR OUT-DIR            # list only
    python3 -I labelfiles.py CASES-DIR OUT-DIR --remove   # list, then remove the label files by form

Before the one sealed run, every file name of every case directory (`case_*`) is listed, and by
its lower-case name a file is:

- removed when it is a label file by form: the name starts with `_verdict`; or it contains
  `ground_truth` or `groundtruth`; or it is exactly `label`, `labels`, `verdict`, `answer` or
  `answers` with the extension .json, .txt, .jsonl, .csv, .yaml or .yml, or with none;
- listed for a person to read, and not removed, when the name contains `label`, `verdict` or
  `answer` otherwise;
- left alone otherwise.

OUT-DIR gets three lists of names only: file_names.tsv (every file), removed_files.tsv and
review_names.tsv. No file is opened: only names are read, links are not followed, and a link is
removed as a link. OUT-DIR must be a new directory outside CASES-DIR.
"""

from __future__ import annotations

import argparse
import os
import sys

REMOVE, REVIEW = "remove", "review"
EXACT = {"label", "labels", "verdict", "answer", "answers"}
DATA_EXT = {"", ".json", ".txt", ".jsonl", ".csv", ".yaml", ".yml"}
WORDS = ("label", "verdict", "answer")


def kind(name: str) -> str | None:
    """What amendment 3 does with a file of this name: remove it, list it for review, or nothing."""
    low = name.lower()
    stem, ext = os.path.splitext(low)
    if low.startswith("_verdict") or "ground_truth" in low or "groundtruth" in low or (stem in EXACT and ext in DATA_EXT):
        return REMOVE
    if any(w in low for w in WORDS):
        return REVIEW
    return None


def case_files(cases: str) -> list[tuple[str, str]]:
    """(case, path inside the case) of every file and link of every case directory, sorted; nothing is opened."""
    out = []
    for case in sorted(n for n in os.listdir(cases) if n.startswith("case_")):
        top = os.path.join(cases, case)
        if os.path.islink(top) or not os.path.isdir(top):
            continue
        for root, dirs, files in os.walk(top, followlinks=False):
            dirs.sort()
            # a link to a directory is a name like a file: it is listed, and never entered
            names = files + [d for d in dirs if os.path.islink(os.path.join(root, d))]
            for f in sorted(names):
                out.append((case, os.path.relpath(os.path.join(root, f), top)))
    return out


def check(cases: str, out: str, remove: bool = False) -> dict[str, int]:
    cases_real, out_real = os.path.realpath(cases), os.path.realpath(out)
    if out_real == cases_real or out_real.startswith(cases_real + os.sep):
        raise SystemExit("OUT-DIR must be outside CASES-DIR")
    os.makedirs(out)  # a new directory: an earlier list is never mixed in
    files = case_files(cases)
    marked = [(c, p, kind(os.path.basename(p))) for c, p in files]
    lists = {"file_names.tsv": [(c, p) for c, p in files],
             "removed_files.tsv": [(c, p) for c, p, k in marked if k == REMOVE],
             "review_names.tsv": [(c, p) for c, p, k in marked if k == REVIEW]}
    for name, rows in lists.items():
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            print("case", "path", sep="\t", file=f)
            for c, p in rows:
                print(c, p.encode("unicode_escape").decode("ascii"), sep="\t", file=f)
    if remove:
        for c, p in lists["removed_files.tsv"]:
            os.remove(os.path.join(cases, c, p))  # a link is removed, not what it points to
    return {"files": len(files), "removed" if remove else "to remove": len(lists["removed_files.tsv"]),
            "to review": len(lists["review_names.tsv"])}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cases")
    ap.add_argument("out")
    ap.add_argument("--remove", action="store_true", help="remove the label files by form after listing them")
    a = ap.parse_args()
    print(check(a.cases, a.out, a.remove))
    return 0


if __name__ == "__main__":
    sys.exit(main())
