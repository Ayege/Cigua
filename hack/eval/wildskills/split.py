#!/usr/bin/env python3
"""Splits a scored set by campaign into a half to read and a half that stays unread (PROTOCOL.md, "Set 1 in two halves").

    python3 -I split.py MEMBERS.tsv SCORES.tsv SPLIT.tsv       # writes the split: id, campaign, seen, half
    python3 -I split.py unpack ARCHIVES SPLIT.tsv OUT [HALF]   # unpacks the entries of one half (read, the default), and no other
    python3 -I split.py only GATHERED.tsv SPLIT.tsv HALF OUT.tsv   # the rows of one half, which runset.py layout lays out alone

The unseen campaigns are sorted by the SHA-256 of SEED and their name, and go to "read" and "test" in turn, the first to
"read". Every skill of a seen campaign is "read". Only the entries that were scored are named: a repeat, a copy or an entry that
is left out is in neither half, and unpack does not touch it. Nothing in the split depends on what a skill or a score says.
"""

from __future__ import annotations

import csv
import glob
import hashlib
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runset  # noqa: E402

SEED = "wild set 1, two halves: "
HALVES = ("read", "test")


def rows(path: str) -> list[dict[str, str]]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def halves(campaigns: set[str]) -> dict[str, str]:
    """The half of each unseen campaign."""
    order = sorted(campaigns, key=lambda c: hashlib.sha256((SEED + c).encode()).hexdigest())
    return {c: HALVES[i % 2] for i, c in enumerate(order)}


def split(members: str, scores: str) -> list[tuple[str, str, str, str]]:
    known = {r["id"]: r for r in rows(members)}
    scored = [known[r["name"]] for r in rows(scores)]
    half = halves({r["campaign"] for r in scored if r["seen"] != "true"})
    return [(r["id"], r["campaign"], r["seen"], "read" if r["seen"] == "true" else half[r["campaign"]]) for r in scored]


def of_half(table: str, half: str) -> set[str]:
    if half not in HALVES:
        raise SystemExit(f"no half {half!r}")
    return {r["id"] for r in rows(table) if r["half"] == half}


def only(gathered: str, table: str, half: str, out: str) -> int:
    """Writes the rows of gathered.tsv that are of one half, as they stand, and stops when one has no row."""
    wanted = of_half(table, half)
    with open(gathered, encoding="utf-8") as f:
        head, *lines = f.read().splitlines()
    at = head.split("\t").index("id")
    kept = [line for line in lines if line.split("\t")[at] in wanted]
    if {line.split("\t")[at] for line in kept} != wanted:
        raise SystemExit(f"{len(wanted)} skills of the half, rows for {len(kept)}")
    with open(out, "x", encoding="utf-8") as f:
        print(head, *kept, sep="\n", file=f)
    return len(kept)


def unpack(archives: str, table: str, out: str, half: str = "read") -> int:
    """Unpacks one half with runset.unpack, from a folder that holds copies of those entries' archives alone."""
    wanted = of_half(table, half)
    with tempfile.TemporaryDirectory() as tmp:
        for ident in sorted(wanted):
            found = glob.glob(os.path.join(glob.escape(os.path.join(archives, ident)), "*.zip"))
            if len(found) != 1:
                raise SystemExit(f"{ident}: {len(found)} archives")
            os.mkdir(os.path.join(tmp, ident))
            shutil.copy(found[0], os.path.join(tmp, ident))
        runset.unpack(tmp, out)
    return len(wanted)


def main(argv: list[str]) -> int:
    if len(argv) in (4, 5) and argv[0] == "unpack":
        print(unpack(*argv[1:]), "entries unpacked")
        return 0
    if len(argv) == 5 and argv[0] == "only":
        print(only(*argv[1:]), "rows")
        return 0
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    got = split(argv[0], argv[1])
    with open(argv[2], "x", encoding="utf-8") as f:  # a split is made once
        print("id", "campaign", "seen", "half", sep="\t", file=f)
        for r in got:
            print(*r, sep="\t", file=f)
    for half in HALVES:
        here = [r for r in got if r[3] == half and r[2] != "true"]
        print(f"{half}: {len(here)} unseen skills of {len({r[1] for r in here})} campaigns")
    print(f"read also: {sum(r[2] == 'true' for r in got)} skills of seen campaigns")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
