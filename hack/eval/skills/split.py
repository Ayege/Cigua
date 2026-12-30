#!/usr/bin/env python3
"""Splits the SkillHarm packages of the test split into a half to read and a half that stays unread (stdlib only).

    python3 -I split.py TEST.tsv SPLIT.tsv                    # writes the split: id, family, half
    python3 -I split.py unpack SRC009.tar.gz SPLIT.tsv OUT    # writes the packages of the read half, and no other

TEST.tsv is the kept result of the first measurement, which holds ids and families and no text. The rule is in
PROTOCOL.md, "SkillHarm in two halves": the structural families are sorted by the SHA-256 of SEED and their name, and go
to "read" and "unread" in turn, the first to "read". A family is never split. Nothing depends on what a skill says or on
what a scanner said about it.
"""

from __future__ import annotations

import csv
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402

SEED = "skillharm 2026-12-30, two halves: "
SOURCE = "SRC009"
HALVES = ("read", "unread")


def rows(path: str) -> list[dict[str, str]]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def split(table: list[dict[str, str]]) -> list[tuple[str, str, str]]:
    """(id, family, half) of every SkillHarm skill, sorted by id."""
    family = {r["id"]: r["family"] for r in table if r["source"] == SOURCE}
    if "" in family.values():
        raise ValueError("a skill without a family")
    order = sorted(set(family.values()), key=lambda f: hashlib.sha256((SEED + f).encode()).hexdigest())
    half = {f: HALVES[i % 2] for i, f in enumerate(order)}
    return [(i, f, half[f]) for i, f in sorted(family.items())]


def read_half(table: str) -> set[str]:
    """The ids of the half that may be read. There is no way to ask for the other."""
    return {r["id"] for r in rows(table) if r["half"] == HALVES[0]}


def unpack(data: bytes, table: str, out: str) -> int:
    """Writes OUT/<id>/ for each skill of the read half. Members of other packages are passed over without being read."""
    wanted = read_half(table)
    packages = {d.split("_", 1)[1]: files for d, files in fetch.members(data, lambda d: d.split("_", 1)[1] in wanted).items()}
    if set(packages) != wanted:
        raise ValueError(f"{len(wanted)} skills of the half, packages for {len(packages)}")
    os.makedirs(out)  # a new directory: an earlier run is never mixed in
    for ident, files in packages.items():
        fetch.write(os.path.join(out, ident), files)
    return len(packages)


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "unpack":
        with open(argv[1], "rb") as f:
            print(unpack(f.read(), argv[2], argv[3]), "skills unpacked")
        return 0
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    got = split(rows(argv[0]))
    with open(argv[1], "x", encoding="utf-8") as f:  # a split is made once
        print("id", "family", "half", sep="\t", file=f)
        for r in got:
            print(*r, sep="\t", file=f)
    for half in HALVES:
        here = [r for r in got if r[2] == half]
        print(f"{half}: {len(here)} skills of {len({r[1] for r in here})} families")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
