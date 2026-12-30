#!/usr/bin/env python3
"""The eighth round of the fresh-file test: round 7's natural draw again, from the next ranks (ROUND-8.md).

    python3 -I round8.py run OUT seen-templates.sha256 SEEN... [--resume] -- SCORE...
    python3 -I round8.py held OUT       # whether the files exercised the fix for typing.Any
    python3 -I round8.py COMMAND ...    # tables, read, refused, malicious, malicious-tables: as round6.py has them

Everything is round6.py's but the values of SETTINGS and the ranks: the counts are round 7's, and there is no list of
TorchScript archives or of scikit-learn files, as the rounds before read all there were. Nothing is ever loaded.
"""

from __future__ import annotations

import itertools
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import round2  # noqa: E402
import round5  # noqa: E402
import round6  # noqa: E402
import round7  # noqa: E402
import tables  # noqa: E402

START, STOP = 241_548, 360_000             # ranks by downloads of the natural draw
GGUF_START, GGUF_STOP = 45_000, 65_000     # the same among the models that have a GGUF file
FILES, PUBLISHERS = 3, 3                   # that name typing.Any, for the fix to be called held
BEFORE = "cigua-r7"                        # reports typing.Any in every file that names it
EVIDENCE = '"evidence":"typing.Any"'


class Batches(round6.Batches):
    TABLE = "round8.tsv"


def listed(out: str, used: set[str]) -> dict[str, list[round5.Job]]:
    """Every candidate by list, in order of downloads; their ranks go to OUT/ranks.tsv."""
    ranks: list[tuple[str, int, str]] = []

    def models(name: str, query: str, first: int, last: int):
        n = 0
        for n, m in enumerate(itertools.islice(fetch.listing(-(-last // round5.PAGE), query), last), 1):
            if n > first:
                ranks.append((name, n, m["id"]))
                yield m
        print(f"list {name}: {n} models read, to rank {last}", flush=True)

    lists = {"general": round2.picks(models("general", "", START, STOP), used),
             "gguf": round2.gguf_picks(models("gguf", "&filter=gguf", GGUF_START, GGUF_STOP), used),
             "torchscript": [], "sklearn": []}
    os.makedirs(out)
    wanted = {j[1] for js in lists.values() for j in js}
    with open(os.path.join(out, "ranks.tsv"), "w", encoding="utf-8") as f:
        print("list", "rank", "repository", sep="\t", file=f)
        for r in ranks:
            if r[2] in wanted:
                print(*r, sep="\t", file=f)
    print("candidates:", json.dumps({k: len(v) for k, v in lists.items()}), flush=True)
    return lists


def held(out: str) -> None:
    """The files that name typing.Any, as the scanner of round 7 reports it in each, and whether this one still does."""
    table = os.path.join(out, Batches.TABLE)
    rows = {(r["group"], r["dir"]): r for r in tables.read(table)}
    said: dict[str, set[tuple[str, str]]] = {BEFORE: set(), tables.MAIN: set()}
    with open(table + ".raw.jsonl", encoding="utf-8") as f:
        for r in map(json.loads, f):
            if r["tool"] in said and EVIDENCE in r["out"]:
                said[r["tool"]].add((r["group"], r["dir"]))
    named = [rows[k] for k in sorted(said[BEFORE] | said[tables.MAIN])]
    contents, owners = {r["sha256"] for r in named}, {fetch.plain(r["source"]).removeprefix("model/").partition("/")[0] for r in named}
    verdict = ("NOT HELD" if said[tables.MAIN] else "HELD" if len(contents) >= FILES and len(owners) >= PUBLISHERS else "NOT MEASURED")
    print(f"typing.Any: named by {len(contents)} files of {len(owners)} publishers: {verdict}")
    for r in named:
        print("  still reported:" if (r["group"], r["dir"]) in said[tables.MAIN] else "  passes this cause:", r["source"], r["path"])


SETTINGS = {  # of round6.py
    "Batches": Batches,
    "held": held,
    "listed": listed,
    "READ_IN_FULL": ("cigua", BEFORE, "picklescan", "picklescan-file", "modelscan"),
}


def main() -> int:
    for name, value in SETTINGS.items():
        setattr(round6, name, value)
    round5.NATURAL, round5.NATURAL_ARGS = round7.NATURAL, round7.NATURAL_ARGS
    return round6.main()


if __name__ == "__main__":
    sys.exit(main())
