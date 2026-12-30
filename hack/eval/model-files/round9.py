#!/usr/bin/env python3
"""The ninth round of the fresh-file test: round 8's natural draw again, from the next ranks (ROUND-9.md).

    python3 -I round9.py run OUT seen-templates.sha256 SEEN... [--resume] -- SCORE...
    python3 -I round9.py held OUT       # the templates that round 8's scanner cannot follow, and what this one says
    python3 -I round9.py COMMAND ...    # tables, read, refused, malicious, malicious-tables: as round6.py has them

Everything is round6.py's but the values of SETTINGS and the ranks: the counts are round 7's, and there is no list of
TorchScript archives or of scikit-learn files, as the rounds before read all there were. Nothing is ever loaded.
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import round5  # noqa: E402
import round6  # noqa: E402
import round7  # noqa: E402
import round8  # noqa: E402
import tables  # noqa: E402

START, STOP = 308_885, 430_000             # ranks by downloads of the natural draw
GGUF_START, GGUF_STOP = 65_000, 95_000     # the same among the models that have a GGUF file
FILES, PUBLISHERS = 3, 3                   # templates that round 8's scanner cannot follow, to call the change measured
BEFORE = "cigua-r8"                        # reports MARK for each of them
MARK = "in a way the reader does not compute"


class Batches(round6.Batches):
    TABLE = "round9.tsv"


def held(out: str) -> None:
    """The templates that round 8's scanner cannot follow, and what this one says of each: it still cannot, or passes it."""
    table = os.path.join(out, Batches.TABLE)
    rows = {(r["group"], r["dir"]): r for r in tables.read(table)}
    said: dict[str, set[tuple[str, str]]] = {BEFORE: set(), tables.MAIN: set()}
    with open(table + ".raw.jsonl", encoding="utf-8") as f:
        for r in map(json.loads, f):
            if r["tool"] in said and MARK in r["out"]:
                said[r["tool"]].add((r["group"], r["dir"]))
    for what, keys in (("not followed by " + BEFORE, said[BEFORE]), ("not followed by this scanner alone", said[tables.MAIN] - said[BEFORE])):
        named = [rows[k] for k in sorted(keys)]
        contents, owners = {r["sha256"] for r in named}, {fetch.plain(r["source"]).removeprefix("model/").partition("/")[0] for r in named}
        few = "" if len(contents) >= FILES and len(owners) >= PUBLISHERS else ": NOT MEASURED, too few"
        print(f"{what}: {len(contents)} files of {len(owners)} publishers{few if keys is said[BEFORE] else ''}")
        for r in named:
            print("  still reported:" if (r["group"], r["dir"]) in said[tables.MAIN] else "  passes:", r["source"], r["path"])


SETTINGS = {  # of round6.py
    "Batches": Batches,
    "held": held,
    "listed": round8.listed,
    "READ_IN_FULL": ("cigua", BEFORE, "picklescan", "picklescan-file", "modelscan"),
}


def main() -> int:
    for name, value in SETTINGS.items():
        setattr(round6, name, value)
    round8.START, round8.STOP, round8.GGUF_START, round8.GGUF_STOP = START, STOP, GGUF_START, GGUF_STOP
    round5.NATURAL, round5.NATURAL_ARGS = round7.NATURAL, round7.NATURAL_ARGS
    return round6.main()


if __name__ == "__main__":
    sys.exit(main())
