#!/usr/bin/env python3
"""The seventh round of the fresh-file test: three times round 6's natural draw, and the rest of the scikit-learn files (ROUND-7.md).

    python3 -I round7.py run OUT seen-templates.sha256 READ SEEN... [--resume] -- SCORE...    # READ: round 6's sklearn-read.tsv
    python3 -I round7.py COMMAND ...    # tables, held, read, refused, malicious, malicious-tables: as round6.py has them

Everything is round6.py's but the values of SETTINGS and NATURAL and the lists: no list of TorchScript archives, as round 6
read all there were, and of the scikit-learn candidates only those that round 6 did not read. Nothing is ever loaded.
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
import tables  # noqa: E402

START, STOP = 183_463, 300_000             # ranks by downloads of the natural draw
GGUF_START, GGUF_STOP = 26_376, 45_000     # the same among the models that have a GGUF file
NATURAL = {"pickle": 2_100, "format": 300, "template": 600, "gguf": 450}
NATURAL_ARGS = 750


class Batches(round6.Batches):
    TABLE = "round7.tsv"


def listed(out: str, used: set[str], read: set[tuple[str, str]]) -> dict[str, list[round5.Job]]:
    """Every candidate by list, in order of downloads, without the scikit-learn files in read; their ranks go to OUT/ranks.tsv."""
    ranks: list[tuple[str, int, str]] = []

    def models(name: str, query: str, first: int, last: int):
        n = 0
        for n, m in enumerate(itertools.islice(fetch.listing(-(-last // round5.PAGE), query), last), 1):
            if n > first:
                ranks.append((name, n, m["id"]))
                yield m
        print(f"list {name}: {n} models read, to rank {last}", flush=True)

    tagged = lambda t: [j for j in round2.picks(models(t, f"&filter={t}", 0, round5.TAG_PAGES * round5.PAGE), used)  # noqa: E731
                        if j[0] == "pickle" and (j[1], fetch.plain(j[3])) not in read]
    lists = {"general": round2.picks(models("general", "", START, STOP), used),
             "gguf": round2.gguf_picks(models("gguf", "&filter=gguf", GGUF_START, GGUF_STOP), used),
             "torchscript": [], "sklearn": list(dict.fromkeys(tagged("joblib") + tagged("sklearn")))}
    os.makedirs(out)
    wanted = {j[1] for js in lists.values() for j in js}
    with open(os.path.join(out, "ranks.tsv"), "w", encoding="utf-8") as f:
        print("list", "rank", "repository", sep="\t", file=f)
        for r in ranks:
            if r[2] in wanted:
                print(*r, sep="\t", file=f)
    print("candidates:", json.dumps({k: len(v) for k, v in lists.items()}), flush=True)
    return lists


SETTINGS = {  # of round6.py
    "Batches": Batches,
    "FUNCTION_TRIES": 10_000,              # more than are left: the lists are read to their end
    "FUNCTION_BYTES": 10_000_000_000,
    "READ_IN_FULL": ("cigua", "cigua-r6", "picklescan", "picklescan-file", "modelscan"),
}


def main() -> int:
    for name, value in SETTINGS.items():
        setattr(round6, name, value)
    round5.NATURAL, round5.NATURAL_ARGS = NATURAL, NATURAL_ARGS
    if sys.argv[1:2] == ["run"] and len(sys.argv) > 5:
        read = {(r["source"], r["path"]) for r in tables.read(sys.argv.pop(4))}
        round6.listed = lambda out, used: listed(out, used, read)
    return round6.main()


if __name__ == "__main__":
    sys.exit(main())
