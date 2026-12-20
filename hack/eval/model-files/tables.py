#!/usr/bin/env python3
"""Makes the tables of PROTOCOL.md from what score.py wrote (stdlib only).

    python3 -I tables.py SEEN.sha256 MALICIOUS.tsv SAFE.tsv

Files in SEEN are left out, and so is a malicious repository that holds one. A
safe file that appears again counts once. Intervals are Wilson 95%; two tools
are compared on the same items with an exact McNemar test.
"""

from __future__ import annotations

import csv
import math
import sys
from collections import Counter
from collections.abc import Callable, Iterable

Row = dict[str, str]
MAIN = "cigua"


def wilson(k: int, n: int) -> str:
    if n == 0:
        return "0 of 0"
    z, p = 1.959964, k / n
    mid, half = (p + z * z / 2 / n) / (1 + z * z / n), z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n) / (1 + z * z / n)
    return f"{k} of {n}, {100 * p:.1f}% ({100 * max(0, mid - half):.1f} to {100 * min(1, mid + half):.1f})"


def mcnemar(only_a: int, only_b: int) -> float:
    """The chance of a split at least this uneven when neither tool is better."""
    n, k = only_a + only_b, min(only_a, only_b)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2**n)


def read(path: str) -> list[Row]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def table(title: str, items: list[str], tools: list[str], flagged: Callable[[str, str], bool],
          states: Callable[[str], Iterable[str]]) -> None:
    print(f"\n## {title}: {len(items)}")
    for t in tools:
        print(f"  {t:10} flagged {wilson(sum(flagged(t, i) for i in items), len(items))}; {dict(Counter(states(t)))}")
    for t in tools:
        if t != MAIN:
            a = sum(flagged(MAIN, i) and not flagged(t, i) for i in items)
            b = sum(flagged(t, i) and not flagged(MAIN, i) for i in items)
            print(f"  only {MAIN} {a}, only {t} {b}, McNemar p = {mcnemar(a, b):.4f}")


def by(rows: list[Row], title: str, key: Callable[[Row], str], tools: list[str], show: str = "") -> None:
    """One table in which an item is every row with the same key, flagged when one of them is. The items Cigua
    missed, or flagged, are listed when show says so."""
    groups: dict[str, list[Row]] = {}
    for r in rows:
        groups.setdefault(key(r), []).append(r)

    def flagged(t: str, i: str) -> bool:
        return any(r[t] == "flagged" for r in groups[i])

    table(title, list(groups), tools, flagged, lambda t: (r[t] for r in rows))
    for i in groups if show else ():
        if flagged(MAIN, i) == (show == "flagged"):
            print(f"    {MAIN} {show}: {i}")


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as f:
        seen = set(f.read().split())
    bad, safe = read(sys.argv[2]), read(sys.argv[3])
    tools = [c for c in bad[0] if c not in ("group", "dir", "source", "revision", "path", "bytes", "sha256")]

    known = {r["source"] for r in bad if r["sha256"] in seen}
    print("malicious repositories left out, because a file of theirs was used before:", sorted(known) or "none")
    bad = [r for r in bad if r["source"] not in known]
    models, data = [r for r in bad if r["source"].startswith("model/")], [r for r in bad if r["source"].startswith("dataset/")]
    by(models, "Malicious model repositories (main score)", lambda r: r["source"], tools, "missed")
    by(models, "The same by publisher", lambda r: r["source"].split("/")[1], tools, "missed")
    by(models, "Files of those repositories, each content once (not all of them are malicious)", lambda r: r["sha256"], tools)
    by(data, "Malicious dataset repositories", lambda r: r["source"], tools, "missed")

    before = len(safe)
    once: dict[str, Row] = {}
    for r in safe:
        if r["sha256"] not in seen:
            once.setdefault(r["sha256"], r)
    print(f"\nsafe files left out, used before or the same content again: {before - len(once)} of {before}")
    rows = list(once.values())
    name = lambda r: f"{r['source']} {r['path']}"  # noqa: E731
    by(rows, "Safe files (main score)", name, tools, "flagged")
    for group in dict.fromkeys(r["group"] for r in rows):
        by([r for r in rows if r["group"] == group], f"Safe files, {group}", name, tools)
    by([r for r in rows if r["group"] == "pickle" and r["path"].rsplit("/", 1)[-1] != "training_args.bin"],
       "Safe pickles without training_args.bin", name, tools)
    return 0


if __name__ == "__main__":
    sys.exit(main())
