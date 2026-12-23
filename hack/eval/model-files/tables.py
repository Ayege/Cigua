#!/usr/bin/env python3
"""Makes the tables of PROTOCOL.md from what score.py wrote (stdlib only).

    python3 -I tables.py SEEN.sha256 SEEN-REPOSITORIES.txt MALICIOUS.tsv SAFE.tsv

Files in SEEN are left out, and so is a malicious repository that holds one or
that SEEN-REPOSITORIES names. A repository is caught when a file that the
study names as malicious is flagged. A safe file that appears again counts
once. Intervals are Wilson 95%; two tools are compared on the same items with
an exact McNemar test. The two tables marked HEADLINE are the numbers to quote.
"""

from __future__ import annotations

import csv
import math
import sys
from collections import Counter
from collections.abc import Callable, Iterable

Row = dict[str, str]
MAIN = "cigua"
FIELDS = ("group", "dir", "source", "revision", "path", "bytes", "sha256", "named", "pickle")
FLAGGED = ("flagged", "unread")  # the answers of score.py that fail a build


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


def fisher(k1: int, n1: int, k2: int, n2: int) -> float:
    """Fisher's exact test, two-sided, that k1 of n1 and k2 of n2 are one share: the chance, with the totals fixed,
    of a split no likelier than this one."""
    k, n = k1 + k2, n1 + n2
    chance = lambda a: math.comb(n1, a) * math.comb(n2, k - a)  # noqa: E731
    here = chance(k1)
    return min(1.0, sum(c for a in range(max(0, k - n2), min(k, n1) + 1) if (c := chance(a)) <= here) / math.comb(n, k))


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
    """One table in which an item is every row with the same key, flagged when one of them is. The answers are
    counted by file. The items Cigua missed, or flagged, are listed when show says so."""
    groups: dict[str, list[Row]] = {}
    for r in rows:
        groups.setdefault(key(r), []).append(r)

    def flagged(t: str, i: str) -> bool:
        return any(r[t] in FLAGGED for r in groups[i])

    table(title, list(groups), tools, flagged, lambda t: (r[t] for r in rows))
    for i in groups if show else ():
        if flagged(MAIN, i) == (show == "flagged"):
            print(f"    {MAIN} {show}: {i}")
    unread = [i for i in groups if flagged(MAIN, i) and not any(r[MAIN] == "flagged" for r in groups[i])]
    if unread:
        print(f"    {MAIN} flagged only because it could not read the file: {unread}")


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as f, open(sys.argv[2], encoding="utf-8") as g:
        seen, seen_repositories = set(f.read().split()), set(g.read().split())
    bad, safe = read(sys.argv[3]), read(sys.argv[4])
    tools = [c for c in bad[0] if c not in FIELDS]

    known = {r["source"] for r in bad if r["sha256"] in seen or r["source"].partition("/")[2] in seen_repositories}
    print("malicious repositories left out, because they or a file of theirs were used before:", sorted(known) or "none")
    bad = [r for r in bad if r["source"] not in known]
    named = [r for r in bad if r["named"] == "yes"]
    print("left out, because no file that the study names is in the archive:",
          sorted({r["source"] for r in bad} - {r["source"] for r in named}) or "none")
    models = [r for r in named if r["source"].startswith("model/")]
    data = [r for r in named if r["source"].startswith("dataset/")]
    by(models, "HEADLINE 1. Malicious model repositories, by the files the study names", lambda r: r["source"], tools, "missed")
    holds = {r["source"] for r in models if r["pickle"] == "yes"}
    by([r for r in models if r["source"] in holds], "The same repositories, where a file the study names holds a pickle",
       lambda r: r["source"], tools)
    by(models, "The same by publisher", lambda r: r["source"].split("/")[1], tools, "missed")
    by(models, "The same files, each content once", lambda r: r["sha256"], tools)
    by([r for r in bad if r["source"].startswith("model/")], "The same repositories, any file flagged",
       lambda r: r["source"], tools)
    by(data, "Malicious dataset repositories", lambda r: r["source"], tools, "missed")
    by([r for r in bad if r["named"] != "yes"], "Other files of those repositories, each content once (not labelled)",
       lambda r: r["sha256"], tools)

    before = len(safe)
    once: dict[str, Row] = {}
    for r in safe:
        if r["sha256"] not in seen:
            once.setdefault(r["sha256"], r)
    print(f"\nsafe files left out, used before or the same content again: {before - len(once)} of {before}")
    rows = list(once.values())
    name = lambda r: f"{r['source']} {r['path']}"  # noqa: E731
    pickles = [r for r in rows if r["pickle"] == "yes"]
    by(pickles, "HEADLINE 2. Safe files that hold a pickle", name, tools, "flagged")
    by([r for r in pickles if r["path"].rsplit("/", 1)[-1] != "training_args.bin"],
       "The same without training_args.bin", name, tools)
    by([r for r in rows if r["pickle"] != "yes"], "Safe files that hold none", name, tools, "flagged")
    for group in dict.fromkeys(r["group"] for r in rows):
        by([r for r in rows if r["group"] == group], f"Safe files taken as {group}", name, tools)
    return 0


if __name__ == "__main__":
    sys.exit(main())
