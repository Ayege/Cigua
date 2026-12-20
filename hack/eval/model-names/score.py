#!/usr/bin/env python3
"""Scores `cigua inventory --path REPO --format json` against labels.tsv, as PROTOCOL.md says.

    python3 -I score.py LABELS.tsv OUT-DIR [REPOSITORY...] [--show]

OUT-DIR holds one REPOSITORY.json for each repository. --show lists what was
missed and every listed name that no label has.
"""

from __future__ import annotations

import collections
import csv
import json
import os
import sys

NAMES = ("hosted", "open")


def listed(path: str) -> dict[tuple[str, str], str]:
    """(file, name) -> "model", "setting" or "server", of the models that code and configuration name."""
    out = {}
    with open(path, encoding="utf-8") as f:
        assets = json.load(f) or []
    for a in assets:
        p = a.get("Properties") or {}
        if a["Kind"] == "endpoint" and "file" in p:
            kind = "setting" if p.get("unresolved") else "server" if p.get("serves_models") else "model"
            out[p["file"], a["Name"].removeprefix("${").removesuffix("}")] = kind
    return out


def share(a: int, b: int) -> str:
    return f"{a} of {b}" + (f" ({100 * a / b:.0f}%)" if b else "")


def main() -> None:
    args = [a for a in sys.argv[1:] if a != "--show"]
    labels = collections.defaultdict(dict)
    with open(args[0], encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            labels[r["repository"]][r["file"], r["name"]] = (r["kind"], r["place"])
    found, total, extra, shown = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    repos = args[2:] or sorted(n.removesuffix(".json") for n in os.listdir(args[1]) if n.endswith(".json"))
    for repo in repos:
        got, want = listed(os.path.join(args[1], repo + ".json")), labels[repo]
        for key, (kind, place) in want.items():
            group = (place, "models" if kind in NAMES else kind)
            for r in (repo, "all"):
                total[r, group] += 1
                found[r, group] += key in got
            if key not in got and place != "docs" and "--show" in sys.argv:
                print("missed", repo, kind, place, *key, sep="\t")
        for key, kind in got.items():
            if kind == "model":
                for r in (repo, "all"):
                    shown[r] += 1
                    extra[r] += key not in want
                if key not in want and "--show" in sys.argv:
                    print("extra", repo, *key, sep="\t")
    for repo in [*repos, "all"]:
        print(f"\n{repo}: {shown[repo]} models listed, {share(extra[repo], shown[repo])} without a label")
        for (r, group), n in sorted(total.items()):
            if r == repo:
                print(f"  {group[0]:5} {group[1]:9} listed {share(found[r, group], n)}")


if __name__ == "__main__":
    main()
