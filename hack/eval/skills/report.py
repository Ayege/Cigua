#!/usr/bin/env python3
"""Makes the tables of PROTOCOL.md from what score.py wrote (stdlib only).

    python3 -I report.py DEVELOPMENT.tsv              # the severity each tool gets for a 1% false-alarm budget
    python3 -I report.py DEVELOPMENT.tsv TEST.tsv     # all tables; the one marked HEADLINE is the one to quote
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "model-files"))
sys.path.insert(0, HERE)
from score import LEVELS  # noqa: E402
from tables import MAIN, Row, mcnemar, read, wilson  # noqa: E402

DEFAULT = "high"     # the severity at which Cigua's default gate fails
BUDGET = 0.01
PREVALENCE = 0.01
FIELDS = ("view", "part", "batch", "id", "label", "source", "provenance", "family", "seen")


def flagged(row: Row, tool: str, gate: str) -> bool:
    return row[tool] != "error" and LEVELS.index(row[tool]) >= LEVELS.index(gate)


def count(rows: list[Row], tool: str, gate: str) -> int:
    return sum(flagged(r, tool, gate) for r in rows)


def budget_gate(harmless: list[Row], tool: str) -> tuple[str, bool]:
    """The lowest severity within the budget, and whether there is one."""
    for gate in ("low", "medium", "high", "critical"):
        if count(harmless, tool, gate) <= BUDGET * len(harmless):
            return gate, True
    return "critical", False


def precision(recall: float, fpr: float) -> str:
    hit, alarm = recall * PREVALENCE, fpr * (1 - PREVALENCE)
    return f"{100 * hit / (hit + alarm):.0f}%" if hit + alarm else "no alarms"


def macro_f1(tp: int, fn: int, fp: int, tn: int) -> float:
    return ((2 * tp / (2 * tp + fp + fn) if tp else 0) + (2 * tn / (2 * tn + fp + fn) if tn else 0)) / 2


def both(title: str, rows: list[Row], gates: dict[str, str]) -> None:
    bad, good = [r for r in rows if r["label"] == "1"], [r for r in rows if r["label"] == "0"]
    print(f"\n## {title}: {len(bad)} malicious, {len(good)} harmless")
    for t, gate in gates.items():
        tp, fp = count(bad, t, gate), count(good, t, gate)
        line = f"  {t:6} {gate:8} caught {wilson(tp, len(bad))}"
        if good:
            line += f"; flagged {wilson(fp, len(good))}"
        if good and bad:
            line += (f"; precision at 1 in 100 {precision(tp / len(bad), fp / len(good))}"
                     f"; Macro-F1 {macro_f1(tp, len(bad) - tp, fp, len(good) - fp):.3f}")
        errors = sum(r[t] == "error" for r in rows)
        print(line + (f"; errors {errors}" if errors else ""))


def pairs(title: str, rows: list[Row], tools: list[str]) -> None:
    print(f"\n## {title}, at {DEFAULT}")
    for t in tools:
        if t != MAIN:
            a = sum(flagged(r, MAIN, DEFAULT) and not flagged(r, t, DEFAULT) for r in rows)
            b = sum(flagged(r, t, DEFAULT) and not flagged(r, MAIN, DEFAULT) for r in rows)
            print(f"  only {MAIN} {a}, only {t} {b}, McNemar p = {mcnemar(a, b):.4f}")


def groups(rows: list[Row], key: Callable[[Row], str], tools: list[str]) -> None:
    for g in sorted({key(r) for r in rows}):
        inside = [r for r in rows if key(r) == g]
        print(f"  {g}: " + "; ".join(f"{t} {count(inside, t, DEFAULT)}" for t in tools) + f" of {len(inside)}")


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    dev = read(sys.argv[1])
    tools = [c for c in dev[0] if c not in FIELDS]
    harmless = [r for r in dev if r["label"] == "0"]
    chosen = {t: budget_gate(harmless, t) for t in tools}
    print(f"## False alarms on the {len(harmless)} harmless skills of the development part")
    for t in tools:
        print(f"  {t:6} " + ", ".join(f"{g} {count(harmless, t, g)}" for g in LEVELS[2:])
              + f"; budget gate: {chosen[t][0]}" + ("" if chosen[t][1] else " (over budget at every severity)"))
    if len(sys.argv) == 2:
        return 0
    rows = read(sys.argv[2])
    seen = {r["id"] for r in rows if r["seen"] == "yes"}
    texts = [r for r in rows if r["view"] == "text"]
    packages = [r for r in rows if r["view"] == "package"]
    new = [r for r in texts if r["id"] not in seen]
    default = dict.fromkeys(tools, DEFAULT)
    print(f"\nTaken out as seen before: {sorted(seen)}")
    both("HEADLINE, SKILL.md alone", new, default)
    both("HEADLINE, whole package", [r for r in packages if r["id"] not in seen], default)
    both("SKILL.md alone, at the budget gate", new, {t: g for t, (g, _) in chosen.items()})
    both("Whole package, at the budget gate", [r for r in packages if r["id"] not in seen], {t: g for t, (g, _) in chosen.items()})
    if seen:
        both("SKILL.md alone, with the skills seen before", texts, default)
    for gate in LEVELS[2:]:
        both(f"SKILL.md alone, {gate} and above", new, dict.fromkeys(tools, gate))
    pairs("Malicious, SKILL.md alone", [r for r in new if r["label"] == "1"], tools)
    pairs("Harmless, SKILL.md alone", [r for r in new if r["label"] == "0"], tools)
    pairs("Malicious, whole package", packages, tools)
    for name, some in (("SKILL.md alone", new), ("Whole package", packages)):
        print(f"\n## {name}, by label, collection and origin, at {DEFAULT}")
        groups(some, lambda r: f"{'malicious' if r['label'] == '1' else 'harmless'} {r['source']} {r['provenance']}", tools)
        bad = [r for r in some if r["label"] == "1"]
        families = {r["family"] for r in bad}
        print(f"  families with one caught, of {len(families)}: "
              + "; ".join(f"{t} {len({r['family'] for r in bad if flagged(r, t, DEFAULT)})}" for t in tools))
    both("Development part, not to be quoted", dev, default)
    print(f"\n## {MAIN} flags these harmless skills: {[r['id'] for r in new if r['label'] == '0' and flagged(r, MAIN, DEFAULT)]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
