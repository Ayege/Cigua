#!/usr/bin/env python3
"""The second look of PROTOCOL.md (sixth measurement): joins the first look's answers and counts rules (stdlib only).

    python3 -I second.py FILES RUN FIRST OUT --cigua BIN [--first-cigua BIN]

RUN holds what score.py wrote now and FIRST what it wrote at the first look. OUT/<part>.tsv gets
RUN's rows with the first look's answers as cigua_first, cisco and audit, for report.py. OUT/rules.tsv
gets the worst severity of each rule on each skill, for Cigua now and, with --first-cigua, for the
scanner of the first look. No text of a skill is written anywhere.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "model-files"))
sys.path.insert(0, HERE)
from score import LEVELS, call, ident_of, level, worst  # noqa: E402
from tables import Row, read  # noqa: E402

PARTS = ("development", "test")
FIELDS = ("view", "part", "batch", "id", "label", "source", "provenance", "family", "seen")
SAME = ("label", "source", "family")  # what has to hold for two rows to be the same skill
HIGH = LEVELS.index("high")
Key = tuple[str, str, str]  # part, view, id
Skill = dict[tuple[str, str, str], None]  # the findings of a skill: rule, severity, reason
Rules = dict[Key, Skill]


def rules_of(binary: str, target: str) -> dict[str, Skill]:
    """The findings by the skill directory in target."""
    code, out, err = call([binary, "scan", "-format", "json", "DIR"], target)
    if code not in (0, 1) or "failed on" in err:
        raise RuntimeError(f"{binary} on {target}: exit {code} {err[-500:]}")
    got: dict[str, Skill] = {}
    for f in (json.loads(line) for line in out.splitlines() if line.startswith("{")):
        reason = " ".join(re.sub(r'"(?:[^"\\]|\\.)*"', '"..."', f["message"]).split())
        finding = (f["finding_info"]["analytic"]["uid"], level(f["severity"]), reason)
        for r in f["resources"]:
            got.setdefault(ident_of(r["uid"], target), {})[finding] = None
    return got


def scan_all(binary: str, files: str, rows: list[Row], jobs: int) -> Rules:
    batches = sorted({(r["part"], r["view"], r["batch"]) for r in rows})
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        found = dict(zip(batches, pool.map(lambda b: rules_of(binary, os.path.join(files, b[1], b[0], b[2])), batches)))
    return {(r["part"], r["view"], r["id"]): found[r["part"], r["view"], r["batch"]].get(r["id"], {}) for r in rows}


def disagree(rows: list[Row], rules: Rules, column: str) -> list[str]:
    """The skills whose worst rule severity is not the one in the column."""
    out = []
    for r in rows:
        top = "none"
        for _, sev, _ in rules[r["part"], r["view"], r["id"]]:
            top = worst(top, sev)
        if r[column] != "error" and r[column] != top:
            out.append(f"{r['view']}/{r['id']}")
    return out


def join(now: list[Row], first: list[Row]) -> list[Row]:
    before = {(r["view"], r["id"]): r for r in first}
    if set(before) != {(r["view"], r["id"]) for r in now}:
        raise ValueError("the two looks do not hold the same skills")
    out = []
    for r in now:
        old = before[r["view"], r["id"]]
        if any(r[k] != old[k] for k in SAME):
            raise ValueError(f"{r['id']} is not the skill of the first look")
        out.append({**r, "cigua_first": old["cigua"], "cisco": old["cisco"], "audit": old["audit"]})
    return out


def counted(skill: Skill) -> set[str]:
    """The rules that flag a skill."""
    return {rule for rule, sev, _ in skill if LEVELS.index(sev) >= HIGH}


def table(rows: list[Row], scans: dict[str, Rules]) -> None:
    """Per part, view and label: how many skills each rule flags at high or critical, the first look then now."""
    for part, view, label in sorted({(r["part"], r["view"], r["label"]) for r in rows}):
        ids = [(part, view, r["id"]) for r in rows if (r["part"], r["view"], r["label"]) == (part, view, label)]
        counts = {name: {} for name in scans}
        for name, rules in scans.items():
            for key in ids:
                for rule in counted(rules[key]):
                    counts[name][rule] = counts[name].get(rule, 0) + 1
        every = sorted({rule for c in counts.values() for rule in c})
        print(f"{part} {view} {'malicious' if label == '1' else 'harmless'}, at high: "
              + ", ".join(f"{rule} " + " then ".join(str(counts[n].get(rule, 0)) for n in scans) for rule in every))
        if len(scans) == 2:
            old, new = scans.values()
            for title, was, other in (("no longer flagged", old, new), ("newly flagged", new, old)):
                moved: dict[str, int] = {}
                number = 0
                for key in ids:
                    top = counted(was[key])
                    if top and not counted(other[key]):
                        number += 1
                        for rule in top:
                            moved[rule] = moved.get(rule, 0) + 1
                print(f"  {title}: {number} skills, by the rule that flagged them: {dict(sorted(moved.items()))}")


def write(path: str, head: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for r in (head, *rows):
            print(*r, sep="\t", file=f)


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    for name in ("files", "run", "first", "out"):
        ap.add_argument(name)
    ap.add_argument("--cigua", required=True)
    ap.add_argument("--first-cigua")
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    files = os.path.realpath(a.files)
    os.makedirs(a.out, exist_ok=True)
    rows: list[Row] = []
    for part in PARTS:
        now, first = (read(os.path.join(d, part + ".tsv")) for d in (a.run, a.first))
        joined = join(now, first)
        write(os.path.join(a.out, part + ".tsv"), (*FIELDS, "cigua", "cigua_first", "cisco", "audit"),
              [tuple(r[k] for k in (*FIELDS, "cigua", "cigua_first", "cisco", "audit")) for r in joined])
        rows += joined
    scans: dict[str, Rules] = {}
    for name, binary, column in (("first", a.first_cigua, "cigua_first"), ("now", a.cigua, "cigua")):
        if not binary:
            continue
        scans[name] = scan_all(binary, files, rows, a.jobs)
        wrong = disagree(rows, scans[name], column)
        if name == "now" and wrong:
            raise ValueError(f"the rules found do not give the severities score.py wrote for {len(wrong)} skills: {wrong[:10]}")
        if name == "first":
            print(f"first scanner: {len(wrong)} severities differ from the kept ones {wrong[:10]}")
    write(os.path.join(a.out, "rules.tsv"), ("scanner", "part", "view", "id", "label", "rule", "severity", "reason"),
          [(name, r["part"], r["view"], r["id"], r["label"], *finding) for name, rules in scans.items() for r in rows
           for finding in sorted(rules[r["part"], r["view"], r["id"]]) if LEVELS.index(finding[1]) >= HIGH])
    table(rows, scans)
    return 0


if __name__ == "__main__":
    sys.exit(main())
