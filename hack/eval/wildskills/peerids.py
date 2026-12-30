#!/usr/bin/env python3
"""The rule ids that each scanner reports on each skill of a scored set, without any text of a finding (stdlib only).

    python3 -I peerids.py extract SET/manifest.tsv OUT.tsv RAW.jsonl...   # on the machine that holds the runs
    python3 -I peerids.py check OUT.tsv SCORES.tsv [SCORES.tsv...]         # each verdict that the ids give, against the stored one
    python3 -I peerids.py table OUT.tsv SPLIT.tsv SCORES.tsv [SCORES.tsv...]   # table (a): ids on the skills Cigua misses

RAW.jsonl is what runset.py run saves beside its table. extract keeps, for each skill and scanner, the rule id, the
severity, whether a finding of that id and severity counts at the scanner's gate, and how many findings there are; a
scanner that answered and found nothing has one row with the rule "-". check compares the skills that have rows. A
rule id is kept only when it is a plain token (letters, digits, "_", "-", "." and ":"); anything else is counted as
"other". Messages, titles, snippets, paths and lines are never read into the output.

The gates are those of skills.py: a high or critical finding for Cisco's scanner (rules, and rules with data flow) and
for SkillSpector's "any high" column; a high or critical finding that is not suppressed for agent-audit. SkillSpector's
own gate is its recommendation, which no single finding decides, so it has no ids here. A later SCORES table replaces
the answers of an earlier one for the skills it holds.
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict

HIGH = ("high", "critical")
TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
SEVERITY = ("critical", "high", "medium", "low", "info", "informational", "warning", "none", "unknown", "safe")
SCANNERS = ("cisco", "cisco-flow", "agent-audit", "skillspector-high", "cigua")
COLUMN = {"cisco": "cisco", "cisco-flow": "cisco-flow", "agent-audit": "agent-audit", "skillspector-high": "skillspector-high", "cigua": "cigua"}
NONE = "-"
FIELDS = ("id", "scanner", "rule", "severity", "gate", "findings")


def token(value: object) -> str:
    text = str(value)
    return text if TOKEN.match(text) else "other"


def severity(value: object) -> str:
    text = str(value).lower()
    return text if text in SEVERITY else "other"


def read(path: str) -> list[dict[str, str]]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def saved(path: str) -> list[dict]:
    runs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                runs.append(json.loads(line))
            except ValueError:
                continue
    return runs


def cisco(out: str) -> dict[str, list[tuple[str, str, bool]]]:
    """Row number to (rule, severity, counts at the gate), from a scan-all of a batch or a scan of one skill."""
    got: dict[str, list[tuple[str, str, bool]]] = {}
    data = json.loads(out)
    for r in data.get("results", []) if "results" in data else [data]:
        row = next((p for p in str(r.get("skill_path", "")).split("/") if re.fullmatch(r"\d{5}", p)), "")
        if not row:
            continue
        found = got.setdefault(str(int(row)), [])
        for f in r.get("findings", []):
            sev = severity(f.get("severity", ""))
            found.append((token(f.get("rule_id", "")), sev, sev in HIGH))
    return got


def agent_audit(out: str) -> list[tuple[str, str, bool]]:
    found = []
    for f in json.loads(out)["findings"]:
        sev = severity(f.get("severity", ""))
        found.append((token(f.get("rule_id", "")), sev, sev in HIGH and not f.get("suppressed")))
    return found


def skillspector(out: str) -> list[tuple[str, str, bool]]:
    found = []
    for f in json.loads(out)["issues"]:
        sev = severity(f.get("severity", ""))
        found.append((token(f.get("id", "")), sev, sev in HIGH))
    return found


def cigua(out: str) -> list[tuple[str, str, bool]]:
    found = []
    for line in out.splitlines():
        if line.startswith("{"):
            f = json.loads(line)
            sev = severity(f.get("severity", ""))
            found.append((token(f["finding_info"]["analytic"]["uid"]), sev, sev in HIGH))
    return found


def extract(manifest: str, raws: list[str]) -> list[tuple]:
    name = {r["row"]: r["name"] for r in read(manifest)}
    found: dict[tuple[str, str], list[tuple[str, str, bool]]] = {}
    errors = 0
    for raw in raws:
        runs = saved(raw)
        for run in sorted(runs, key=lambda w: "/" in w["unit"]):  # one skill scanned alone only fills the gap of its batch
            tool, unit = run["tool"], run["unit"]
            try:
                if tool in ("cisco", "cisco-flow"):
                    for row, got in cisco(run["stdout"]).items():
                        found.setdefault((tool, row), got)
                elif tool == "agent-audit":
                    found[(tool, unit)] = agent_audit(run["stdout"])
                elif tool == "skillspector":
                    found[("skillspector-high", unit)] = skillspector(run["stdout"])
                elif tool == "cigua":
                    found[(tool, unit)] = cigua(run["stdout"])
            except (ValueError, KeyError, TypeError, AttributeError):
                errors += 1
    rows = []
    for (tool, row), got in found.items():
        if row not in name:
            continue
        for (rule, sev, gate), n in Counter(got).items():
            rows.append((name[row], tool, rule, sev, int(gate), n))
        if not got:
            rows.append((name[row], tool, NONE, "none", 0, 0))  # the scanner answered and found nothing
    print(f"runs that could not be read: {errors}; skills with an answer, by scanner: "
          + ", ".join(f"{t} {sum(1 for (tool, row) in found if tool == t and row in name)}" for t in SCANNERS), file=sys.stderr)
    return sorted(rows)


def answers(tables: list[str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for table in tables:
        for r in read(table):
            out[r["name"]] = {**out.get(r["name"], {}), **r}
    return out


def gate_ids(ids: str) -> dict[tuple[str, str], set[str]]:
    """(scanner, skill) to the rule ids that count at the gate."""
    out: dict[tuple[str, str], set[str]] = defaultdict(set)
    for r in read(ids):
        if r["gate"] == "1":
            out[(r["scanner"], r["id"])].add(r["rule"])
    return out


def check(ids: str, tables: list[str]) -> int:
    """Prints, for each scanner, on how many skills the verdict that the ids give differs from the stored one."""
    stored, gates = answers(tables), gate_ids(ids)
    scanned = {(r["scanner"], r["id"]) for r in read(ids)}
    differ = 0
    for tool in SCANNERS:
        with_column = sorted(s for t, s in scanned if t == tool and COLUMN[tool] in stored.get(s, {}))
        bad = [s for s in with_column if (stored[s][COLUMN[tool]] == "flagged") != bool(gates.get((tool, s)))]
        differ += len(bad)
        print(f"{tool}: {len(with_column)} skills with a stored verdict, {len(bad)} differ")
        for s in bad:
            print(f"  {s}: stored {stored[s][COLUMN[tool]]}, ids say {'flagged' if gates.get((tool, s)) else 'clean'}")
    return differ


def table(ids: str, split: str, tables: list[str]) -> None:
    stored, gates = answers(tables), gate_ids(ids)
    half = {r["id"]: r["half"] for r in read(split) if r["seen"] != "true"}
    others = [t for t in SCANNERS if t != "cigua"]
    for title, part in (("all unseen skills", sorted(half)), ("test half", sorted(i for i in half if half[i] == "test"))):
        missed = [s for s in part if stored[s]["cigua"] != "flagged"]
        print(f"\n## {title}: {len(part)} skills, Cigua misses {len(missed)}\n")
        for tool in others:
            caught = [s for s in missed if gates.get((tool, s))]
            print(f"### {tool}: catches {len(caught)} of the {len(missed)} that Cigua misses\n")
            print("| Rule id | Missed skills it fires on at the gate | of them: the scanner's only gate id | of them: no other scanner catches the skill |")
            print("|---|---:|---:|---:|")
            count = Counter(rule for s in caught for rule in gates[(tool, s)])
            for rule, n in sorted(count.items(), key=lambda kv: (-kv[1], kv[0])):
                with_rule = [s for s in caught if rule in gates[(tool, s)]]
                alone = sum(len(gates[(tool, s)]) == 1 for s in with_rule)
                family = {"cisco", "cisco-flow"} if tool.startswith("cisco") else {tool}
                sole = sum(not any(gates.get((t, s)) for t in others if t not in family) for s in with_rule)
                print(f"| `{rule}` | {n} | {alone} | {sole} |")
            print()


def main(argv: list[str]) -> int:
    if len(argv) >= 4 and argv[0] == "extract":
        rows = extract(argv[1], argv[3:])
        with open(argv[2], "x", encoding="utf-8") as f:
            print(*FIELDS, sep="\t", file=f)
            for r in rows:
                print(*r, sep="\t", file=f)
        print(len(rows), "rows")
        return 0
    if len(argv) >= 3 and argv[0] == "check":
        print("verdicts that differ:", check(argv[1], argv[2:]))
        return 0
    if len(argv) >= 4 and argv[0] == "table":
        table(argv[1], argv[2], argv[3:])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
