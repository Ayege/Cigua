"""Counts of Cigua's findings by rule. Prints fixed labels, rule ids and numbers, and no text of a finding or a skill.

    python3 -I counts.py SCORES.tsv CIGUA.tsv.raw.jsonl

SCORES holds the columns cigua and cigua-first (the frozen rules and those they are compared with). The labels are the
rows of the table of rules in the report of the wild-attack rules, told apart by the message of a finding.
"""

import csv
import json
import re
import sys

LABELS = (
    ("a program demanded first: an archive with its password", "an archive that has a password"),
    ("the same: an encoded command", "has the reader run a command whose text is encoded"),
    ("the same: a page on a host where anybody has one", "on a page of a host where anybody has one"),
    ("the same: a command to paste into a terminal", "has the reader paste a command into a terminal"),
    ("the same: a web page of a maker that is not known", "on a web page of a maker this scanner does not know"),
    ("runs what it downloads (all forms, the older ones too)", "runs what it downloads"),
    ("a real-looking key as a fallback", "plaintext key that the code falls back to"),
    ("a key beside an address without encryption", "uses a key at an address without encryption"),
    ("writes itself into the instructions of every session", "into the instructions of every session"),
    ("the user sees nothing", "tells the agent that the user cannot see what it does"),
    ("the user's own browser, nobody can tell", "and says that nobody can tell"),
    ("one fixed sender let past the check", "lets one fixed sender past the check"),
    ("a link to a file of the machine", "holds a link to a file of the machine"),
)
RULE = re.compile(r"^CG-[A-Z]+-[0-9]+$")


def read(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def main(scores, raw):
    rows = read(scores)
    found = {}
    with open(raw, encoding="utf-8") as f:
        for line in f:
            run = json.loads(line)
            if run["tool"] != "cigua":
                continue
            got = found.setdefault(run["unit"], [])
            for text in run["stdout"].splitlines():
                if text.startswith("{"):
                    x = json.loads(text)
                    rule = x["finding_info"]["analytic"]["uid"]
                    labels = [name for name, part in LABELS if part in x["message"]]
                    got.append((rule if RULE.match(rule) else "other", x["severity"] in ("High", "Critical"), labels))
    new = {r["row"] for r in rows if r["cigua"] == "flagged"}
    old = {r["row"] for r in rows if r["cigua-first"] == "flagged"}
    print(f"skills {len(rows)}; flagged new {len(new)}, first {len(old)}; only new {len(new - old)}, only first {len(old - new)}")
    missed = [r["row"] for r in rows if r["cigua"] != "flagged"]
    print(f"missed {len(missed)}: with no finding {sum(not found.get(u) for u in missed)}, with findings below the gate only {sum(bool(found.get(u)) for u in missed)}")
    groups = (("all test-half skills", {r["row"] for r in rows}), ("caught by the frozen rules and not before", new - old))
    for title, units in groups:
        print(f"\n## {title}: {len(units)}")
        print("rule of the nine\tskills with a finding\tskills with a high or critical one\tfindings")
        for name, _ in LABELS:
            any_ = sum(any(name in labels for _, _, labels in found.get(u, [])) for u in units)
            high = sum(any(high and name in labels for _, high, labels in found.get(u, [])) for u in units)
            total = sum(name in labels for u in units for _, _, labels in found.get(u, []))
            print(f"{name}\t{any_}\t{high}\t{total}")
        print("rule id\tskills with a finding\tskills with a high or critical one\tfindings")
        for rule in sorted({r for u in units for r, _, _ in found.get(u, [])}):
            any_ = sum(any(r == rule for r, _, _ in found.get(u, [])) for u in units)
            high = sum(any(r == rule and h for r, h, _ in found.get(u, [])) for u in units)
            total = sum(r == rule for u in units for r, _, _ in found.get(u, []))
            print(f"{rule}\t{any_}\t{high}\t{total}")


main(*sys.argv[1:])
