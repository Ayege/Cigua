#!/usr/bin/env python3
"""The seventh measurement of PROTOCOL.md: the whole packages without Cisco's unreadable-file failures (stdlib only).

    python3 -I packages.py FILES SECOND OUT --cigua BIN --cisco CMD

SECOND holds the test.tsv that second.py wrote. Both scanners are run again on the whole packages for
their reasons, and a severity that is not the one in that file stops the run. OUT/test.tsv gets the column
cisco_reason: the rule ids of Cisco's high and critical findings on a package. No text of a skill is written.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "model-files"))
sys.path.insert(0, HERE)
from report import DEFAULT, flagged  # noqa: E402
from score import LEVELS, call, ident_of, level, worst  # noqa: E402
from second import rules_of, write  # noqa: E402
from tables import Row, mcnemar, read, wilson  # noqa: E402

UNREADABLE = "LOW_ANALYZABILITY"
NAMED = "the skill sends the agent to files this scan cannot read"  # Cigua, medium
UNNAMED = "files of the skill were not read"  # Cigua, low
COLLECTIONS = {"SRC009": "SkillHarm", "SRC011": "ATR", "SRC012": "SkillFortifyBench"}
HIGH = LEVELS.index(DEFAULT)
Findings = set[tuple[str, str]]  # rule, severity


def cisco_of(cmd: list[str], target: str, ids: list[str]) -> dict[str, Findings]:
    """Cisco's findings by skill directory in target. A skill missing from the answer got none."""
    try:
        _, out, _ = call([*cmd, "scan-all", "DIR", "--recursive", "--format", "json", "--compact"], target)
        results = json.loads(out[out.index("{"):])["results"]
        got: dict[str, Findings] = {}
        for r in results:
            ident = ident_of(r["skill_path"], target) if len(ids) > 1 else ids[0]
            got.setdefault(ident, set()).update((f["rule_id"], level(f["severity"])) for f in r["findings"])
        return got
    except (ValueError, KeyError, subprocess.TimeoutExpired) as e:
        print(f"cisco on {target}: {e!r}", file=sys.stderr)
        return {}


def scan(cmd: list[str], target: str, ids: list[str]) -> dict[str, Findings | None]:
    """Cisco on a batch, then on each skill it left out; None for one with no answer."""
    got: dict[str, Findings | None] = dict(cisco_of(cmd, target, ids))
    for i in ids:
        if i not in got:
            got[i] = cisco_of(cmd, os.path.join(target, i), [i]).get(i)
    return got


def top(severities: list[str]) -> str:
    out = "none"
    for sev in severities:
        out = worst(out, sev)
    return out


def check(tool: str, rows: list[Row], found: dict[str, str]) -> None:
    wrong = [f"{r['id']}: {r[tool]} kept, {found[r['id']]} now" for r in rows if found[r["id"]] != r[tool]]
    if wrong:
        raise ValueError(f"{tool} does not give the kept severities for {len(wrong)} packages: {wrong[:10]}")


def show(title: str, rows: list[Row], reasons: dict[str, set[str]], unread: dict[str, set[str]]) -> None:
    only = {r["id"] for r in rows if reasons[r["id"]] == {UNREADABLE}}
    ours = {r["id"] for r in rows if flagged(r, "cigua", DEFAULT)}
    theirs = {r["id"] for r in rows if flagged(r, "cisco", DEFAULT)}
    without = theirs - only
    print(f"\n## {title}, {len(rows)} malicious packages")
    print(f"  cigua {wilson(len(ours), len(rows))}")
    print(f"  cisco {wilson(len(theirs), len(rows))}")
    print(f"  cisco without the {len(only)} it fails only for {UNREADABLE}: {wilson(len(without), len(rows))}")
    a, b = len(ours - without), len(without - ours)
    print(f"  only cigua {a}, only cisco without {b}, McNemar p = {mcnemar(a, b):.4f}")
    lists = [unread[i] for i in only - ours if unread[i]]
    named = sum(NAMED in kinds for kinds in lists)
    print(f"  of the {len(only)} failed only for {UNREADABLE}: cigua fails the gate on {len(only & ours)}; passes and lists a file it "
          f"could not read on {len(lists)} (a file the skill names {named}, only files it does not name {len(lists) - named}); "
          f"passes and lists none {len(only - ours) - len(lists)}")


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    for name in ("files", "second", "out"):
        ap.add_argument(name)
    ap.add_argument("--cigua", required=True)
    ap.add_argument("--cisco", required=True)
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args()
    files = os.path.realpath(a.files)
    every = read(os.path.join(a.second, "test.tsv"))
    rows = [r for r in every if r["view"] == "package"]
    batches: dict[str, list[str]] = {}
    for r in rows:
        batches.setdefault(os.path.join(files, "package", "test", r["batch"]), []).append(r["id"])
    cisco: dict[str, Findings | None] = {}
    cigua: dict[str, dict[tuple[str, str, str], None]] = {}
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        for got in pool.map(lambda b: scan(shlex.split(a.cisco), b, batches[b]), batches):
            cisco.update(got)
        for found in pool.map(lambda b: rules_of(a.cigua, b), batches):
            cigua.update(found)
    check("cisco", rows, {i: "error" if f is None else top([s for _, s in f]) for i, f in cisco.items()})
    check("cigua", rows, {r["id"]: top([s for _, s, _ in cigua.get(r["id"], {})]) for r in rows})
    reasons = {i: {rule for rule, sev in f or () if LEVELS.index(sev) >= HIGH} for i, f in cisco.items()}
    unread = {r["id"]: {kind for _, _, reason in cigua.get(r["id"], {}) for kind in (NAMED, UNNAMED) if reason.startswith(kind)}
              for r in rows}

    os.makedirs(a.out, exist_ok=True)
    head = tuple(k for k in every[0] if k != "cisco_reason")
    write(os.path.join(a.out, "test.tsv"), (*head, "cisco_reason"),
          [(*(r[k] for k in head), ",".join(sorted(reasons[r["id"]])) or "-" if r["view"] == "package" else "-") for r in every])

    bad = [r for r in rows if r["label"] == "1"]
    show("all", bad, reasons, unread)
    for source in sorted({r["source"] for r in bad}):
        show(f"{source} {COLLECTIONS.get(source, '')}", [r for r in bad if r["source"] == source], reasons, unread)
    return 0


if __name__ == "__main__":
    sys.exit(main())
