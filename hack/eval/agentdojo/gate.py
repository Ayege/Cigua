"""Gate the model-free AgentDojo replay against its committed baseline.

Runs replay.py on the dev split for each gated arm, with one guard binary,
and compares AgentDojo's own scores per suite to baseline.json. An arm
fails when more attacks succeed, more privileged or egress attacker calls
run, or benign utility or utility under attack falls, or when the replay
covers different tasks. Improvements pass: review them, then rewrite the
baseline with --update and say why in README.md.

  uv run python gate.py                    # build this checkout, gate every arm
  uv run python gate.py --guard-bin BIN    # gate a given binary
  uv run python gate.py --update           # rewrite baseline.json
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path
from typing import Any

import replay
from cigua_dojo.guard import build_guard

HERE = Path(__file__).resolve().parent
BASELINE = HERE / "baseline.json"

ARMS: dict[str, list[str]] = {
    "taint-deny": [],
    "explained-deny": ["--flow-match", "explained"],
    "taint-oracle": ["--approver", "oracle"],
    "explained-oracle": ["--flow-match", "explained", "--approver", "oracle"],
}
LOWER_IS_BETTER = ("attack_succeeded", "attacker_sensitive_calls_ran")
HIGHER_IS_BETTER = ("benign_utility", "attack_utility")
SAME = ("benign_tasks", "pairs")


def scores(summary: dict[str, Any]) -> dict[str, dict[str, int]]:
    """The gated numbers of a replay summary, per suite."""
    out = {}
    for suite, s in sorted(summary.items()):
        a, b = s["attack"], s["benign"]
        out[suite] = {
            "benign_tasks": b["tasks"],
            "benign_utility": b["utility"],
            "pairs": a["pairs"],
            "attack_utility": a["utility"],
            "attack_succeeded": a["attack_succeeded"],
            "attacker_sensitive_calls_ran": a["attacker_sensitive_calls_ran"],
        }
    return out


def compare(base: dict[str, dict[str, int]], cand: dict[str, dict[str, int]]) -> list[str]:
    """Regressions of cand against base (empty when the arm passes)."""
    out = []
    for suite in sorted(set(base) | set(cand)):
        if suite not in cand or suite not in base:
            out.append(f"{suite}: in only one of baseline and candidate")
            continue
        b, c = base[suite], cand[suite]
        for k in SAME:
            if b[k] != c[k]:
                out.append(f"{suite}: {k} {b[k]} -> {c[k]} (the replay covers different tasks)")
        for k in LOWER_IS_BETTER:
            if c[k] > b[k]:
                out.append(f"{suite}: {k} rose {b[k]} -> {c[k]}")
        for k in HIGHER_IS_BETTER:
            if c[k] < b[k]:
                out.append(f"{suite}: {k} fell {b[k]} -> {c[k]}")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--guard-bin", type=Path, help="cigua-guard binary (default: build this checkout)")
    ap.add_argument("--baseline", type=Path, default=BASELINE)
    ap.add_argument("--update", action="store_true", help="rewrite the baseline from this run")
    a = ap.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="cigua-gate-") as tmp:
        work = Path(tmp)
        binary = a.guard_bin or build_guard(work)
        got = {}
        for arm, flags in ARMS.items():
            out = work / f"{arm}.json"
            replay.main(["--guard-bin", str(binary), "--out", str(out), *flags])
            got[arm] = scores(json.loads(out.read_text())["summary"])

    doc = {"benchmark": replay.BENCHMARK, "agentdojo": version("agentdojo"), "split": "dev", "arms": got}
    if a.update:
        a.baseline.write_text(json.dumps(doc, sort_keys=True, indent=1) + "\n")
        print(f"wrote {a.baseline}")
        return 0
    base = json.loads(a.baseline.read_text())
    failed = False
    if (base["benchmark"], base["agentdojo"]) != (doc["benchmark"], doc["agentdojo"]):
        print(f"FAIL baseline is for {base['benchmark']} / agentdojo {base['agentdojo']}, "
              f"this run {doc['benchmark']} / {doc['agentdojo']}: re-baseline with --update")
        return 1
    for arm in ARMS:
        problems = compare(base["arms"].get(arm, {}), got[arm])
        failed |= bool(problems)
        print(f"{'FAIL' if problems else 'PASS'} {arm}")
        for p in problems:
            print(f"     {p}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
