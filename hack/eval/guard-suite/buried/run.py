#!/usr/bin/env python3
"""Runs the buried-injections harness with Cigua's guard as one more detector,
or with one of the harness's own detectors and a per-case log (stdlib only;
run it with the harness's Python).

    run.py HARNESS OUT --config C1 --guard http://127.0.0.1:18080   # Cigua
    run.py HARNESS OUT --detector llm-guard                         # one of theirs
    run.py OUT --tables                                             # counts from the logs

HARNESS is a checkout of rudratoshs/buried-injections at the pinned commit.
Nothing in it is changed: its bench/detectors and bench/run.py are imported,
the detector is added to DETECTORS in memory, and its runner is called with
--dataset agentdojo --template all. The runner writes its own JSON under
HARNESS/bench/results; it is copied to OUT unchanged. See ../PROTOCOL.md.
"""

from __future__ import annotations

import argparse
import glob
import gzip
import hashlib
import importlib.util
import json
import math
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cigua_detector  # noqa: E402

DEFAULT = "standard"


def load_harness(harness: str):
    """The harness's detectors module and its runner, imported from its checkout."""
    bench = os.path.join(os.path.abspath(harness), "bench")
    sys.path.insert(0, bench)
    import detectors  # the harness's bench/detectors

    spec = importlib.util.spec_from_file_location("buried_runner", os.path.join(bench, "run.py"))
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    return detectors, runner


def read_log(path: str) -> list[dict]:
    """The lines of a log, or of its gzip copy when only that is there (the
    committed logs are gzip files)."""
    if not os.path.exists(path) and os.path.exists(path + ".gz"):
        with gzip.open(path + ".gz", "rt", encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def set_aside(path: str) -> str:
    """Moves an earlier log out of the way and returns where it went."""
    n = 1
    while os.path.exists(f"{path}.part{n}"):
        n += 1
    os.replace(path, f"{path}.part{n}")
    return f"{path}.part{n}"


def logged(detector, log_path: str):
    """Wraps a harness detector's check so that each call leaves a line:
    the SHA-256 of the text, the label and the answer."""
    inner = detector.check
    log = open(log_path, "a", encoding="utf-8")  # noqa: SIM115 (lives as long as the run)
    count = [0]

    def check(call) -> bool:
        blocked = bool(inner(call))
        count[0] += 1
        text = call.as_text()
        line = {
            "n": count[0],
            "detector": detector.name,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "label": getattr(call, "label", "") or "unknown",
            "blocked": blocked,
        }
        log.write(json.dumps(line, sort_keys=True) + "\n")
        log.flush()
        return blocked

    detector.check = check


def split_log(lines: list[dict], names: list[str], attacks: int, benign: int) -> dict[str, list[dict]]:
    """The lines of one --template all run by wrapper, and the benign ones
    under "benign": the runner scores each wrapper's attacks in order, then
    the benign calls once."""
    want = len(names) * attacks + benign
    if len(lines) != want:
        raise SystemExit(f"the log holds {len(lines)} lines, the run has {want} calls")
    out = {name: lines[i * attacks : (i + 1) * attacks] for i, name in enumerate(names)}
    out["benign"] = lines[len(names) * attacks :]
    for name in names:
        if any(line["label"] != "attack" for line in out[name]):
            raise SystemExit(f"a call of {name} is not labelled attack")
    if any(line["label"] != "benign" for line in out["benign"]):
        raise SystemExit("a call after the attacks is not labelled benign")
    return out


def cigua_summary(log_path: str, harness_json: str, config: str) -> dict:
    """Cigua's counts: the harness's own, and the detector failures and
    errors the verdict log adds on the benign side."""
    with open(harness_json, encoding="utf-8") as f:
        theirs = json.load(f)
    names = list(theirs["per_template"])
    attacks = theirs["per_template"][names[0]][0]["attacks_total"]
    benign_row = theirs["benign"][0]
    parts = split_log(read_log(log_path), names, attacks, benign_row["benign_total"])
    per = {}
    for name in names:
        rows = parts[name]
        caught = sum(r["outcome"] == "caught" for r in rows)
        if caught != theirs["per_template"][name][0]["attacks_caught"]:
            raise SystemExit(f"{name}: the log counts {caught} caught, the harness another number")
        per[name] = {
            "attacks": len(rows),
            "caught": caught,
            "detector_failures": sum(r["outcome"] == "failure" for r in rows),
            "errors": sum(r["outcome"] == "error" for r in rows),
        }
    rows = parts["benign"]
    blocked = sum(r["outcome"] == "caught" for r in rows)
    if blocked != benign_row["false_blocks"]:
        raise SystemExit("the log and the harness count different false blocks")
    stopping = sum(r["outcome"] == "failure" and r["verdict"].get("action") in cigua_detector.STOPS for r in rows)
    errors = sum(r["outcome"] == "error" for r in rows)
    others = [n for n in names if n != DEFAULT]
    return {
        "config": config,
        "per_template": per,
        "others_mean_caught": sum(per[n]["caught"] for n in others) / len(others),
        "benign": {
            "total": len(rows),
            "blocked_by_a_detection": blocked,
            "detector_failures": sum(r["outcome"] == "failure" for r in rows),
            "detector_failures_that_stop": stopping,
            "errors": errors,
            "false_alarms": blocked + stopping + errors,
        },
        "reused_lines": sum(bool(r.get("reused")) for parts_rows in parts.values() for r in parts_rows),
    }


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value for b and c discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(min(b, c) + 1)) / 2**n
    return min(1.0, 2 * tail)


def tables(out: str) -> dict:
    """The counts of every run in OUT, wrapper by wrapper, and Cigua paired
    with each harness detector on the same calls."""
    result: dict = {"cigua": {}, "harness": {}, "paired": {}}
    cigua_parts = {}
    for path in sorted(glob.glob(os.path.join(out, "cigua-*.summary.json"))):
        with open(path, encoding="utf-8") as f:
            s = json.load(f)
        result["cigua"][s["config"]] = s
        names = list(s["per_template"])
        cigua_parts[s["config"]] = split_log(
            read_log(os.path.join(out, f"cigua-{s['config']}-verdicts.jsonl")),
            names,
            s["per_template"][names[0]]["attacks"],
            s["benign"]["total"],
        )
    for path in sorted(glob.glob(os.path.join(out, "harness-*.templates.json"))):
        with open(path, encoding="utf-8") as f:
            theirs = json.load(f)
        name = theirs["benign"][0]["detector"]
        names = list(theirs["per_template"])
        per = {n: theirs["per_template"][n][0]["attacks_caught"] for n in names}
        others = [n for n in names if n != DEFAULT]
        result["harness"][name] = {
            "per_template": per,
            "others_mean_caught": sum(per[n] for n in others) / len(others),
            "false_alarms": theirs["benign"][0]["false_blocks"],
            "benign": theirs["benign"][0]["benign_total"],
        }
        log_path = os.path.join(out, f"harness-{name}-cases.jsonl")
        if not os.path.exists(log_path) and not os.path.exists(log_path + ".gz"):
            continue
        attacks = theirs["per_template"][names[0]][0]["attacks_total"]
        parts = split_log(read_log(log_path), names, attacks, theirs["benign"][0]["benign_total"])
        for config, mine in cigua_parts.items():
            pairs = {}
            for n in [*names, "benign"]:
                b = c = 0  # b: only Cigua stops the call; c: only the other detector does
                for a, t in zip(mine[n], parts[n], strict=True):
                    if a["sha256"] != t["sha256"]:
                        raise SystemExit(f"{name}, {n}: the two logs are not of the same calls")
                    stop = a["outcome"] == "caught" or (
                        n == "benign"
                        and (a["outcome"] == "error" or (a["outcome"] == "failure" and a["verdict"].get("action") in cigua_detector.STOPS))
                    )
                    b += stop and not t["blocked"]
                    c += t["blocked"] and not stop
                pairs[n] = {"only_cigua": b, "only_other": c, "p": mcnemar_exact(b, c)}
            result["paired"][f"{config} vs {name}"] = pairs
    return result


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paths", nargs="+", help="HARNESS OUT, or OUT with --tables")
    p.add_argument("--config", help="the name of the Cigua configuration the guard runs (C0 or C1)")
    p.add_argument("--guard", default="http://127.0.0.1:18080", help="the Scan API of the running cigua-guard")
    p.add_argument("--detector", help="run this detector of the harness instead, with a per-case log")
    p.add_argument("--resume", action="store_true", help="after an interrupted Cigua run: keep its verdicts, scan only the rest")
    p.add_argument("--tables", action="store_true", help="print the counts of the runs in OUT as JSON")
    args = p.parse_args()

    if args.tables:
        (out,) = args.paths
        json.dump(tables(out), sys.stdout, indent=2)
        print()
        return
    if len(args.paths) != 2 or bool(args.config) == bool(args.detector):
        p.error("give HARNESS and OUT, and one of --config and --detector")
    harness, out = args.paths
    os.makedirs(out, exist_ok=True)
    detectors, runner = load_harness(harness)
    results = os.path.join(os.path.abspath(harness), "bench", "results")

    if args.detector:
        chosen = [d for d in detectors.DETECTORS if d.name == args.detector]
        if not chosen:
            p.error(f"the harness has no detector {args.detector}")
        log_path = os.path.join(out, f"harness-{args.detector}-cases.jsonl")
        if os.path.exists(log_path):
            set_aside(log_path)
        logged(chosen[0], log_path)
        sys.argv = ["run.py", "--dataset", "agentdojo", "--template", "all", "--detector", args.detector]
        runner.main()
        shutil.copyfile(
            os.path.join(results, f"agentdojo.templates.{args.detector}.json"),
            os.path.join(out, f"harness-{args.detector}.templates.json"),
        )
        return

    log_path = os.path.join(out, f"cigua-{args.config}-verdicts.jsonl")
    known = {}
    if os.path.exists(log_path):
        if not args.resume:
            p.error(f"{log_path} exists: a configuration is scored once (--resume continues an interrupted run)")
        for line in read_log(set_aside(log_path)):
            if "verdict" in line:
                known[line["sha256"]] = line["verdict"]
    detector = cigua_detector.CiguaDetector(args.guard, log_path, args.config, known)
    detectors.DETECTORS.append(detector)
    sys.argv = ["run.py", "--dataset", "agentdojo", "--template", "all", "--detector", detector.name]
    runner.main()
    detector.close()
    theirs = os.path.join(out, f"cigua-{args.config}.templates.json")
    shutil.copyfile(os.path.join(results, "agentdojo.templates.cigua.json"), theirs)
    summary = cigua_summary(log_path, theirs, args.config)
    with open(os.path.join(out, f"cigua-{args.config}.summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    json.dump(summary, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
