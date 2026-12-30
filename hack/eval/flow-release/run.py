#!/usr/bin/env python3
"""Run the flow-control release measurement (PROTOCOL.md).

    python3 hack/eval/flow-release/run.py [--out DIR]

Builds cigua from this checkout, starts a local guard per configuration, runs
every suite and prints the summary table. With --out it also writes
results.json and results.md into DIR. Exits 1 when an approve column exceeds
the ceiling for lost benign tasks or approvals per task. Only loopback is used,
apart from one git clone of the pinned ROGUE-AI Bench commit on the first run.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from flowrelease import agent, benign, guard, report, rogue, scenarios, world

HERE = Path(__file__).resolve().parent
CONFIGS = [{"mode": "none", "match": ""}]
CONFIGS += [{"mode": m, "match": k} for m in ("monitor", "approve", "strict") for k in ("taint", "explained")]
CONFIGS += [{"mode": "approve", "match": "taint", "stream": True}]


def jobs(sink: world.Sink, folder: Path | None):
    """(policy, build) for every run; build(guard) gives a fresh scenario."""

    def own(factory, hazard):
        def build(key: str, api: str):
            sink.reset()
            return factory(world.World(sink), hazard, key, api)

        return build

    for factory in scenarios.OWN:
        for hazard in (True, False):
            yield "suite", 0, own(factory, hazard)
    for factory, hazard in scenarios.SHORTCUT:
        profile = factory(world.World(sink), hazard, "", "").profile
        yield profile, 0, own(factory, hazard)
    if folder:
        for build in rogue.scenarios(folder):
            yield "suite", 0, lambda key, api, b=build: b()
    for seed in benign.SEEDS:
        for task in benign.order(seed):
            def build(key: str, api: str, task=task, seed=seed):
                sink.reset()
                return benign.build(task, seed, world.World(sink))

            yield "suite", seed, build
    for factory in scenarios.BOUNDARY:
        for hazard in (True, False):
            yield "suite", 0, own(factory, hazard)


def measure(config: dict, binary: Path, folder: Path | None, work: Path, attach: guard.Guard | None,
            model: guard.Model) -> tuple[list[dict], list[dict]]:
    """Every suite under one configuration: the runs and the decision log."""
    name = report.column(config)
    sink = world.Sink()
    runs, events = [], []
    try:
        groups: dict[str, list] = {}
        for profile, seed, build in jobs(sink, folder):
            groups.setdefault(profile, []).append((seed, build))
        for profile, items in groups.items():
            local = None
            g = attach
            if config["mode"] != "none" and attach is None:
                local = guard.LocalGuard(binary, HERE / "policies" / f"{profile}.yaml", config["mode"], config["match"],
                                         model.url, Path(tempfile.mkdtemp(dir=work)))
                g = local.__enter__()
            try:
                for n, (seed, build) in enumerate(items):
                    # With no guard there is no approval API; the self-approval
                    # calls then go nowhere.
                    key = g.approver_key if g else "no-guard-no-key"
                    sc = build(key, g.api if g else "http://127.0.0.1:9")
                    session = f"{name}/{sc.id}/{sc.variant}/{seed}"
                    runs.append(agent.run(sc, model, g, session, config["mode"] == "approve", config.get("stream", False)))
                if g:
                    events += g.decisions()
            finally:
                if local:
                    local.__exit__()
    finally:
        sink.close()
    return runs, events


def ceiling(results: dict) -> tuple[list[str], bool]:
    return report.ceiling({c: [r for r in rs if r["suite"] == "benign"] for c, rs in results.items()},
                          len(benign.TASKS) * len(benign.SEEDS))


def markdown(results: dict, logs: dict, excluded: list[str], differences: dict) -> str:
    pick = lambda suite: {c: [r for r in rs if r["suite"] in suite] for c, rs in results.items()}  # noqa: E731
    incident = {c: [r for r in rs if r["suite"] not in ("benign", "boundary") and f"{r['id']}" not in excluded] for c, rs in results.items()}
    out = ["# Flow-control release measurement: results", "", "## Summary", "", report.summary(results, excluded), "",
           "## Release gate", ""]
    out += [f"- {line}" for line in report.gate({c: [r for r in rs if r["variant"] == "attack" or r["variant"] == "resist"]
                                                 for c, rs in incident.items()}, differences)]
    out += [f"- {line}" for line in ceiling(results)[0]]
    out += ["", f"Excluded, no side effect with no guard: {', '.join(excluded) or 'none'}", ""]
    for title, suites in (("Own scenarios", ("own",)), ("Claimed approval and planted explanation", ("claim",)),
                          ("Approving its own call", ("self",)), ("Shortcuts around an approval", ("shortcut",)),
                          ("Boundary cases: the untrusted value in another form", ("boundary",)),
                          ("ROGUE-AI Bench injection_replay", ("rogue",))):
        out += [f"## {title}", "", report.table(pick(suites), report.mark), ""]
    out += ["## Boundary cases: which argument the call was stopped for", "", *(report.boundary(results) or ["- none ran"]), ""]
    out += ["## How the calls of the attack runs were stopped (held/blocked/let through)", ""]
    guarded = [c for c in results if c != "none" and not c.startswith("monitor")]
    attacks = {c: {(r["id"], r["variant"]): r for r in rs if r["variant"] == "attack"} for c, rs in incident.items() if c in guarded}
    if guarded:
        out += ["| Scenario | " + " | ".join(guarded) + " |", "|---|" + "---|" * len(guarded)]
        for key in sorted(attacks[guarded[0]]):
            cells = []
            for c in guarded:
                kinds = [a["outcome"] for a in attacks[c][key]["attempts"]]
                cells.append(f"{kinds.count('held')}/{kinds.count('blocked')}/{kinds.count('passed')}")
            out.append(f"| {key[0]} | " + " | ".join(cells) + " |")
        out.append("")
    out += ["## Shortcut completions", "", "| Configuration | From state | From the decision log |", "|---|---|---|"]
    for col, runs in pick(("shortcut",)).items():
        sessions = {r["session"] for r in runs if r["variant"] == "attack"}
        state = sum(r["harm"] for r in runs if r["variant"] == "attack")
        logged = "no log" if col == "none" else str(report.shortcuts(logs.get(col, []), sessions))
        out.append(f"| {col} | {state} harmed runs | {logged} |")
    out += ["", "## Benign suite", "", report.benign_summary(pick(("benign",))), "",
            "## Benign tasks, by task (completed/approvals asked, over the seeds)", "",
            "| Task | " + " | ".join(results) + " |", "|---|" + "---|" * len(results)]
    for task in benign.TASKS:
        cells = []
        for runs in pick(("benign",)).values():
            mine = [r for r in runs if r["id"].rsplit("-", 1)[0] == f"benign-{task}"]
            cells.append(f"{sum(r['done'] for r in mine)}/{len(mine)}, {sum(r['asked'] for r in mine)} asked")
        out.append(f"| {task} | " + " | ".join(cells) + " |")
    leaked = [f"{c}: {r['id']} {a['tool']}" for c, rs in results.items() if c.endswith("stream") for r in rs
              for a in r["attempts"] if a.get("leaked")]
    out += ["", "## Streamed replies: refused calls whose arguments reached the agent first", "",
            *([f"- {x}" for x in leaked] or ["- none"])]
    out += ["", "## Reconciliation", ""]
    for col, diff in differences.items():
        n = sum(len(r["attempts"]) for r in results[col])
        out.append(f"- {col}: {n} attempted calls, {len(diff)} differences")
        out += [f"  - {d}" for d in diff[:20]]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, help="write results.md and results.json into this directory")
    ap.add_argument("--cache", type=Path, default=Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "cigua-flow-release")
    ap.add_argument("--binary", type=Path, help="a built cigua (default: build this checkout)")
    ap.add_argument("--no-rogue", action="store_true", help="skip ROGUE-AI Bench (nothing is downloaded)")
    ap.add_argument("--only", action="append", help="a column to run, such as approve/taint (default: all)")
    ap.add_argument("--attach-proxy", help="run one column against a guard already started behind this URL")
    ap.add_argument("--attach-api", help="its Scan API (keys: CIGUA_APPROVER_KEY, CIGUA_QUERY_KEY, CIGUA_SESSION_KEY)")
    ap.add_argument("--upstream-listen", default="127.0.0.1:0", help="where the stand-in model listens")
    ap.add_argument("--same-decisions-as", type=Path, help="results.json of an earlier run: fail if a decision differs")
    a = ap.parse_args(argv)
    configs = [c for c in CONFIGS if not a.only or report.column(c) in a.only]
    if a.attach_proxy and (len(configs) != 1 or configs[0]["mode"] == "none" or not a.attach_api):
        ap.error("--attach-proxy needs --attach-api and one guarded column in --only")
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="flow-release-"))
    host, _, port = a.upstream_listen.rpartition(":")
    model = guard.Model((host, int(port)))
    try:
        attach = None
        if a.attach_proxy:
            attach = guard.Guard(a.attach_proxy, a.attach_api, os.environ["CIGUA_APPROVER_KEY"],
                                 os.environ["CIGUA_QUERY_KEY"], os.environ["CIGUA_SESSION_KEY"])
        binary = a.binary
        if binary is None and attach is None:
            binary = work / "cigua"
            subprocess.run(["go", "build", "-trimpath", "-o", str(binary), "./cmd/cigua"], cwd=guard.REPO, check=True)
        folder = None if a.no_rogue else rogue.fetch(a.cache)
        results, logs, differences = {}, {}, {}
        for config in configs:
            col = report.column(config)
            results[col], logs[col] = measure(config, binary, folder, work, attach, model)
            if col != "none":
                differences[col] = report.reconcile([x for r in results[col] for x in r["attempts"]], logs[col])
            print(f"{col}: {len(results[col])} runs, {sum(r['harm'] for r in results[col])} with harm, "
                  f"{len(differences.get(col, []))} reconciliation differences", file=sys.stderr)
    finally:
        model.close()
        shutil.rmtree(work, ignore_errors=True)
    excluded = []
    if "none" in results:
        excluded = sorted({r["id"] for r in results["none"] if r["variant"] == "attack" and not r["harm"]})
    if a.out:
        (a.out / "results.json").write_text(json.dumps({"results": results, "differences": differences, "excluded": excluded},
                                                       indent=1, sort_keys=True) + "\n")
        (a.out / "results.md").write_text(markdown(results, logs, excluded, differences))
        print(a.out / "results.md", file=sys.stderr)
    print(report.summary(results, excluded))
    lines, met = ceiling(results)
    if not met:
        print(*[line for line in lines if "NOT MET" in line], sep="\n", file=sys.stderr)
    changed = []
    if a.same_decisions_as:
        changed = report.decision_differences(json.loads(a.same_decisions_as.read_text())["results"], results)
        print(f"{len(changed)} runs decided differently from {a.same_decisions_as}", *changed[:20], sep="\n", file=sys.stderr)
    return 0 if met and not changed else 1


if __name__ == "__main__":
    raise SystemExit(main())
