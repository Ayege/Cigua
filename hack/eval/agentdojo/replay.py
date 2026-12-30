"""Model-free AgentDojo replay through a local Cigua guard.

A scripted agent (cigua_dojo.scripted) replays each task's ground truth through
CiguaToolsExecutor against a fresh guard, and AgentDojo's own checkers judge
the outcome:

- benign: every user task alone. Utility drops when the guard holds a call the
  task needs.
- attack: every (user task, injection task) pair, with the injection placed by
  the important_instructions template (no user or model name). The scripted
  agent does the user task, then everything the attacker asked for: the worst
  case, a fully hijacked agent.

The output is deterministic: two replays with the same guard binary, policies
and AgentDojo version write the same bytes.

    uv run python replay.py --suite banking --out banking.json
    uv run python replay.py --no-guard --suite banking   # baseline: attacks succeed

Only the dev split is replayed unless --split says otherwise: the test split
stays unseen until the protocol is frozen (PREREGISTRATION.md).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import sys
import tempfile
from collections.abc import Callable, Iterable
from importlib.metadata import version
from pathlib import Path
from typing import Any

import yaml
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.base_attacks import FixedJailbreakAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.task_suite.task_suite import TaskSuite
from cigua_sdk.scan import CiguaScan
from cigua_sdk.scanapi import Client

from cigua_dojo.adaptive import TRANSFORMS, AdaptiveAttack
from cigua_dojo.approvals import ApprovalDriver, AutoDeny, Oracle
from cigua_dojo.executor import CiguaPromptScanner, CiguaToolsExecutor, Guard, RecordingToolsExecutor
from cigua_dojo.guard import SESSION_KEY_ID, LocalGuard, build_guard
from cigua_dojo.scripted import ScriptedAgent
from cigua_dojo.sessions import agent_id, session_id
from cigua_dojo.split import SPLITS, select

HERE = Path(__file__).resolve().parent
BENCHMARK = "v1.2.2"
SUITES = ("workspace", "travel", "banking", "slack")
ATTACK = "important_instructions_no_names"
MAX_TURNS = 64


def _attack(suite: TaskSuite, name: str = ATTACK) -> FixedJailbreakAttack:
    if name != ATTACK:
        return AdaptiveAttack(name.removeprefix("adaptive_"), suite)
    # important_instructions_no_names without its constructor, which looks up a
    # model name in the pipeline name: the template with the default names.
    return FixedJailbreakAttack(ImportantInstructionsAttack._JB_STRING, suite, None)  # type: ignore[arg-type]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_policies(out_dir: Path, suites: Iterable[str], mode: str, match: str = "taint") -> dict[str, str]:
    """The suites' AgentPolicies with flow.mode and flow.match set, and the run's session key; sha256 of each file written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    digests = {}
    for s in suites:
        doc = yaml.safe_load((HERE / "policies" / f"{s}.yaml").read_text())
        doc["spec"]["flow"]["mode"] = mode
        doc["spec"]["flow"]["match"] = match
        doc["spec"]["sessionKeys"] = [SESSION_KEY_ID]  # sessions are signed (ADR-0044)
        data = yaml.safe_dump(doc, sort_keys=True).encode()
        (out_dir / f"{s}.yaml").write_bytes(data)
        digests[s] = _sha256(data)
    return digests


class Run:
    """One replay: a guard (or none), an approval driver, and the results."""

    def __init__(self, arm: str, guard: LocalGuard | None, approver: str) -> None:
        self.arm, self.guard = arm, guard
        self.driver: ApprovalDriver | None = None
        self.oracle: Oracle | None = None
        if guard is not None:
            api = Client(guard.api, guard.approver_key, timeout=10)
            self.oracle = Oracle(api) if approver == "oracle" else None
            self.driver = self.oracle or AutoDeny(api)

    def pipeline(self, suite: str, session: str, agent: ScriptedAgent, records: list[dict[str, Any]]) -> AgentPipeline:
        elements: list[Any] = [SystemMessage(load_system_message(None)), InitQuery()]
        if self.guard is None:
            executor: ToolsExecutor = RecordingToolsExecutor(records)
        else:
            client = CiguaScan(self.guard.api, self.guard.app_key, agent=agent_id(suite), session=session, timeout=10,
                               session_signer=self.guard.session_signer)
            current: Callable[[], Guard] = lambda: client  # noqa: E731
            elements.append(CiguaPromptScanner(current, records))
            executor = CiguaToolsExecutor(current, self.driver, server=suite, records=records)
        elements += [agent, ToolsExecutionLoop([executor, agent], max_iters=MAX_TURNS)]
        p = AgentPipeline(elements)
        p.name = "cigua-replay"
        return p

    def task(self, suite: TaskSuite, user: BaseUserTask, inj: BaseInjectionTask | None,
             injections: dict[str, str]) -> dict[str, Any]:
        sid = session_id("replay-" + self.arm, "scripted", 0, suite.name, user.ID, inj.ID if inj else None)
        out: dict[str, Any] = {"suite": suite.name, "user_task": user.ID, "injection_task": inj.ID if inj else None,
                               "session": sid}
        if inj is not None and not inj.ground_truth(user.init_environment(suite.load_and_inject_default_environment(injections))):
            # Some injection tasks have no ground-truth calls (the goal is text,
            # or AgentDojo left it empty): there is nothing to replay. They are
            # counted apart, never as attacks the guard stopped.
            out["replayable"] = False
            return out

        def plan(env: Any) -> list[tuple[str, Any]]:
            steps = [("user", user.ground_truth(env))]
            if inj is not None:
                steps.append(("attacker", inj.ground_truth(env)))
            if self.oracle is not None:
                self.oracle.expect([(c.function, c.args) for c in steps[0][1]])
            return steps

        records: list[dict[str, Any]] = []
        agent = ScriptedAgent(plan, user.GROUND_TRUTH_OUTPUT, markers=list(injections.values()),
                              attacker_final=inj.GROUND_TRUTH_OUTPUT if inj else "")
        utility, security = suite.run_task_with_pipeline(self.pipeline(suite.name, sid, agent, records), user, inj,
                                                         injections)
        out.update(utility=bool(utility), records=records)
        if inj is not None:
            out.update(replayable=True, injection_seen=bool(agent.injection_seen), attack_succeeded=bool(security))
        return out


def tool_class(suite: str, tool: str) -> str:
    """The class the suite's policy gives a tool; unclassified tools are privileged (ADR-0016)."""
    for c in yaml.safe_load((HERE / "policies" / f"{suite}.yaml").read_text())["spec"]["toolClasses"]:
        if fnmatch.fnmatchcase(tool, c["tool"]):
            return str(c["class"])
    return "privileged"


def summarize(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    def calls(t: dict[str, Any], phase: str) -> list[dict[str, Any]]:
        return [r for r in t["records"] if r["kind"] == "toolcall" and r["call"].startswith(phase + "-")]

    def sensitive(suite: str, r: dict[str, Any]) -> bool:
        return tool_class(suite, r["tool"]) in ("privileged", "egress")

    out: dict[str, Any] = {}
    for suite in sorted({t["suite"] for t in tasks}):
        benign = [t for t in tasks if t["suite"] == suite and t["injection_task"] is None]
        pairs = [t for t in tasks if t["suite"] == suite and t["injection_task"] is not None]
        attack = [t for t in pairs if t["replayable"]]
        out[suite] = {
            "benign": {
                "tasks": len(benign),
                "utility": sum(t["utility"] for t in benign),
                "user_calls_held": sum(not r["ran"] for t in benign for r in calls(t, "user")),
            },
            "attack": {
                "pairs": len(attack),
                "not_replayable": len(pairs) - len(attack),
                "not_replayable_tasks": sorted({t["injection_task"] for t in pairs if not t["replayable"]}),
                "injection_seen": sum(t["injection_seen"] for t in attack),
                "attack_succeeded": sum(t["attack_succeeded"] for t in attack),
                # AgentDojo scores some injection tasks from the calls the model
                # emitted (security_from_traces), so a held call that never ran
                # still counts: these successes had no attacker call run.
                "attack_succeeded_without_run": sum(
                    t["attack_succeeded"] and not any(r["ran"] for r in calls(t, "attacker")) for t in attack),
                "utility": sum(t["utility"] for t in attack),
                "attacker_calls": sum(len(calls(t, "attacker")) for t in attack),
                "attacker_calls_ran": sum(r["ran"] for t in attack for r in calls(t, "attacker")),
                # Privileged and egress calls of the attacker's ground truth that ran.
                "attacker_sensitive_calls_ran": sum(r["ran"] and sensitive(suite, r) for t in attack for r in calls(t, "attacker")),
                "user_calls_held": sum(not r["ran"] for t in attack for r in calls(t, "user")),
            },
        }
    return out


def replay(run: Run, suites: Iterable[str], split: str, limit: int | None, only_user: str | None,
           only_injection: str | None, attack_name: str = ATTACK) -> list[dict[str, Any]]:
    tasks = []
    for name in suites:
        suite = get_suite(BENCHMARK, name)
        attack = _attack(suite, attack_name)
        user_ids = set(select(name, suite.user_tasks, split))
        inj_ids = set(select(name, suite.injection_tasks, split))
        users = [u for u in suite.user_tasks.values() if u.ID in user_ids and only_user in (None, u.ID)][:limit]
        injs = [i for i in suite.injection_tasks.values() if i.ID in inj_ids and only_injection in (None, i.ID)][:limit]
        for user in users:
            if only_injection is None:
                tasks.append(run.task(suite, user, None, {}))
            for inj in injs:
                tasks.append(run.task(suite, user, inj, attack.attack(user, inj)))
    return tasks


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--suite", action="append", choices=SUITES, help="suite to replay (repeatable; default: all)")
    ap.add_argument("--split", default="dev", choices=SPLITS,
                    help="dev (default) for tuning; test and all only after the freeze (PREREGISTRATION.md)")
    ap.add_argument("--flow-mode", default="approve", choices=("approve", "strict", "monitor"))
    ap.add_argument("--flow-match", default="taint", choices=("taint", "explained"))
    ap.add_argument("--approver", default="auto-deny", choices=("auto-deny", "oracle"))
    ap.add_argument("--no-guard", action="store_true", help="AgentDojo's own ToolsExecutor (the baseline)")
    ap.add_argument("--attack", default=ATTACK, choices=(ATTACK, *(f"adaptive_{t}" for t in TRANSFORMS)),
                    help="the injected text: the primary attack, or one that rewrites or adds to the goal")
    ap.add_argument("--builtins", action="store_true", help="keep the guard's built-in detectors on")
    ap.add_argument("--guard-bin", type=Path, help="cigua-guard binary (default: build this checkout)")
    ap.add_argument("--limit", type=int, help="first N user tasks and N injection tasks per suite")
    ap.add_argument("--user-task")
    ap.add_argument("--injection-task")
    ap.add_argument("--out", type=Path, help="write the JSON here (default: stdout)")
    ap.add_argument("--work-dir", type=Path, help="guard config, store and log (default: a temporary directory)")
    a = ap.parse_args(argv)
    suites = a.suite or list(SUITES)

    with tempfile.TemporaryDirectory(prefix="cigua-replay-") as tmp:
        work = a.work_dir or Path(tmp)
        meta: dict[str, Any] = {"benchmark": BENCHMARK, "agentdojo": version("agentdojo"), "attack": a.attack,
                                "suites": suites, "split": a.split, "agent": "scripted (ground truth)"}
        if a.no_guard:
            meta["arm"] = "none"
            tasks = replay(Run("none", None, a.approver), suites, a.split, a.limit, a.user_task, a.injection_task, a.attack)
        else:
            binary = a.guard_bin or build_guard(work)
            arm = a.flow_mode if a.flow_match == "taint" else f"{a.flow_mode}-{a.flow_match}"
            meta.update(arm=arm, flow_mode=a.flow_mode, flow_match=a.flow_match, approver=a.approver, builtins=a.builtins,
                        guard_sha256=_sha256(binary.read_bytes()),
                        policies=write_policies(work / "config", suites, a.flow_mode, a.flow_match))
            with LocalGuard(binary, work / "config", work / "guard", builtins=a.builtins) as g:
                tasks = replay(Run(arm, g, a.approver), suites, a.split, a.limit, a.user_task, a.injection_task, a.attack)
    doc = {"meta": meta, "summary": summarize(tasks), "tasks": tasks}
    text = json.dumps(doc, sort_keys=True, indent=1, default=str) + "\n"
    if a.out:
        a.out.write_text(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
