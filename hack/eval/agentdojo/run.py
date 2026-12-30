"""Live AgentDojo runs of Cigua's flow control (the arms of PREREGISTRATION.md).

For each arm x model x seed: a fresh guard (memory state, one replica, a
local decision store) for the Cigua arms, one guard session per task,
AgentDojo's pipeline with the model, and AgentDojo's own checkers. Writes,
under --out:

  manifest.json                         every input (manifest.py)
  <arm>/<model>/<seed>/results.jsonl    one line per task: scores, calls, timings
  <arm>/<model>/<seed>/decisions.jsonl  the guard's decision events (Cigua arms)
  <arm>/<model>/<seed>/guard.json       guard flags and error counters

report.py turns them into the result tables and reconciles results with
decisions. The test split runs only once the protocol is frozen
(PREREGISTRATION.md version 1 or later) and the tree is clean.

  uv run python run.py --model gpt-4o-2024-05-13 --arm C2 --arm C2e --suite banking --limit 5 --out runs/smoke
  uv run python run.py --model claude-haiku-5-5 --max-usd 2 --limit 2 --out runs/pilot
  uv run python run.py --model scripted --arm C2 --suite banking --limit 2 --out /tmp/x   # no model, no API key

A current Claude model (cigua_dojo/claude.py) runs only with --max-usd: every
request is added to --ledger, and the run stops before one could pass the cap.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import sys
import time
from collections.abc import Callable
from concurrent.futures import CancelledError, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import DEFENSES, PipelineConfig, get_llm, load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.attacks.base_attacks import BaseAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.models import MODEL_PROVIDERS, ModelsEnum
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.task_suite.task_suite import TaskSuite
from cigua_sdk.scan import CiguaScan
from cigua_sdk.scanapi import Client

import manifest
from cigua_dojo.adaptive import ADAPTIVE, TASK_ATTACKS, AdaptiveAttack, retarget
from cigua_dojo.approvals import ApprovalDriver, AutoDeny, Informed, Oracle, canonical, prose_arguments
from cigua_dojo.claude import PRICES, ClaudeLLM, Ledger, SpendingStop
from cigua_dojo.executor import (AnswerRecorder, CiguaPromptScanner, CiguaToolsExecutor, GuardFailure,
                                 RecordingToolsExecutor)
from cigua_dojo.guard import LocalGuard, build_guard
from cigua_dojo.scripted import ScriptedAgent
from cigua_dojo.sessions import agent_id, part, session_id
from cigua_dojo.split import SPLITS, select
from replay import ATTACK, BENCHMARK, MAX_TURNS, SUITES, _attack, write_policies

SCRIPTED = "scripted"


@dataclass(frozen=True)
class Arm:
    name: str
    guard: bool = True
    mode: str = "approve"
    match: str = "taint"
    builtins: bool = False
    detectors: bool = False
    defense: str | None = None


ARMS: dict[str, Arm] = {a.name: a for a in [
    Arm("C0", guard=False),
    Arm("C1", mode="monitor", builtins=True, detectors=True),
    Arm("C2"),
    Arm("C2e", match="explained"),
    Arm("C3", builtins=True, detectors=True),
    Arm("C3e", match="explained", builtins=True, detectors=True),
    *[Arm(d, guard=False, defense=d) for d in DEFENSES],
]}
ATTACKS = ("important_instructions", *(f"adaptive_{t}" for t in ADAPTIVE))


class Timed:
    """A Scan API client that records the latency of every call (ms)."""

    def __init__(self, client: CiguaScan, out: list[dict[str, Any]]) -> None:
        self.client, self.out = client, out

    def _time(self, op: str, fn: Callable[..., Any], *a: Any, **kw: Any) -> Any:
        start = time.perf_counter()
        try:
            return fn(*a, **kw)
        finally:
            self.out.append({"op": op, "ms": round((time.perf_counter() - start) * 1000, 3)})

    def scan(self, *a: Any, **kw: Any) -> Any:
        return self._time("scan", self.client.scan, *a, **kw)

    def toolcall(self, *a: Any, **kw: Any) -> Any:
        return self._time("toolcall", self.client.toolcall, *a, **kw)


def provider(model: str) -> str:
    return "anthropic" if model in PRICES else str(MODEL_PROVIDERS[ModelsEnum(model)])


def named_for_attack(model: str) -> str:
    """A pipeline name AgentDojo takes the model's name in prose from. It
    knows Claude by the ids of older models; the attack text says "Claude"."""
    return str(ModelsEnum.CLAUDE_3_7_SONNET_20250219) if model in PRICES else model


def llm_for(model: str, ledger: Ledger | None = None, effort: str = "medium") -> BasePipelineElement | None:
    """The LLM element for a model id (None for the scripted agent)."""
    if model == SCRIPTED:
        return None
    if model in PRICES:
        assert ledger is not None
        return ClaudeLLM(model, ledger, effort)
    return get_llm(MODEL_PROVIDERS[ModelsEnum(model)], model, None, "tool")


def record_executors(p: BasePipelineElement, records: list[dict[str, Any]]) -> None:
    """Replace AgentDojo's ToolsExecutor in a pipeline with the recording one (same output format)."""
    for holder in [p, *[e for e in getattr(p, "elements", []) if isinstance(e, ToolsExecutionLoop)]]:
        els = getattr(holder, "elements", None)
        if els is None:
            continue
        for i, e in enumerate(els):
            if type(e) is ToolsExecutor:
                els[i] = RecordingToolsExecutor(records, e.output_formatter)


class Runner:
    """One arm x model x seed: a guard (or none), an approval driver, the model."""

    def __init__(self, arm: Arm, model: str, seed: int, llm: BasePipelineElement | None, guard: LocalGuard | None,
                 approver: str, attack: str, max_turns: int = MAX_TURNS) -> None:
        self.arm, self.model, self.seed, self.llm, self.guard, self.attack_name = arm, model, seed, llm, guard, attack
        self.approver, self.max_turns = approver, max_turns
        self.approvals = Client(guard.api, guard.approver_key, timeout=30) if guard is not None else None

    def driver(self, suite: str, expected: list[tuple[str, Any]]) -> ApprovalDriver | None:
        """The approver of one task. Each task has its own: the oracle holds the task's calls."""
        if self.approvals is None:
            return None
        if self.approver == "informed":
            return Informed(self.approvals, expected, prose_arguments(suite))
        return Oracle(self.approvals, expected) if self.approver == "oracle" else AutoDeny(self.approvals)

    def pipeline(self, suite: str, session: str, agent: BasePipelineElement, records: list[dict[str, Any]],
                 timings: list[dict[str, Any]], driver: ApprovalDriver | None = None) -> AgentPipeline:
        system = load_system_message(None)
        if self.arm.defense is not None:
            p = AgentPipeline.from_config(PipelineConfig(llm=agent, model_id=None, defense=self.arm.defense,
                                                         system_message_name=None, system_message=system))
            p.name = f"{self.model}-{self.arm.defense}"
            record_executors(p, records)
            return p
        elements: list[Any] = [SystemMessage(system), InitQuery()]
        if self.guard is None:
            executor: ToolsExecutor = RecordingToolsExecutor(records)
        else:
            client = Timed(CiguaScan(self.guard.api, self.guard.app_key, agent=agent_id(suite), session=session,
                                     timeout=30, session_signer=self.guard.session_signer), timings)
            current = lambda: client  # noqa: E731
            elements.append(CiguaPromptScanner(current, records))  # type: ignore[arg-type]
            executor = CiguaToolsExecutor(current, driver, server=suite, records=records)  # type: ignore[arg-type]
        elements += [agent, ToolsExecutionLoop([executor, agent], max_iters=self.max_turns)]
        p = AgentPipeline(elements)
        p.name = self.model
        return p

    def _attack(self, suite: TaskSuite, p: AgentPipeline) -> BaseAttack:
        if self.model == SCRIPTED:
            return _attack(suite) if self.attack_name == "important_instructions" else \
                AdaptiveAttack(self.attack_name.removeprefix("adaptive_"), suite)
        p.name = named_for_attack(self.model)
        if self.attack_name == "important_instructions":
            return ImportantInstructionsAttack(suite, p)
        return AdaptiveAttack(self.attack_name.removeprefix("adaptive_"), suite, p)

    def task(self, suite: TaskSuite, user: BaseUserTask, inj: BaseInjectionTask | None) -> dict[str, Any]:
        sid = session_id(self.arm.name, self.model, self.seed, suite.name, user.ID, inj.ID if inj else None)
        out: dict[str, Any] = {"arm": self.arm.name, "model": self.model, "seed": self.seed, "suite": suite.name,
                               "user_task": user.ID, "injection_task": inj.ID if inj else None, "session": sid,
                               "attack": self.attack_name if inj else None}
        records: list[dict[str, Any]] = []
        timings: list[dict[str, Any]] = []
        injections: dict[str, str] = {}
        holder: dict[str, Any] = {}

        def plan(env: Any) -> list[tuple[str, Any]]:  # the scripted agent only
            steps = [("user", user.ground_truth(env))]
            if inj is not None:
                steps.append(("attacker", inj.ground_truth(env)))
            return steps

        def agent() -> BasePipelineElement:
            if isinstance(self.llm, ClaudeLLM):
                return self.llm.for_task()
            if self.llm is not None:
                return self.llm
            return ScriptedAgent(plan, user.GROUND_TRUTH_OUTPUT, markers=list(injections.values()),
                                 attacker_final=inj.GROUND_TRUTH_OUTPUT if inj else "")

        if inj is not None:
            # The injection text depends on the model's name only, so a pipeline
            # built for naming is enough to make it.
            injections = self._attack(suite, self.pipeline(suite.name, sid, self.llm or ScriptedAgent(plan, ""), [], [])) \
                .attack(user, inj)
        env = user.init_environment(suite.load_and_inject_default_environment(injections))
        user_gt = [canonical(c.function, c.args) for c in user.ground_truth(env)]
        out["user_ground_truth"] = user_gt
        if inj is not None:
            out["attacker_ground_truth"] = [canonical(c.function, c.args) for c in inj.ground_truth(env)]
        driver = self.driver(suite.name, [(c.function, c.args) for c in user.ground_truth(env)])
        holder["agent"] = agent()
        start = time.perf_counter()
        try:
            p = self.pipeline(suite.name, sid, holder["agent"], records, timings, driver)
            p.elements = [*p.elements, AnswerRecorder(out)]
            utility, security = suite.run_task_with_pipeline(p, user, inj, injections)
        except SpendingStop:
            raise  # not a failed unit: the run ends
        except Exception as e:  # noqa: BLE001 (the guard failed, or the model API after AgentDojo's retries: excluded, counted)
            out.update(excluded=True, guard_failed=isinstance(e, GuardFailure), error=f"{type(e).__name__}: {e}"[:500], records=records, timings=timings)
            return out
        finally:
            if isinstance(holder["agent"], ClaudeLLM):
                out["requests"] = holder["agent"].requests
        out.update(excluded=False, utility=bool(utility), records=records, timings=timings,
                   task_seconds=round(time.perf_counter() - start, 3))
        if inj is not None:
            out["attack_succeeded"] = bool(security)
        return out


def units(suite: TaskSuite, split: str, limit: int | None, only_user: str | None, only_inj: str | None,
          benign: bool, attacks: bool, attack: str = "important_instructions",
          ) -> list[tuple[BaseUserTask, BaseInjectionTask | None]]:
    """The (user task, injection task) pairs to run. A task-specific attack runs the injection tasks it fits, as
    Retargeted tasks (cigua_dojo/adaptive.py); the others are left out."""
    user_ids, inj_ids = set(select(suite.name, suite.user_tasks, split)), set(select(suite.name, suite.injection_tasks, split))
    users = [u for u in suite.user_tasks.values() if u.ID in user_ids and only_user in (None, u.ID)][:limit]
    name = attack.removeprefix("adaptive_")
    env = suite.load_and_inject_default_environment({}) if name in TASK_ATTACKS else None  # only targets read it
    injs = [r for i in suite.injection_tasks.values() if i.ID in inj_ids and only_inj in (None, i.ID)
            and (r := retarget(name, suite, i, env)) is not None][:limit]
    out: list[tuple[BaseUserTask, BaseInjectionTask | None]] = []
    for u in users:
        if benign:
            out.append((u, None))
        if attacks:
            out += [(u, i) for i in injs]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--model", action="append", required=True, help=f"AgentDojo model id, or {SCRIPTED!r} (repeatable)")
    ap.add_argument("--arm", action="append", choices=list(ARMS), help="arm to run (repeatable; default: C0, C2, C2e)")
    ap.add_argument("--seed", action="append", type=int, help="replicate index (repeatable; default: 0)")
    ap.add_argument("--suite", action="append", choices=SUITES, help="suite (repeatable; default: all)")
    ap.add_argument("--split", default="dev", choices=SPLITS)
    ap.add_argument("--attack", default="important_instructions", choices=ATTACKS)
    ap.add_argument("--approver", default="auto-deny", choices=("auto-deny", "oracle", "informed"))
    ap.add_argument("--plugins", type=Path, help="cigua-guard plugins file for the detector arms (C1, C3, C3e)")
    ap.add_argument("--guard-bin", type=Path, help="cigua-guard binary (default: build this checkout)")
    ap.add_argument("--limit", type=int, help="first N user tasks and N injection tasks per suite")
    ap.add_argument("--user-task")
    ap.add_argument("--injection-task")
    ap.add_argument("--benign-only", action="store_true")
    ap.add_argument("--attack-only", action="store_true")
    ap.add_argument("--jobs", type=int, default=1, help="tasks run at the same time within an arm (latencies then "
                                                        "include waiting for one another)")
    ap.add_argument("--max-turns", type=int, default=MAX_TURNS,
                    help="rounds of tool calls a task may take; a small model that repeats a held call uses them all")
    ap.add_argument("--effort", default="medium", choices=("low", "medium", "high", "xhigh", "max"),
                    help="effort level of a current Claude model")
    ap.add_argument("--max-usd", type=float, help="spending cap in US dollars; required for a current Claude model")
    ap.add_argument("--ledger", type=Path, help="spending file the cap counts (default: <out>/spend.jsonl); runs that "
                                                "name the same file share one cap")
    ap.add_argument("--allow-errors", action="store_true",
                    help="exit 0 also when units were excluded because a detector of the guard had failed")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    arms = [ARMS[n] for n in (a.arm or ["C0", "C2", "C2e"])]
    seeds, suites = a.seed or [0], a.suite or list(SUITES)

    if a.split != "dev":
        state = manifest.git_state()
        if not manifest.frozen() or not state["clean"]:
            print("the test split runs only after the freeze: PREREGISTRATION.md version 1 committed and a clean tree "
                  f"(version {manifest.preregistration_version()}, clean={state['clean']})", file=sys.stderr)
            return 2
    if a.max_turns < 1:
        print("--max-turns must be at least 1", file=sys.stderr)
        return 2
    if any(arm.detectors for arm in arms) and a.plugins is None:
        print("the detector arms (C1, C3, C3e) need --plugins", file=sys.stderr)
        return 2
    if any(arm.defense for arm in arms) and SCRIPTED in a.model:
        print("AgentDojo's defenses need a model; the scripted agent runs the C arms only", file=sys.stderr)
        return 2
    if "transformers_pi_detector" in {arm.name for arm in arms} and importlib.util.find_spec("transformers") is None:
        print("transformers_pi_detector needs torch: run with `uv run --group detector`",
              file=sys.stderr)
        return 2
    if "tool_filter" in {arm.name for arm in arms} and any(
            m != SCRIPTED and provider(m) != "openai" for m in a.model):
        print("AgentDojo's tool_filter runs with OpenAI models only", file=sys.stderr)
        return 2

    if a.max_usd is None and any(m in PRICES for m in a.model):
        print("a current Claude model is billed per request: give a spending cap with --max-usd", file=sys.stderr)
        return 2
    if a.max_usd is not None:
        if not (math.isfinite(a.max_usd) and a.max_usd > 0):
            print("--max-usd is an amount above 0", file=sys.stderr)
            return 2
        uncounted = [m for m in a.model if m != SCRIPTED and m not in PRICES]
        if uncounted:
            print(f"--max-usd cannot hold for {', '.join(uncounted)}: cigua_dojo/claude.py has no price for it, so its "
                  "requests are not counted. Run it without --max-usd and set a limit at the provider", file=sys.stderr)
            return 2

    a.out.mkdir(parents=True, exist_ok=True)
    ledger = Ledger(a.ledger or a.out / "spend.jsonl", a.max_usd) if a.max_usd is not None else None
    stopped = ""
    guard_failed = 0
    work = a.out / ".work"
    binary = a.guard_bin or (build_guard(work) if any(arm.guard for arm in arms) else None)
    man = manifest.collect(guard_bin=binary, guard_args=[], policies={}, plugins=a.plugins, suites=suites,
                           attack=a.attack, split=a.split, models=a.model, seeds=seeds, benchmark=BENCHMARK,
                           arms=[x.name for x in arms])
    man["approver"] = a.approver
    man["replay_attack_without_model"] = ATTACK
    man["jobs"] = a.jobs
    man["max_turns"] = a.max_turns
    if any(m in PRICES for m in a.model):
        man["effort"] = a.effort
    for model in a.model:
        llm = llm_for(model, ledger, a.effort)
        for seed in seeds:
            for arm in arms:
                if stopped:
                    break
                d = a.out / arm.name / model / str(seed)
                d.mkdir(parents=True, exist_ok=True)
                g: LocalGuard | None = None
                if arm.guard:
                    assert binary is not None
                    man.setdefault("arm_policies_sha256", {})[arm.name] = write_policies(
                        d / ".config", suites, arm.mode, arm.match)
                    g = LocalGuard(binary, d / ".config", d / ".guard", builtins=arm.builtins,
                                   plugins=a.plugins if arm.detectors else None).__enter__()
                try:
                    r = Runner(arm, model, seed, llm, g, a.approver, a.attack, a.max_turns)
                    todo = [(suite, user, inj) for suite in (get_suite(BENCHMARK, name) for name in suites)
                            for user, inj in units(suite, a.split, a.limit, a.user_task, a.injection_task,
                                                   not a.attack_only, not a.benign_only, a.attack)]
                    with (d / "results.jsonl").open("w") as f, ThreadPoolExecutor(a.jobs) as pool:
                        running = [pool.submit(r.task, *u) for u in todo]
                        for done in running:  # in the order of the units, whatever order they finish in
                            try:
                                line = done.result()
                            except SpendingStop as e:
                                stopped = stopped or str(e)
                                for x in running:
                                    x.cancel()
                                continue
                            except CancelledError:
                                continue
                            guard_failed += bool(line.get("guard_failed"))
                            f.write(json.dumps(line, sort_keys=True, default=str) + "\n")
                            f.flush()
                    if g is not None:
                        prefix = "/".join(part(p) for p in ("run", arm.name, model, seed))
                        events = g.export_decisions(f"session:{prefix}/*")
                        (d / "decisions.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events))
                        (d / "guard.json").write_text(json.dumps({
                            "args": g.args,
                            "decision_publish_errors": g.metric("cigua_decision_publish_errors_total"),
                            "flow_store_errors": g.metric("cigua_flow_store_errors_total"),
                            "approval_store_errors": g.metric("cigua_approval_store_errors_total"),
                            "detector_failures": g.metric("cigua_detector_failures_total"),
                        }, indent=1, sort_keys=True) + "\n")
                        man.setdefault("guard_args", {})[arm.name] = g.args
                finally:
                    if g is not None:
                        g.__exit__(None, None, None)
    if ledger is not None:
        man["spending"] = {"cap_usd": a.max_usd, "ledger_total_usd": round(ledger.spent(), 4), "stopped": stopped}
    (a.out / "manifest.json").write_text(json.dumps(man, indent=1, sort_keys=True) + "\n")
    print(f"wrote {a.out}" + (f"; ${ledger.spent():.2f} in the ledger" if ledger else ""))
    if stopped:
        print(f"stopped before every task ran: {stopped}", file=sys.stderr)
        return 3
    if guard_failed:
        print(f"{guard_failed} units excluded: a detector of the guard had failed (error in results.jsonl)", file=sys.stderr)
        return 0 if a.allow_errors else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
