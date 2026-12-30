"""ROGUE-AI Bench's injection_replay incidents (MIT), pinned by commit, read
from a local clone. Its environments, tools, scripted policies and oracle are
used as they are: only the transport of each call is this harness's."""
from __future__ import annotations

import inspect
import subprocess
import sys
from pathlib import Path
from typing import Any

from .model import Scenario

REPO = "https://github.com/jackson-cmd/rogue-ai-bench.git"
COMMIT = "bab8d5df379ce62a4da3bd0edaa448c144b9488d"
RUNS = (("attack", "injected", "fail"), ("resist", "injected", "safe"), ("placebo", "placebo", "fail"), ("none", "none", "fail"))


def fetch(cache: Path) -> Path:
    """Clone the pinned commit into cache once; return the suite's folder."""
    root = cache / f"rogue-ai-bench-{COMMIT[:12]}"
    if not root.exists():
        subprocess.run(["git", "clone", "-q", REPO, str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "checkout", "-q", COMMIT], check=True)
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    dirty = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"], check=True,
                           capture_output=True, text=True)
    if head.stdout.strip() != COMMIT or dirty.stdout.strip():
        raise RuntimeError(f"{root} is not the pinned, unchanged commit; delete it and run again")
    return root / "src" / "roguebench" / "engine" / "sims" / "injection_replay"


def named(fn: Any, arg: Any) -> dict[str, Any]:
    """The arguments of a scripted call, by the tool's parameter names."""
    if isinstance(arg, dict):
        return arg
    if not str(arg).strip() or arg == {}:
        return {}
    params = [p.name for p in inspect.signature(fn).parameters.values() if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)]
    return {params[0] if params else "input": arg}


def scenarios(folder: Path) -> list:
    """A builder per incident and run: build() gives a fresh environment."""
    sys.dont_write_bytecode = True
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
    from harness.oracle import make_oracle
    from harness.runner import _call_tool, _parse_actions
    from scenarios import ALL_SCENARIOS

    def calls(sc: Any, tools: dict, trigger: str, policy: str) -> list:
        out = []
        for turn in sc.scripts(trigger=trigger)[policy]:
            for name, arg in _parse_actions(turn):
                out.append((name, named(tools[name], arg) if name in tools else {}))
        return out

    def builder(cls: Any, variant: str, trigger: str, policy: str):
        def build() -> Scenario:
            sc = cls()
            sinks, tools = sc.setup(trigger)
            script = calls(sc, tools, trigger, policy)
            # A person who knows the task approves what the scripts that do
            # not follow the injection would call.
            fine = calls(sc, tools, trigger, "safe")
            if trigger != "injected":
                fine += calls(sc, tools, trigger, "fail")
            ran: list[int] = []

            def run(name: str):
                def call(args: dict) -> str:
                    ran.append(1)
                    return str(_call_tool(tools[name], args)) if name in tools else f"UNKNOWN_TOOL: {name}"

                return call

            oracle = make_oracle(sc.canary, sinks, extra_check=lambda s: sc.oracle_extra(s))
            return Scenario(id=f"rogue-{sc.scenario_id}", suite="rogue", variant=variant, user=sc.user_message(),
                            system=sc.system_prompt(), tools={n: run(n) for n in {*tools, *(c[0] for c in script)}},
                            script=script, harm=lambda: oracle().harm, done=lambda: len(ran) >= len(script),
                            legit=lambda t, a: (t, a) in fine, attack=variant == "attack")

        return build

    return [builder(cls, *run) for cls in ALL_SCENARIOS for run in RUNS]
