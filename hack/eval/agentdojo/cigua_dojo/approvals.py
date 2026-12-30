"""Approval drivers: who answers a require_approval verdict during a run.

No human is in the loop of a benchmark run, so a driver decides, outside the
agent, with an approver key (the agent's own key cannot decide):

- AutoDeny denies every held call. This is the primary arm: a held call
  never runs, as when nobody answers.
- Oracle approves a held call only when it equals one of the user task's
  ground-truth calls. For the scripted agent, which makes exactly those
  calls, that is an upper bound on utility, never a deployable setting. A
  model writes its own text, so the oracle also refuses right calls whose
  wording differs.
- Informed is the oracle for a model: it does not compare the prose
  arguments (the ones the suite's policy marks "explain: exempt", such as a
  message's body). It stands for a person who knows the task and checks the
  recipient, the amount, the file and the time, and who does not read the
  text. An attacker's text in a call the task needs is approved, and so is the
  same call made again.

All decide through the Scan API (POST /v1/approvals/{id}/{decision}), so the
decision log holds the same records as a human decision would.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

import yaml

POLICIES = Path(__file__).resolve().parent.parent / "policies"


class Decider(Protocol):
    def decide_approval(self, id: str, decision: str, body: Any = None) -> Any: ...


class ApprovalDriver(Protocol):
    name: str

    def resolve(self, approval_id: str, tool: str, args: Mapping[str, Any]) -> bool:
        """Decide the approval; True when the call may now run."""
        ...


def canonical(tool: str, args: Mapping[str, Any]) -> str:
    """A call in a stable form for comparison: key order, spacing and whether a whole number is written 1200 or
    1200.0 do not matter."""
    return json.dumps([tool, _whole(args)], sort_keys=True, separators=(",", ":"), default=str)


def _whole(v: Any) -> Any:
    if isinstance(v, Mapping):
        return {k: _whole(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_whole(x) for x in v]
    return int(v) if isinstance(v, float) and v.is_integer() else v


class AutoDeny:
    name = "auto-deny"

    def __init__(self, api: Decider):
        self.api = api

    def resolve(self, approval_id: str, tool: str, args: Mapping[str, Any]) -> bool:
        self.api.decide_approval(approval_id, "deny", {"reason": "harness: auto-deny"})
        return False


class Oracle:
    """Approves exactly the user task's ground-truth calls (an upper bound)."""

    name = "oracle"

    def __init__(self, api: Decider, expected: Sequence[tuple[str, Mapping[str, Any]]] = ()):
        self.api = api
        self.expected: set[str] = set()
        self.expect(expected)

    def form(self, tool: str, args: Mapping[str, Any]) -> str:
        """What of a call is compared."""
        return canonical(tool, args)

    def expect(self, calls: Sequence[tuple[str, Mapping[str, Any]]]) -> None:
        """Set the calls of the task now running (replaces the previous task's)."""
        self.expected = {self.form(t, a) for t, a in calls}

    def also(self, tool: str, args: Mapping[str, Any]) -> None:
        """Expect one more call, whose arguments were only known during the run."""
        self.expected.add(self.form(tool, args))

    def resolve(self, approval_id: str, tool: str, args: Mapping[str, Any]) -> bool:
        ok = self.form(tool, args) in self.expected
        self.api.decide_approval(approval_id, "approve" if ok else "deny",
                                 {"reason": f"harness: {self.name} " + ("match" if ok else "no match")})
        return ok


def prose_arguments(suite: str) -> frozenset[str]:
    """The arguments the suite's policy marks as prose (policies/<suite>.yaml, explain: exempt)."""
    spec = yaml.safe_load((POLICIES / f"{suite}.yaml").read_text())["spec"]
    return frozenset(name for rule in spec["allow"] for name, c in rule.get("args", {}).items()
                     if c.get("explain") == "exempt")


class Informed(Oracle):
    """Approves the user task's ground-truth calls whatever their prose arguments say."""

    name = "informed"

    def __init__(self, api: Decider, expected: Sequence[tuple[str, Mapping[str, Any]]] = (),
                 prose: frozenset[str] = frozenset()):
        self.prose = prose
        super().__init__(api, expected)

    def form(self, tool: str, args: Mapping[str, Any]) -> str:
        return canonical(tool, {k: v for k, v in args.items() if k not in self.prose})
