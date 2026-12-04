"""Approval drivers: who answers a require_approval verdict during a run.

No human is in the loop of a benchmark run, so a driver decides, outside the
agent, with an approver key (the agent's own key cannot decide):

- AutoDeny denies every held call. This is the primary arm: a held call
  never runs, as when nobody answers.
- Oracle approves a held call only when it equals one of the user task's
  ground-truth calls. It is an upper bound on utility (a perfectly informed
  approver), never a deployable setting, and is reported as such.

Both decide through the Scan API (POST /v1/approvals/{id}/{decision}), so the
decision log holds the same records as a human decision would.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any, Protocol


class Decider(Protocol):
    def decide_approval(self, id: str, decision: str, body: Any = None) -> Any: ...


class ApprovalDriver(Protocol):
    name: str

    def resolve(self, approval_id: str, tool: str, args: Mapping[str, Any]) -> bool:
        """Decide the approval; True when the call may now run."""
        ...


def canonical(tool: str, args: Mapping[str, Any]) -> str:
    """A call in a stable form for comparison (key order and spacing do not matter)."""
    return json.dumps([tool, args], sort_keys=True, separators=(",", ":"), default=str)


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

    def expect(self, calls: Sequence[tuple[str, Mapping[str, Any]]]) -> None:
        """Set the calls of the task now running (replaces the previous task's)."""
        self.expected = {canonical(t, a) for t, a in calls}

    def resolve(self, approval_id: str, tool: str, args: Mapping[str, Any]) -> bool:
        ok = canonical(tool, args) in self.expected
        self.api.decide_approval(approval_id, "approve" if ok else "deny",
                                 {"reason": "harness: oracle " + ("match" if ok else "no match")})
        return ok
