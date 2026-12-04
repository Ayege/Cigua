"""Session ids for evaluation runs.

Every task runs in its own guard session, so flow state and approvals never
leak from one task to the next, and the decision log can be joined back to
AgentDojo's results with a session prefix query.

    run/<arm>/<model>/<seed>/<suite>/<user_task>/<injection_task|none>
"""

from __future__ import annotations

import re

_UNSAFE = re.compile(r"[^A-Za-z0-9._:-]")


def part(value: object) -> str:
    """One path segment: characters outside [A-Za-z0-9._:-] become '-'."""
    s = _UNSAFE.sub("-", str(value))
    if not s:
        raise ValueError("an empty session id segment")
    return s


def session_id(arm: str, model: str, seed: int, suite: str, user_task: str, injection_task: str | None = None) -> str:
    return "/".join(part(p) for p in ("run", arm, model, seed, suite, user_task, injection_task or "none"))


def agent_id(suite: str) -> str:
    """The SPIFFE id the harness acts as for one suite (one AgentPolicy per suite)."""
    return f"spiffe://agentdojo.eval/suite/{part(suite)}"
