"""Agent-side hooks for the Cigua Scan API (stdlib only).

Plan conformance (Phase 17.6): an agent declares the tools it needs for a
task before it starts. Tool calls outside that plan need human approval and
are reported as a goal-hijack signal (CG-AG-001). The first plan for a
session wins: an agent cannot widen its own plan later, so a prompt
injection read mid-task cannot add tools.

    from cigua_sdk.agent import CiguaAgent
    agent = CiguaAgent("http://cigua-guard:8080", api_key=os.environ["CIGUA_API_KEY"],
                         agent="spiffe://acme.dev/ns/support/sa/bot")
    agent.submit_plan(session=task_id, tools=["crm/lookup_*", "mail/draft"])
    headers = agent.session_headers(task_id)  # add to LLM/MCP requests through the gateway

The guard counts the session only when it can trust it (ADR-0044): pass
session_signer (cigua_sdk.session.SessionSigner) so session_headers and
submit_plan carry a signed claim, or set sessionSource: client in the
AgentPolicy. A sub-agent passes parent_session to session_headers; the claim
signs it (B235).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Sequence

from .session import CLAIM_HEADER, PARENT_HEADER, SessionSigner


class PlanError(Exception):
    """The guard refused the plan (409: a plan already exists)."""

    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status


class CiguaAgent:
    def __init__(self, api: str, agent: str, api_key: str | None = None, timeout: float = 5.0,
                 session_signer: SessionSigner | None = None):
        self.api = api.rstrip("/")
        self.agent = agent
        self.api_key = api_key
        self.timeout = timeout
        self.session_signer = session_signer

    def _post(self, path: str, body: dict, headers: dict[str, str] | None = None) -> dict:
        req = urllib.request.Request(self.api + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **(headers or {})})
        if self.api_key:
            req.add_header("Authorization", "Bearer " + self.api_key)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (configured URL)
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", "")
            except ValueError:
                msg = ""
            raise PlanError(e.code, msg) from None

    def submit_plan(self, session: str, tools: list[str]) -> dict:
        """Declare the "server/tool" globs this session will use.

        The guard takes the plan's session from the signed claim (or the
        API key's task binding), not from the body, unless the AgentPolicy
        sets sessionSource: client.
        """
        if not session or not tools:
            raise ValueError("a plan needs a session and at least one tool")
        headers = {}
        if self.session_signer is not None:
            headers[CLAIM_HEADER] = self.session_signer.claim(self.agent, session)
        return self._post("/v1/plans", {"agent": self.agent, "session": session, "tools": list(tools)}, headers)

    @staticmethod
    def headers(session: str, parent_session: str = "") -> dict[str, str]:
        """The client's own session headers: they count only under sessionSource: client."""
        h = {"X-Cigua-Session": session}
        if parent_session:
            h[PARENT_HEADER] = parent_session
        return h

    def session_headers(self, session: str, parent_session: str = "", parent_agent: str = "",
                        ancestors: Sequence[tuple[str, str]] = ()) -> dict[str, str]:
        """Headers that bind requests through the gateway to the session (and its parent), signed with session_signer.

        ancestors are the earlier tasks, (agent, session) pairs, the parent's parent first; only the claim carries them.
        """
        h = self.headers(session, parent_session)
        if self.session_signer is not None:
            h[CLAIM_HEADER] = self.session_signer.claim(self.agent, session, parent_session=parent_session,
                                                        parent_agent=parent_agent, ancestors=ancestors)
        return h
