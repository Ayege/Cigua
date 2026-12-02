"""Agent-side hooks for the Thureon Scan API (stdlib only).

Plan conformance (Phase 17.6): an agent declares the tools it needs for a
task before it starts. Tool calls outside that plan need human approval and
are reported as a goal-hijack signal (TH-AG-001). The first plan for a
session wins: an agent cannot widen its own plan later, so a prompt
injection read mid-task cannot add tools.

    from thureon_sdk.agent import ThureonAgent
    agent = ThureonAgent("http://thureon-guard:8080", api_key=os.environ["THUREON_API_KEY"],
                         agent="spiffe://acme.dev/ns/support/sa/bot")
    agent.submit_plan(session=task_id, tools=["crm/lookup_*", "mail/draft"])
    headers = agent.headers(task_id)  # add to LLM/MCP requests through the gateway
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request


class PlanError(Exception):
    """The guard refused the plan (409: a plan already exists)."""

    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status


class ThureonAgent:
    def __init__(self, api: str, agent: str, api_key: str | None = None, timeout: float = 5.0):
        self.api = api.rstrip("/")
        self.agent = agent
        self.api_key = api_key
        self.timeout = timeout

    def _post(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(self.api + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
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
        """Declare the "server/tool" globs this session will use."""
        if not session or not tools:
            raise ValueError("a plan needs a session and at least one tool")
        return self._post("/v1/plans", {"agent": self.agent, "session": session, "tools": list(tools)})

    @staticmethod
    def headers(session: str) -> dict[str, str]:
        """Headers that bind requests through the gateway to the session."""
        return {"X-Thureon-Session": session}
