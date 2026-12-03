"""Scan API client (stdlib only): API intercept for agent frameworks.

Network intercept (the gateway) needs no code. When an app or framework calls
the model or its tools directly, it can ask the guard instead:

    from cigua_sdk.scan import CiguaScan
    cigua = CiguaScan("http://cigua-guard:8080", api_key=os.environ["CIGUA_API_KEY"],
                      agent="spiffe://acme.dev/ns/support/sa/bot")
    v = cigua.scan("user text", direction="PROMPT")
    if v.blocked: ...
    text = v.redacted or "user text"

Every framework hook in cigua_sdk.integrations is a thin wrapper over this
client: the decision is the guard's (the same SecurityProfile, Rego and
detectors as the gateway), never the hook's.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT = "PROMPT", "RESPONSE", "TOOL_CALL", "TOOL_RESULT"


class CiguaBlocked(Exception):
    """Raised by hooks when the guard blocks (or requires approval)."""

    def __init__(self, verdict: "Verdict"):
        ids = ", ".join(verdict.fired) or "policy"
        super().__init__(f"Blocked by Cigua security policy ({ids})")
        self.verdict = verdict


class CiguaUnavailable(Exception):
    """The guard could not be reached or returned an error."""


@dataclass
class Verdict:
    action: str
    fired: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    redacted: str | None = None
    request_id: str = ""
    approval_id: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return self.action in ("block", "require_approval")

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> "Verdict":
        return cls(action=d.get("action", "allow"), fired=list(d.get("fired") or []), reasons=list(d.get("reasons") or []),
                   redacted=d.get("redacted"), request_id=d.get("request_id", ""), approval_id=d.get("approval_id", ""), raw=d)


class CiguaScan:
    """Client for POST /v1/scan and /v1/toolcall.

    fail_open decides what happens when the guard is unreachable: False
    (default) raises CiguaUnavailable, so the hook blocks; True returns an
    allow verdict with the error in reasons. Match the profile's failure mode.
    """

    def __init__(self, api: str, api_key: str | None = None, agent: str = "", route: str = "",
                 session: str = "", timeout: float = 5.0, fail_open: bool = False):
        self.api = api.rstrip("/")
        self.api_key = api_key
        self.agent = agent
        self.route = route
        self.session = session
        self.timeout = timeout
        self.fail_open = fail_open

    def _post(self, path: str, body: dict[str, Any]) -> Verdict:
        req = urllib.request.Request(self.api + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        if self.api_key:
            req.add_header("Authorization", "Bearer " + self.api_key)
        if self.session:
            req.add_header("X-Cigua-Session", self.session)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (configured URL)
                return Verdict.from_json(json.loads(r.read() or b"{}"))
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            if self.fail_open:
                return Verdict(action="allow", reasons=[f"cigua unavailable (fail open): {e}"])
            raise CiguaUnavailable(str(e)) from None

    def scan(self, content: str, direction: str = PROMPT, grounding: str = "", attributes: dict[str, str] | None = None) -> Verdict:
        """Inspect one piece of text in a direction (PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT)."""
        attrs = dict(attributes or {})
        if self.agent:
            attrs.setdefault("spiffe_id", self.agent)  # app.AttrAgent
        if self.session:
            attrs.setdefault("session", self.session)
        body: dict[str, Any] = {"content": content, "direction": direction, "attributes": attrs}
        if grounding:
            body["grounding_context"] = grounding
        if self.route:
            body["route"] = self.route
        return self._post("/v1/scan", body)

    def toolcall(self, tool: str, arguments: dict[str, Any] | None = None, server: str = "") -> Verdict:
        """Ask the agent's AgentPolicy whether a tool call may run."""
        body: dict[str, Any] = {"agent": self.agent, "server": server, "tool": tool, "arguments": arguments or {}}
        if self.session:
            body["session"] = self.session
        if self.route:
            body["route"] = self.route
        return self._post("/v1/toolcall", body)

    def check(self, content: str, direction: str = PROMPT, **kw: Any) -> str:
        """Scan and return the text to use (redacted if the guard redacted); raise CiguaBlocked on block."""
        v = self.scan(content, direction, **kw)
        if v.blocked:
            raise CiguaBlocked(v)
        return v.redacted if v.redacted is not None else content

    def check_tool(self, tool: str, arguments: dict[str, Any] | None = None, server: str = "") -> None:
        """Raise CiguaBlocked unless the tool call is allowed."""
        v = self.toolcall(tool, arguments, server)
        if v.blocked:
            raise CiguaBlocked(v)
