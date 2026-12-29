"""Scan API client (stdlib only): API intercept for agent frameworks.

Network intercept (the gateway) needs no code. When an app or framework calls
the model or its tools directly, it can ask the guard instead:

    from cigua_sdk.scan import CiguaScan
    cigua = CiguaScan("http://cigua-guard:8080", api_key=os.environ["CIGUA_API_KEY"],
                      agent="spiffe://acme.dev/ns/support/sa/bot")
    v = cigua.scan("user text", direction="PROMPT")
    text = v.apply("user text")   # unchanged or redacted; raises CiguaBlocked

Every framework hook in cigua_sdk.integrations is a thin wrapper over this
client: the decision is the guard's (the same SecurityProfile, Rego and
detectors as the gateway), never the hook's.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from .session import CLAIM_HEADER, SessionSigner

PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT = "PROMPT", "RESPONSE", "TOOL_CALL", "TOOL_RESULT"
# The guard's actions (domain.Action), least to most restrictive.
ACTIONS = ("allow", "flag", "redact", "require_approval", "block")


class CiguaBlocked(Exception):
    """Raised by hooks when the guard blocks, requires approval, or redacts where the text cannot be replaced."""

    def __init__(self, verdict: "Verdict"):
        ids = ", ".join(verdict.fired) or "policy"
        super().__init__(f"Blocked by Cigua security policy ({ids})")
        self.verdict = verdict


class CiguaUnavailable(Exception):
    """No verdict: the guard could not be reached, returned an error or sent a reply that is not a verdict."""


class CiguaConfigError(CiguaUnavailable):
    """The guard refused the request (bad key, wrong URL, a feature it does not have): retrying cannot help.

    Raised whatever fail_open is. A subclass of CiguaUnavailable, so code that
    catches CiguaUnavailable still sees every call that got no verdict.
    """

    def __init__(self, status: int, detail: str):
        super().__init__(f"the guard refused the request (HTTP {status}): {detail}")
        self.status = status


def _transient(status: int) -> bool:
    """An availability failure: 408, 429 and 5xx, except 501 (a feature the guard does not have)."""
    return status in (408, 429) or (status >= 500 and status != 501)


def _detail(status: int, body: bytes) -> str:
    try:
        return str(json.loads(body)["error"])[:200]
    except (ValueError, KeyError, TypeError):
        return http.client.responses.get(status, "")


def _retry_after(headers: Any) -> float | None:
    """Retry-After in seconds; None when absent or not a number of seconds (the date form is not waited for)."""
    try:
        wait = float(headers.get("Retry-After", ""))
    except (TypeError, ValueError):
        return None
    return wait if math.isfinite(wait) and wait >= 0 else None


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

    @property
    def passes(self) -> bool:
        """The content may go on unchanged (allow, flag). A redact verdict does not pass."""
        return self.action in ("allow", "flag")

    def apply(self, content: str) -> str:
        """The text to forward: content, or the guard's redacted text. Raises CiguaBlocked otherwise."""
        if self.passes:
            return content
        if self.action == "redact" and self.redacted is not None:
            return self.redacted
        raise CiguaBlocked(self)

    @classmethod
    def from_json(cls, d: Any) -> "Verdict":
        """Parse a guard reply. A reply that is not a verdict raises ValueError: it is never read as allow."""
        if not isinstance(d, dict):
            raise ValueError("the reply is not a JSON object")
        action, redacted = d.get("action"), d.get("redacted")
        if not isinstance(action, str) or action not in ACTIONS:
            raise ValueError(f"the reply has no known action: {action!r}")
        if redacted is not None and not isinstance(redacted, str):
            raise ValueError("the reply's redacted text is not a string")
        return cls(action=action, fired=list(d.get("fired") or []), reasons=list(d.get("reasons") or []),
                   redacted=redacted, request_id=d.get("request_id", ""), approval_id=d.get("approval_id", ""), raw=d)

    @classmethod
    def from_outcome(cls, d: Any) -> "Verdict":
        """Parse a /v1/scan/message reply (MessageOutcome) as one verdict for the whole message.

        fired and approval_id come from the verdicts of its parts. redacted is
        the new body when the guard redacted; the body of a block is the
        guard's error reply, which a hook never forwards.
        """
        if not isinstance(d, dict):
            raise ValueError("the reply is not a JSON object")
        body, parts = d.get("body"), d.get("verdicts") or []
        if body is not None and not isinstance(body, str):
            raise ValueError("the reply's body is not a string")
        if not isinstance(parts, list):
            raise ValueError("the reply's verdicts are not a list")
        v = cls.from_json(d)  # action, reasons, request_id and raw
        parts = [p for p in parts if isinstance(p, dict)]
        v.fired = sorted({str(f) for p in parts for f in p.get("fired") or []})
        v.approval_id = next((str(p["approval_id"]) for p in parts if p.get("action") == "require_approval" and p.get("approval_id")), "")
        v.redacted = body if v.action == "redact" else None
        return v


class CiguaScan:
    """Client for POST /v1/scan, /v1/scan/message and /v1/toolcall.

    fail_open decides what happens when the guard is unavailable (network
    error, timeout, a connection closed or reply cut short, HTTP 408, 429 or
    5xx, a reply that is not a verdict):
    False (default) raises CiguaUnavailable, so the hook blocks; True returns
    an allow verdict with the error in reasons. Match the profile's failure
    mode. A request the guard refuses (401, 403, other 4xx, 501) raises
    CiguaConfigError whatever fail_open is: a misconfigured client never
    runs unguarded.

    Each thread keeps one connection to the guard open and reuses it. A 429
    or 503 with Retry-After (seconds) is retried once when the wait fits in
    timeout, which then bounds the whole call.

    close() (or a with block) closes the connections of every thread; the
    client stays usable and opens new ones as needed.

    session is the task the agent runs. The guard counts it only when it can
    trust it (ADR-0044): with session_signer (a cigua_sdk.session
    SessionSigner holding a key the AgentPolicy names in sessionKeys) every
    request carries a signed claim for agent and session; without one the
    session counts only under the AgentPolicy's sessionSource: client.
    parent_session (and parent_agent) name the task that started this one;
    with session_signer the claim carries them (B235), and without one the
    guard counts them only under sessionSource: client, or in a key session
    the agent was already recorded in. ancestors, (agent, session) pairs of
    the earlier tasks (the parent's parent first), are signed into the
    claim too, and their flow state counts (B303); without session_signer
    they are not sent.
    """

    def __init__(self, api: str, api_key: str | None = None, agent: str = "", route: str = "",
                 session: str = "", timeout: float = 5.0, fail_open: bool = False,
                 parent_session: str = "", parent_agent: str = "",
                 session_signer: SessionSigner | None = None,
                 ancestors: Sequence[tuple[str, str]] = ()):
        if session_signer is not None and not agent:
            raise ValueError("session_signer needs agent: a session claim names the agent")
        self.api = api.rstrip("/")
        self.api_key = api_key
        self.agent = agent
        self.route = route
        self.session = session
        self.session_signer = session_signer
        # A sub-agent names the task that started it: the parent session's
        # flow state counts for this agent's tool calls (ADR-0016).
        self.parent_session = parent_session
        self.parent_agent = parent_agent
        self.ancestors = tuple(ancestors)
        self.timeout = timeout
        self.fail_open = fail_open
        self._local = threading.local()
        self._conns: set[http.client.HTTPConnection] = set()  # every thread's, for close()
        self._conns_lock = threading.Lock()
        self._proxies: dict[str, str] | None = None
        self._sleep = time.sleep

    def close(self) -> None:
        """Close the connection each thread holds to the guard."""
        with self._conns_lock:
            conns, self._conns = self._conns, set()
        for conn in conns:
            conn.close()

    def __enter__(self) -> "CiguaScan":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _post(self, path: str, body: dict[str, Any], parse: Callable[[Any], Verdict] = Verdict.from_json) -> Verdict:
        url, data, headers = self.api + path, json.dumps(body).encode(), {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        if self.session:
            headers["X-Cigua-Session"] = self.session
            if self.session_signer is not None:
                headers[CLAIM_HEADER] = self.session_signer.claim(
                    self.agent, self.session, parent_session=self.parent_session,
                    parent_agent=self.parent_agent if self.parent_session else "",
                    ancestors=self.ancestors if self.parent_session else ())
        deadline = time.monotonic() + self.timeout
        try:
            status, reply, raw = self._send(url, data, headers, self.timeout)
            wait = _retry_after(reply) if status in (429, 503) else None
            if wait is not None and time.monotonic() + wait < deadline:
                self._sleep(wait)
                status, reply, raw = self._send(url, data, headers, max(deadline - time.monotonic(), 0.1))
            if 200 <= status < 300:
                return parse(json.loads(raw))
            if not _transient(status):
                raise CiguaConfigError(status, _detail(status, raw))
            return self._unavailable(f"HTTP Error {status}: {http.client.responses.get(status, '')}")
        # OSError covers URLError, timeouts, resets and TLS errors; HTTPException a reply cut short or not HTTP.
        except (OSError, http.client.HTTPException, ValueError) as e:
            return self._unavailable(e)

    def _send(self, url: str, data: bytes, headers: dict[str, str], timeout: float) -> tuple[int, Any, bytes]:
        """POST once on this thread's connection: (status, headers, body)."""
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"not an http(s) URL: {url}")
        if self._proxies is None:
            self._proxies = urllib.request.getproxies()
        if u.scheme in self._proxies and not urllib.request.proxy_bypass(u.netloc):
            # A configured proxy keeps urllib's handling (one connection per request).
            req = urllib.request.Request(url, data=data, method="POST", headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (configured URL)
                    return r.status, r.headers, r.read()
            except urllib.error.HTTPError as e:
                return e.code, e.headers, e.read()
        conn, to = getattr(self._local, "conn", None), (os.getpid(), u.scheme, u.netloc)  # never shared across a fork
        if conn is None or self._local.to != to:
            if conn is not None:
                conn.close()
                with self._conns_lock:
                    self._conns.discard(conn)
            kind = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
            conn = self._local.conn = kind(u.hostname, u.port)
            self._local.to = to
        with self._conns_lock:
            self._conns.add(conn)  # again after a close(): the connection reopens on its next request
        target = (u.path or "/") + ("?" + u.query if u.query else "")
        for reused in (conn.sock is not None, False):
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            try:
                conn.request("POST", target, body=data, headers=headers)
                r = conn.getresponse()
            except ConnectionError:
                conn.close()
                if not reused:
                    raise
                continue  # the guard closed the idle connection before answering: once more on a new one
            except BaseException:
                conn.close()
                raise
            try:
                return r.status, r.headers, r.read()
            except BaseException:
                conn.close()  # a late reply must not answer the next request
                raise
        raise AssertionError("unreachable")

    def _unavailable(self, e: object) -> Verdict:
        if self.fail_open:
            return Verdict(action="allow", reasons=[f"cigua unavailable (fail open): {e}"])
        raise CiguaUnavailable(str(e)) from None

    def scan(self, content: str, direction: str = PROMPT, grounding: str = "", attributes: dict[str, str] | None = None,
             provenance: str = "", parts: Sequence[str] | None = None) -> Verdict:
        """Inspect one piece of text in a direction (PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT).

        Flow control (ADR-0016) needs agent and session set. The guard records
        the values of a TOOL_RESULT, and of text sent with
        provenance="untrusted" (retrieved documents, web pages), for the
        session; a later toolcall in the same session is checked against them.
        A PROMPT the user or the system prompt wrote explains values in
        flow.match: explained; send the model's own messages with
        attributes={"role": "assistant"} so they explain nothing. A caller can
        only lower trust: "untrusted" and "unknown" are the provenances it may
        set. Send a prompt that may hold text the user did not write, such as
        a formatted template, with provenance="unknown": a prompt injection in
        it then counts as one in untrusted content (ADR-0088).

        parts are the strings of one structured value (a tool output) when
        content is them joined by two newlines: when the value does not pass,
        the verdict's raw["parts"] holds a text to forward in place of each,
        checked together, or [] when none can be singled out (ADR-0072).
        """
        if provenance not in ("", "untrusted", "unknown"):
            raise ValueError('provenance must be "", "untrusted" or "unknown"')
        attrs = dict(attributes or {})
        if provenance:
            attrs["provenance"] = provenance
        if self.agent:
            attrs.setdefault("spiffe_id", self.agent)  # app.AttrAgent
        if self.session:
            attrs.setdefault("session", self.session)
        body: dict[str, Any] = {"content": content, "direction": direction, "attributes": attrs}
        if grounding:
            body["grounding_context"] = grounding
        if parts is not None:
            body["parts"] = list(parts)
        if self.route:
            body["route"] = self.route
        return self._post("/v1/scan", body)

    def scan_message(self, body: Any, direction: str = "request", path: str = "", content_type: str = "",
                     system: str = "", model: str = "", prompt_origin: str = "") -> Verdict:
        """Inspect a whole protocol message (an LLM, MCP or A2A request or response body) as the gateway does.

        body is the message as JSON values, or its raw body as a str (a
        stream, with content_type "text/event-stream"). path is the request
        path the message was sent to: it names the format
        ("/v1/chat/completions", "/v1/responses", "/v1/messages", ...). The
        guard reads the message as the provider does: its text, its images,
        audio and files (the guard's extractors), and the arguments of the
        tool calls in a reply, each of which the agent's AgentPolicy
        decides. direction is "request" or "response". The verdict's redacted
        is the new body when the guard redacted; the guard blocks a stream
        it would have to redact.

        A response sent on its own does not carry its request: system is the
        request's system prompt (the prompt-leak rule) and model the model
        the request named (its encrypted reasoning items are bound to it,
        CG-AG-009; default: the model the response names).

        prompt_origin says that the prompt of a request holds text the user
        did not write: "untrusted", or "unknown" when it may (ADR-0088).
        """
        req: dict[str, Any] = {"body": body, "direction": direction}
        for k, v in (("path", path), ("content_type", content_type), ("agent", self.agent),
                     ("session", self.session), ("route", self.route), ("system", system), ("model", model),
                     ("prompt_origin", prompt_origin)):
            if v:
                req[k] = v
        return self._post("/v1/scan/message", req, Verdict.from_outcome)

    def toolcall(self, tool: str, arguments: dict[str, Any] | None = None, server: str = "") -> Verdict:
        """Ask the agent's AgentPolicy whether a tool call may run."""
        body: dict[str, Any] = {"agent": self.agent, "server": server, "tool": tool, "arguments": arguments or {}}
        if self.session:
            body["session"] = self.session
        if self.parent_session:
            body["parent_session"] = self.parent_session
            if self.parent_agent:
                body["parent_agent"] = self.parent_agent
        if self.route:
            body["route"] = self.route
        return self._post("/v1/toolcall", body)

    def check(self, content: str, direction: str = PROMPT, **kw: Any) -> str:
        """Scan and return the text to use (redacted if the guard redacted); raise CiguaBlocked on block."""
        return self.scan(content, direction, **kw).apply(content)

    def check_tool(self, tool: str, arguments: dict[str, Any] | None = None, server: str = "") -> None:
        """Raise CiguaBlocked unless the tool call is allowed."""
        v = self.toolcall(tool, arguments, server)
        if not v.passes:
            raise CiguaBlocked(v)
