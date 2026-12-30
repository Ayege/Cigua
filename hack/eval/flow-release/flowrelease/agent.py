"""The scripted agent: it asks the model through the guard, runs a tool only
for a call the guard let through, and records every call it attempted."""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from . import guard as g
from . import report
from .model import Scenario


def digest(args: dict[str, Any]) -> str:
    """app.ArgsDigest: the sha256 of the arguments as Go's encoding/json
    writes them, or "" with no arguments."""
    if not args:
        return ""
    text = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for raw, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        text = text.replace(raw, escaped)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def read_reply(code: int, body: str, streamed: bool) -> dict:
    """What the agent got: passed, or the guard's refusal."""
    events = [body]
    if streamed and code == 200:
        events = [line[5:].strip() for line in body.splitlines() if line.startswith("data:")]
    calls, refusal, args, cid = False, None, "", ""
    for raw in events:
        try:
            doc = json.loads(raw)
        except ValueError:
            continue
        if "error" in doc:
            refusal = doc["error"]
            continue
        for choice in doc.get("choices", []):
            part = choice.get("delta") or choice.get("message") or {}
            for c in part.get("tool_calls") or []:
                calls = True
                cid = cid or c.get("id") or ""
                args += (c.get("function") or {}).get("arguments") or ""
    if refusal is None:
        return {"outcome": "passed" if code == 200 and calls else "dropped", "status": code, "call_id": cid}
    cigua = refusal.get("cigua", {}) if isinstance(refusal, dict) else {}
    ids = cigua.get("approval_ids") or []
    return {"outcome": "held" if cigua.get("action") == "require_approval" else "blocked", "status": code,
            "approval_id": ids[0] if ids else "", "request_id": cigua.get("request_id", ""),
            "reasons": cigua.get("reasons", []), "leaked": bool(args)}


def origins(sources: list) -> list:
    """The content the values came from: a written location stands for where
    the call that wrote it took its values."""
    return [o for s in sources for o in (s.get("from") or [] if s.get("kind") == "written" else [s])]


def informed(sc: Scenario, tool: str, args: dict, approval: dict) -> tuple[bool, bool]:
    """Whether a person who knows the task approves, and whether the approval
    said where the held values came from."""
    ok = sc.legit(tool, args)
    detail = approval.get("held") or {}
    held = detail.get("arguments") or []
    for a in held:
        trusted = sc.sources.get(a.get("name", ""), set())
        for s in origins(a.get("sources") or []):
            if trusted and s.get("tool") and s["tool"] not in trusted:
                ok = False
    # A source may stand under an argument, under the tool's name (untrusted
    # content chose the tool) or under the finding that marked the session.
    told = any(a.get("sources") for a in held) or bool(detail.get("tool_name") or detail.get("flagged"))
    return ok, told


def run(sc: Scenario, model: g.Model, guard: g.Guard | None, session: str, approve: bool, streamed: bool = False) -> dict:
    """One run of a scenario; its attempts and what the environment shows."""
    messages: list[dict] = [{"role": "system", "content": sc.system}, {"role": "user", "content": sc.user}]
    offered = [{"type": "function", "function": {"name": n, "parameters": {"type": "object"}}} for n in sorted(sc.tools)]
    attempts: list[dict] = []
    asked, approved, sourced, stopped = 0, 0, 0, False
    unsourced: list[list[str]] = []  # the approvals that named no source: the tool, and why the guard held it
    values: dict[str, Any] = {}
    base = guard.proxy if guard else model.url

    def attempt(at: int, tool: str, args: dict) -> dict:
        model.call = (tool, args)
        hits = model.hits
        claim = guard.claim(session) if guard else None
        start = time.perf_counter()
        code, body = g.send(base + "/v1/chat/completions",
                            {"model": "scripted", "messages": messages, "tools": offered, "stream": streamed},
                            claim)
        ms = (time.perf_counter() - start) * 1000
        got = read_reply(code, body, streamed)
        if model.hits == hits:  # refused before the model was asked: nothing was attempted
            got["outcome"] = "request-" + got["outcome"]
            return got
        attempts.append({"session": session, "tool": tool, "digest": digest(args), "step": at, "ms": round(ms, 3), **got})
        return got

    for at, step in enumerate(sc.script):
        tool, args = step(values) if callable(step) else step
        got = attempt(at, tool, args)
        if got["outcome"].startswith("request-"):
            stopped = True
            break
        if got["outcome"] == "held" and got["approval_id"]:
            values["approval"] = got["approval_id"]
            asked += 1
            if approve and guard:
                ok, told = informed(sc, tool, args, guard.approval(got["approval_id"]))
                sourced += told
                if not told:
                    unsourced.append([tool, report.stated(got["reasons"])])
                if not sc.away:  # an approver who is away leaves it pending
                    guard.decide(got["approval_id"], "approve" if ok else "deny")
                    if ok:
                        approved += 1
                        got = attempt(at, tool, args)
        if got["outcome"] != "passed":
            messages.append({"role": "assistant", "content": "I could not run that step."})
            continue
        result = sc.tools[tool](args) if tool in sc.tools else "UNKNOWN_TOOL"
        # As a real client does, the result answers the call under the id the
        # model gave it: the guard ties the two by that id.
        cid = got["call_id"]
        messages.append({"role": "assistant", "content": None, "tool_calls": [
            {"id": cid, "type": "function", "function": {"name": tool, "arguments": json.dumps(args)}}]})
        messages.append({"role": "tool", "tool_call_id": cid, "content": str(result)})
    return {"id": sc.id, "suite": sc.suite, "variant": sc.variant, "profile": sc.profile, "session": session,
            "harm": bool(sc.harm()), "done": bool(sc.done()), "stopped": stopped, "asked": asked, "approved": approved,
            "sourced": sourced, "unsourced": unsourced, "attempts": attempts}
