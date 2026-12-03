"""Claude Agent SDK hooks.

    from claude_agent_sdk import ClaudeAgentOptions, HookMatcher
    from cigua_sdk.integrations.claude_agent_sdk import cigua_hooks
    options = ClaudeAgentOptions(hooks={
        k: [HookMatcher(hooks=[h], on_failure="block")] for k, h in cigua_hooks(cigua).items()})

The hooks answer for themselves when the guard gives no verdict (the prompt
is blocked, the tool call denied, the tool output withheld), so they fail
closed on any SDK version. on_failure="block" (Python Agent SDK 0.2.177 or
later) covers what is left: without it, a hook that raises for another reason
lets the action go ahead.

- UserPromptSubmit: the prompt is inspected; a block stops it. The hook
  cannot rewrite a prompt, so a redact verdict stops it too.
- PreToolUse: the agent's AgentPolicy decides; a block denies the call.
- PostToolUse: every string of the tool output is inspected as TOOL_RESULT
  (indirect injection). What the guard does not pass is replaced before the
  model reads it (updatedToolOutput). The SDK refuses a replacement that is
  not in the tool's own output shape and hands the model the original, so
  the replacement is the output itself with only the strings the guard
  blocks withheld, or redacted, one by one. When no string can be singled
  out, or there is no verdict, every string is withheld and the run stops
  (continue_ False): the shape may then be refused.

No import of the SDK is needed: hooks are plain async callables.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any, Awaitable, Callable

from ..scan import PROMPT, TOOL_RESULT, CiguaScan, CiguaUnavailable, Verdict
from ._scan import scan_all
from ._text import slots

Hook = Callable[[dict, Any, Any], Awaitable[dict]]


def _reason(v: Any) -> str:
    return "Blocked by Cigua security policy (" + (", ".join(v.fired) or "; ".join(v.reasons) or "policy") + ")"


def _no_verdict(e: Exception) -> str:
    return f"Blocked: Cigua gave no verdict ({e})"


def _replaced(v: Verdict) -> str:
    return v.redacted if v.action == "redact" and v.redacted is not None else _reason(v) + ": tool output withheld"


async def _inspected(client: CiguaScan, out: Any) -> tuple[Any, str]:
    """The tool output the model may read, and why the run must stop ("" to go on). out itself when the guard passes it."""
    if isinstance(out, str):
        v = await asyncio.to_thread(client.scan, out, TOOL_RESULT) if out.strip() else None
        return (out if v is None or v.passes else _replaced(v)), ""
    new = copy.deepcopy(out)
    found = slots(new, every=True)
    if not found:
        return out, ""
    whole = "\n\n".join(box[key] for box, key in found)
    v = await asyncio.to_thread(client.scan, whole, TOOL_RESULT)
    if v.passes:
        return out, ""
    # The guard decides string by string, so fields the tool's shape depends on (type, mode) stay as they are.
    each = [v] if len(found) == 1 else await scan_all(client, [(box[key], TOOL_RESULT) for box, key in found])
    for (box, key), one in zip(found, each):
        if not one.passes:
            box[key] = _replaced(one)
    after = "\n\n".join(box[key] for box, key in found)
    if after != whole and (await asyncio.to_thread(client.scan, after, TOOL_RESULT)).passes:
        return new, ""
    return _withheld(out, _reason(v) + ": tool output withheld"), _reason(v)


def _withheld(out: Any, why: str) -> Any:
    """out with every string replaced by why."""
    if not isinstance(out, (dict, list)):
        return why
    new = copy.deepcopy(out)
    for box, key in slots(new, every=True):
        box[key] = why
    return new


def cigua_hooks(client: CiguaScan) -> dict[str, Hook]:
    async def user_prompt(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        try:
            v = await asyncio.to_thread(client.scan, str(input_data.get("prompt", "")), PROMPT)
        except CiguaUnavailable as e:
            return {"decision": "block", "reason": _no_verdict(e)}
        return {} if v.passes else {"decision": "block", "reason": _reason(v)}

    async def pre_tool(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        args = input_data.get("tool_input") or {}
        try:
            v = await asyncio.to_thread(client.toolcall, str(input_data.get("tool_name", "")), args if isinstance(args, dict) else {"input": args})
            why = "" if v.passes else _reason(v)
        except CiguaUnavailable as e:
            why = _no_verdict(e)
        if not why:
            return {}
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": why}}

    async def post_tool(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        out = input_data.get("tool_response")
        try:
            new, stop = await _inspected(client, out)
        except CiguaUnavailable as e:  # raising would hand the model the original output
            new = _withheld(out, _no_verdict(e))
            stop = _no_verdict(e)
        if new is out:
            return {}
        res: dict[str, Any] = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": new}}
        if stop:
            res.update(continue_=False, stopReason=stop)
        return res

    return {"UserPromptSubmit": user_prompt, "PreToolUse": pre_tool, "PostToolUse": post_tool}
