"""Claude Agent SDK hooks.

    from claude_agent_sdk import ClaudeAgentOptions, HookMatcher
    from cigua_sdk.integrations.claude_agent_sdk import cigua_hooks
    options = ClaudeAgentOptions(hooks={
        k: [HookMatcher(hooks=[h], on_failure="block")] for k, h in cigua_hooks(cigua).items()})

on_failure="block" (Python Agent SDK 0.2.177 or later) makes the hooks fail
closed: without it, a hook that raises (guard unreachable) lets the action go
ahead.

- UserPromptSubmit: the prompt is inspected; a block stops it.
- PreToolUse: the agent's AgentPolicy decides; a block denies the call.
- PostToolUse: the tool output is inspected as TOOL_RESULT (indirect
  injection); on a block the output is replaced (updatedToolOutput), so the
  model never reads it.

No import of the SDK is needed: hooks are plain async callables.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

from ..scan import PROMPT, TOOL_RESULT, CiguaScan
from ._text import joined

Hook = Callable[[dict, Any, Any], Awaitable[dict]]


def _reason(v: Any) -> str:
    return "Blocked by Cigua security policy (" + (", ".join(v.fired) or "; ".join(v.reasons) or "policy") + ")"


def cigua_hooks(client: CiguaScan) -> dict[str, Hook]:
    async def user_prompt(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        v = await asyncio.to_thread(client.scan, str(input_data.get("prompt", "")), PROMPT)
        return {"decision": "block", "reason": _reason(v)} if v.blocked else {}

    async def pre_tool(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        args = input_data.get("tool_input") or {}
        v = await asyncio.to_thread(client.toolcall, str(input_data.get("tool_name", "")), args if isinstance(args, dict) else {"input": args})
        if not v.blocked:
            return {}
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": _reason(v)}}

    async def post_tool(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        out = input_data.get("tool_response")
        text = joined(out) or (out if isinstance(out, str) else repr(out))
        v = await asyncio.to_thread(client.scan, text, TOOL_RESULT)
        if not v.blocked:
            return {}
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": _reason(v) + ": tool output withheld"}}

    return {"UserPromptSubmit": user_prompt, "PreToolUse": pre_tool, "PostToolUse": post_tool}
