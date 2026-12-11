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
  blocks withheld, or redacted, each as the guard says in its one verdict
  for the output (ADR-0072). When no string can be singled
  out, or there is no verdict, every string is withheld except the
  constants the shape depends on (a type, mode, status or kind such as
  Read's "text" or Grep's "files_with_matches"), and the run stops
  (continue_ False). Checked against Claude Code 2.1.337 (claude-agent-sdk
  0.2.190) for Bash, Read, Write, Edit, Grep and Glob: the replacement is
  taken, the model reads the notice and the transcript keeps it, not the
  original.

No import of the SDK is needed: hooks are plain async callables.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

from ..scan import PROMPT, CiguaScan, CiguaUnavailable
from ._scan import inspected, no_verdict as _no_verdict, reason as _reason, withheld as _withheld

Hook = Callable[[dict, Any, Any], Awaitable[dict]]


async def _inspected(client: CiguaScan, out: Any) -> tuple[Any, str]:
    """The tool output the model may read, and why the run must stop ("" to go on). out itself when the guard passes it."""
    new, v = await asyncio.to_thread(inspected, client, out)
    return new, (_reason(v) if v else "")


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
