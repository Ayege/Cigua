# Written against crewai 1.15.49.
# https://docs.crewai.com/en/learn/execution-hooks
# https://docs.crewai.com/en/learn/llm-hooks
# https://docs.crewai.com/en/learn/tool-hooks
# https://docs.crewai.com/en/concepts/tasks#task-guardrails
"""CrewAI: execution hooks, a task guardrail and a tool wrapper.

    from cigua_sdk.integrations.crewai import cigua_guardrail, guard_tool, register
    register(cigua)                                    # every LLM call and tool call
    task = Task(..., guardrail=cigua_guardrail(cigua))
    agent = Agent(..., tools=[guard_tool(cigua, tool)])   # where the hooks are not used

- register(cigua) adds the four hooks of cigua_hooks to CrewAI's global
  hooks. CrewAI discards whatever a hook raises and goes on (it fails open),
  so these hooks never raise: they answer.
  - before_llm_call: every message is inspected and redacted in place. A
    block, or no verdict, returns False: CrewAI does not call the model.
  - after_llm_call: the reply is inspected. The hook returns the redacted
    text, or a notice in place of a reply that is blocked or has no verdict.
  - before_tool_call: the agent's AgentPolicy decides. A denial, or no
    verdict, returns False: CrewAI does not run the tool.
  - after_tool_call: the tool's result (a string) is inspected as
    TOOL_RESULT; the hook returns the redacted text, or a notice.
- cigua_guardrail(cigua): a task guardrail. The task's output is inspected:
  (True, output) passes it, (True, redacted) replaces it, (False, reason)
  fails it, and CrewAI retries the task up to guardrail_max_retries and then
  raises. No verdict raises CiguaUnavailable, which CrewAI does not catch.
- guard_tool(cigua, tool): a BaseTool whose _run and _arun are guarded
  (CiguaBlocked when the AgentPolicy denies the call; the result is
  inspected and replaced in its own shape). For a plain function under
  @tool, cigua_sdk.integrations.generic.guard_tool does the same.

crewai is imported only by register().
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

from ..scan import PROMPT, RESPONSE, TOOL_RESULT, CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import arguments, denied, no_verdict, reason, redact, safe_output, subclassed
from ._text import slots

_FAILED = "Blocked: the Cigua hook failed"


def _messages(messages: Any) -> list[tuple[Any, Any, str, Any]]:
    out: list[tuple[Any, Any, str, Any]] = []
    for m in messages or []:
        role = m.get("role", "") if isinstance(m, dict) else ""
        direction = TOOL_RESULT if role in ("tool", "function") else PROMPT
        attrs = {"role": "system"} if role in ("system", "developer") else None
        out += [(box, key, direction, attrs) for box, key in slots(m)]
    return out


def cigua_hooks(client: CiguaScan, server: str = "", max_concurrency: int = 8) -> dict[str, Callable]:
    def before_llm_call(context: Any) -> bool | None:
        try:
            redact(client, _messages(getattr(context, "messages", None)), max_concurrency)
        except Exception:  # CrewAI would discard it and call the model
            return False
        return None

    def after_llm_call(context: Any) -> str | None:
        text = getattr(context, "response", None)
        if not isinstance(text, str) or not text.strip():
            return None
        try:
            new = client.check(text, RESPONSE)
        except CiguaBlocked as e:
            return reason(e.verdict)
        except CiguaUnavailable as e:
            return no_verdict(e)
        except Exception:
            return _FAILED
        return None if new == text else new

    def before_tool_call(context: Any) -> bool | None:
        try:
            return False if denied(client, str(getattr(context, "tool_name", "")), getattr(context, "tool_input", None) or {}, server) else None
        except Exception:
            return False

    def after_tool_call(context: Any) -> str | None:
        text = getattr(context, "tool_result", None)
        if text is None:
            return None
        try:
            new = safe_output(client, text, max_concurrency)
        except Exception:
            return _FAILED
        return None if new is text else new if isinstance(new, str) else str(new)

    return {"before_llm_call": before_llm_call, "after_llm_call": after_llm_call,
            "before_tool_call": before_tool_call, "after_tool_call": after_tool_call}


def register(client: CiguaScan, server: str = "", max_concurrency: int = 8) -> dict[str, Callable]:
    """Add the hooks to CrewAI's global hooks; returns them (to unregister)."""
    from crewai import hooks

    made = cigua_hooks(client, server, max_concurrency)
    for name, hook in made.items():
        getattr(hooks, f"register_{name}_hook")(hook)
    return made


def cigua_guardrail(client: CiguaScan) -> Callable[[Any], tuple[bool, Any]]:
    def cigua(output):  # type: ignore[no-untyped-def]  # CrewAI rejects a return annotation that is a string
        text = getattr(output, "raw", output)
        if not isinstance(text, str):
            text = str(text)
        if not text.strip():
            return True, output
        v = client.scan(text, RESPONSE)
        if v.passes:
            return True, output
        if v.action == "redact" and v.redacted is not None:
            return True, v.redacted
        return False, reason(v)

    return cigua


def guard_tool(client: CiguaScan, tool: Any, server: str = "") -> Any:
    """tool (a BaseTool) with _run and _arun guarded; the tool given is left as it is."""
    kind = type(tool)

    def _run(self: Any, *a: Any, **kw: Any) -> Any:
        client.check_tool(str(self.name), arguments(kw or (a[0] if a else {})), server)
        return safe_output(client, kind._run(self, *a, **kw))

    async def _arun(self: Any, *a: Any, **kw: Any) -> Any:
        await asyncio.to_thread(client.check_tool, str(self.name), arguments(kw or (a[0] if a else {})), server)
        return await asyncio.to_thread(safe_output, client, await kind._arun(self, *a, **kw))

    methods: dict[str, Any] = {"_run": _run}
    if hasattr(kind, "_arun"):
        methods["_arun"] = _arun
    return subclassed(tool, **methods)
