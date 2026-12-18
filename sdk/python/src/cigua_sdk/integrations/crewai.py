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
  except its own HookAborted, so these hooks answer and raise nothing else.
  - before_llm_call: the messages (OpenAI chat dicts) are sent to the
    guard whole, as a chat completions request (/v1/scan/message), so their
    images, audio and files are inspected too, and tool messages count as
    tool results. Redacted strings are put back in place. A block, or no
    verdict, returns False: CrewAI does not call the model.
  - after_llm_call: the reply is inspected as the content of a chat
    completion, with the messages' system prompt. The hook returns the
    redacted text, or a notice in place of a reply that is blocked or has no
    verdict. A structured answer (output_pydantic) reaches the hook as JSON,
    and CrewAI keeps its original model when the text the hook returns does
    not parse as it, so an answer that is JSON (an object, an array, or the
    string or number of a RootModel) and does not pass, redacted or not,
    raises CrewAI's HookAborted, which stops the call (crewai 1.15 and later;
    an older CrewAI gets the notice).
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
import json
from typing import Any, Callable

from ..scan import RESPONSE, CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import CHAT, Slot, arguments, converted, denied, message, no_verdict, reason, safe_output, subclassed

_FAILED = "Blocked: the Cigua hook failed"


def cigua_hooks(client: CiguaScan, server: str = "", max_concurrency: int = 8) -> dict[str, Callable]:
    """The hooks by CrewAI hook name. A tool output is one request to the guard (B118), so max_concurrency is
    still accepted but no longer used."""

    def before_llm_call(context: Any) -> bool | None:
        messages = getattr(context, "messages", None)
        if not messages:
            return None
        try:
            message(client, {"messages": messages}, "request", CHAT)  # the list is CrewAI's: redacted in place
        except Exception:  # CrewAI would discard it and call the model
            return False
        return None

    def after_llm_call(context: Any) -> str | None:
        text = getattr(context, "response", None)
        if not isinstance(text, str) or not text.strip():
            return None
        box = {"text": text}
        try:
            system = "\n\n".join(m["content"] for m in getattr(context, "messages", None) or []
                                  if isinstance(m, dict) and m.get("role") == "system" and isinstance(m.get("content"), str))
            doc = {"choices": [{"index": 0, "message": {"role": "assistant", "content": [{"type": "text", "text": Slot(box, "text")}]}}]}
            converted(client, doc, "response", CHAT, **({"system": system} if system else {}))
        except CiguaBlocked as e:
            why = reason(e.verdict)
        except CiguaUnavailable as e:
            why = no_verdict(e)
        except Exception:
            why = _FAILED
        else:
            if box["text"] == text:
                return None
            if not _structured(text):
                return box["text"]  # redacted
            why = "Blocked: Cigua redacted a structured answer, which CrewAI could not parse back"
        return _aborted(why) if _structured(text) else why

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
            new = safe_output(client, text)
        except Exception:
            return _FAILED
        return None if new is text else new if isinstance(new, str) else str(new)

    return {"before_llm_call": before_llm_call, "after_llm_call": after_llm_call,
            "before_tool_call": before_tool_call, "after_tool_call": after_tool_call}


def _structured(text: str) -> bool:
    """text may be a structured answer: any JSON, as CrewAI hands the hook an output_pydantic model's JSON (a
    RootModel's is a string or a number), so a notice in its place would not parse and CrewAI would keep it."""
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def _aborted(why: str) -> str:
    """Raise CrewAI's HookAborted, which stops the call; the notice where this CrewAI has none."""
    try:
        from crewai.hooks.dispatch import HookAborted
    except ImportError:
        return why
    raise HookAborted(why, source="cigua")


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
