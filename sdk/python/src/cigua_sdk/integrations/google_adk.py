# Written against google-adk 2.16.0 (google-genai 3.7.0).
# https://adk.dev/callbacks/types-of-callbacks/
# https://adk.dev/callbacks/design-patterns-and-best-practices/
"""Google ADK (Agent Development Kit) callbacks.

    from google.adk.agents import LlmAgent
    from cigua_sdk.integrations.google_adk import cigua_callbacks
    agent = LlmAgent(name="bot", model=MODEL, tools=[...], **cigua_callbacks(cigua))

Each callback answers for itself, so the run goes on with the guard's answer
in place of what was stopped:

- before_model_callback: the system instruction, every text part and every
  function response of the request are inspected. Redacted text replaces the
  original in the request. A block, or no verdict, returns an LlmResponse
  that says so: ADK then skips the model call.
- after_model_callback: the text parts of the reply are inspected and
  redacted in place; a block returns an LlmResponse in place of the reply.
  With streaming, ADK calls this for each partial reply as well.
- before_tool_callback: the agent's AgentPolicy decides. A denial, or no
  verdict, returns {"error": ...}: ADK then skips the tool and hands that to
  the model as the tool's result.
- after_tool_callback: the tool's result is inspected as TOOL_RESULT and
  replaced in its own shape: redacted strings where the guard redacts, a
  notice where it blocks or gives no verdict.

ADK takes a list of callbacks and stops at the first that answers: put
these first. google.adk is imported only when a model call is blocked.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

from ..scan import PROMPT, RESPONSE, TOOL_RESULT, CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import Attr, denied, no_verdict, reason, redact, safe_output
from ._text import slots

_SYSTEM = {"role": "system"}


def _parts(content: Any, direction: str, attrs: dict[str, str] | None = None) -> list[tuple[Any, Any, str, Any]]:
    """The texts of a Content: its text parts, and every string of its function responses."""
    out: list[tuple[Any, Any, str, Any]] = []
    for part in getattr(content, "parts", None) or []:
        if isinstance(getattr(part, "text", None), str):
            out.append((Attr(part), "text", direction, attrs))
        result = getattr(getattr(part, "function_response", None), "response", None)
        out += [(box, key, TOOL_RESULT, None) for box, key in slots(result, every=True)]
    return out


class _Content:
    def __init__(self, parts: list[Any]):
        self.parts = parts


def _request(req: Any) -> list[tuple[Any, Any, str, Any]]:
    out: list[tuple[Any, Any, str, Any]] = []
    config = getattr(req, "config", None)
    system = getattr(config, "system_instruction", None)
    if isinstance(system, str):
        out.append((Attr(config), "system_instruction", PROMPT, _SYSTEM))
    elif isinstance(system, list):
        out += [(system, i, PROMPT, _SYSTEM) for i, x in enumerate(system) if isinstance(x, str)]
        for x in system:
            out += _parts(x if hasattr(x, "parts") else _Content([x]), PROMPT, _SYSTEM)
    elif system is not None:  # a Content, or one Part
        out += _parts(system if hasattr(system, "parts") else _Content([system]), PROMPT, _SYSTEM)
    for content in getattr(req, "contents", None) or []:
        out += _parts(content, PROMPT)
    return out


def _reply(text: str) -> Any:
    from google.adk.models import LlmResponse
    from google.genai import types

    return LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]))


def cigua_callbacks(client: CiguaScan, server: str = "", max_concurrency: int = 8) -> dict[str, Callable]:
    async def model(items: list) -> Any:
        try:
            await asyncio.to_thread(redact, client, items, max_concurrency)
        except CiguaBlocked as e:
            return _reply(reason(e.verdict))
        except CiguaUnavailable as e:
            return _reply(no_verdict(e))
        return None

    async def before_model_callback(callback_context: Any, llm_request: Any) -> Any:
        return await model(_request(llm_request))

    async def after_model_callback(callback_context: Any, llm_response: Any) -> Any:
        return await model(_parts(getattr(llm_response, "content", None), RESPONSE))

    async def before_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any) -> dict[str, Any] | None:
        why = await asyncio.to_thread(denied, client, str(getattr(tool, "name", "")), args, server)
        return {"error": why} if why else None

    async def after_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any, tool_response: Any) -> Any:
        new = await asyncio.to_thread(safe_output, client, tool_response, max_concurrency)
        return None if new is tool_response else new

    return {"before_model_callback": before_model_callback, "after_model_callback": after_model_callback,
            "before_tool_callback": before_tool_callback, "after_tool_callback": after_tool_callback}
