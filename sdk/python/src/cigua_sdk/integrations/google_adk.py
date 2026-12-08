# Written against google-adk 2.16.0 (google-genai 3.7.0).
# https://adk.dev/callbacks/types-of-callbacks/
# https://adk.dev/callbacks/design-patterns-and-best-practices/
"""Google ADK (Agent Development Kit) callbacks.

    from google.adk.agents import LlmAgent
    from cigua_sdk.integrations.google_adk import cigua_callbacks
    agent = LlmAgent(name="bot", model=MODEL, tools=[...], **cigua_callbacks(cigua))

Each callback answers for itself, so the run goes on with the guard's answer
in place of what was stopped:

- before_model_callback: the request is sent to the guard whole, as a
  Gemini generateContent request (/v1/scan/message): the system
  instruction, text parts, images, audio and files (inline data), and
  function responses as tool results. Redacted text replaces the original
  in the request. A block, or no verdict, returns an LlmResponse that says
  so: ADK then skips the model call.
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
import base64
from typing import Any, Callable

from ..scan import RESPONSE, CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import Attr, converted, denied, document, no_verdict, reason, redact, safe_output, slot, slotted


def _part(part: Any) -> dict[str, Any]:
    """One Part in the Gemini wire format; its text and the strings of a function call or response are slots."""
    box = Attr(part)
    if isinstance(box["text"], str):
        return {"text": slot(box, "text")}
    blob, ref = box["inline_data"], box["file_data"]
    if isinstance(getattr(blob, "data", None), (bytes, bytearray)):
        return {"inlineData": {"mimeType": str(blob.mime_type or ""), "data": base64.b64encode(blob.data).decode()}}
    if ref is not None:  # a reference the guard never fetches: its multimodal policy decides
        return {"fileData": {"mimeType": str(getattr(ref, "mime_type", "") or ""), "fileUri": str(getattr(ref, "file_uri", "") or "")}}
    for key, wire in (("function_call", "functionCall"), ("function_response", "functionResponse")):
        fn = box[key]
        if fn is not None:
            value = "args" if key == "function_call" else "response"
            return {wire: {"name": str(getattr(fn, "name", "") or ""), value: slotted(getattr(fn, value, None))}}
    return document(part)


def _parts(content: Any) -> list[dict[str, Any]]:
    """A Content's parts, or one Part, in the Gemini wire format."""
    return [_part(p) for p in content.parts or []] if hasattr(content, "parts") else [_part(content)]


def _request(req: Any) -> dict[str, Any]:
    """An LlmRequest as a Gemini generateContent request whose strings are slots of the request."""
    doc: dict[str, Any] = {"contents": [{"role": str(getattr(c, "role", "") or "user"), "parts": _parts(c)}
                                        for c in getattr(req, "contents", None) or []]}
    config = Attr(getattr(req, "config", None))
    system = config["system_instruction"]
    if isinstance(system, str):
        doc["systemInstruction"] = {"parts": [{"text": slot(config, "system_instruction")}]}
    elif system is not None:  # a Content, a Part, or a list of strings, Parts and Contents
        items = system if isinstance(system, list) else [system]
        doc["systemInstruction"] = {"parts": [p for i, x in enumerate(items)
                                              for p in ([{"text": slot(items, i)}] if isinstance(x, str) else _parts(x))]}
    return doc


def _path(req: Any) -> str:
    """The generateContent path of the request's model: it names the Gemini format for the guard."""
    return f"/v1beta/models/{getattr(req, 'model', None) or 'gemini'}:generateContent"


def _reply(text: str) -> Any:
    from google.adk.models import LlmResponse
    from google.genai import types

    return LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]))


def cigua_callbacks(client: CiguaScan, server: str = "", max_concurrency: int = 8) -> dict[str, Callable]:
    async def model(scan: Callable[..., Any], *a: Any) -> Any:
        try:
            await asyncio.to_thread(scan, client, *a)
        except CiguaBlocked as e:
            return _reply(reason(e.verdict))
        except CiguaUnavailable as e:
            return _reply(no_verdict(e))
        return None

    async def before_model_callback(callback_context: Any, llm_request: Any) -> Any:
        return await model(converted, _request(llm_request), "request", _path(llm_request))

    async def after_model_callback(callback_context: Any, llm_response: Any) -> Any:
        parts = getattr(getattr(llm_response, "content", None), "parts", None) or []
        texts = [(Attr(p), "text", RESPONSE, None) for p in parts if isinstance(getattr(p, "text", None), str)]
        return await model(redact, texts, max_concurrency)

    async def before_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any) -> dict[str, Any] | None:
        why = await asyncio.to_thread(denied, client, str(getattr(tool, "name", "")), args, server)
        return {"error": why} if why else None

    async def after_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any, tool_response: Any) -> Any:
        new = await asyncio.to_thread(safe_output, client, tool_response, max_concurrency)
        return None if new is tool_response else new

    return {"before_model_callback": before_model_callback, "after_model_callback": after_model_callback,
            "before_tool_callback": before_tool_callback, "after_tool_callback": after_tool_callback}
