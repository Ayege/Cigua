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
- after_model_callback: the reply is sent to the guard whole, as a Gemini
  generateContent response: its text and thought parts, and its images,
  audio and files (inline data). Redacted text replaces the original in
  place; a block, or no verdict, returns an LlmResponse in place of the
  reply. Its function calls are decided when the tool runs. With streaming
  (StreamingMode.SSE), each partial reply is held back: the hook answers it
  with an empty partial, so no text of it reaches the caller, and the whole
  reply ADK aggregates when the model's stream ends is inspected before it
  is yielded. A streaming caller sees nothing until then. Live (run_live)
  calls the hook only with the model's output transcription so far, a copy
  ADK reads any answer to as a block that ends the turn: that text is
  inspected as the reply, a block or a redaction ends the turn, and the
  audio itself reaches the caller as it comes, read by no hook.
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

from ..scan import CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import Attr, converted, denied, document, no_verdict, reason, safe_output, slot, slotted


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


def _path(model: Any) -> str:
    """The generateContent path of a model: it names the Gemini format for the guard."""
    return f"/v1beta/models/{model or 'gemini'}:generateContent"


def _response(resp: Any) -> dict[str, Any]:
    """An LlmResponse as a Gemini generateContent response whose strings are slots of it; its function calls are
    left out (before_tool_callback decides each)."""
    parts = getattr(getattr(resp, "content", None), "parts", None) or []
    return {"candidates": [{"content": {"role": "model", "parts": [
        _part(p) for p in parts if getattr(p, "function_call", None) is None]}}]}


def _reply(text: str) -> Any:
    from google.adk.models import LlmResponse
    from google.genai import types

    return LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]))


def _held() -> Any:
    """An empty partial reply, in place of a streamed chunk the guard has not seen whole yet."""
    from google.adk.models import LlmResponse

    held = LlmResponse(content=None)
    held.partial = True
    return held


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
        return await model(converted, _request(llm_request), "request", _path(getattr(llm_request, 'model', None)))

    async def after_model_callback(callback_context: Any, llm_response: Any) -> Any:
        path = _path(getattr(llm_response, "model_version", None))
        parts = getattr(getattr(llm_response, "content", None), "parts", None)
        spoken = getattr(getattr(llm_response, "output_transcription", None), "text", None)
        if not parts and isinstance(spoken, str):  # live: what the model said so far; ADK passes a copy, so it is
            if not spoken.strip():                  # never held, and a redaction cannot be put back: it blocks
                return None
            return await model(converted, {"candidates": [{"content": {"role": "model", "parts": [{"text": spoken}]}}]},
                               "response", path)
        if getattr(llm_response, "partial", None):  # held: the aggregated reply that ends the stream is inspected
            return _held()
        if not parts:
            return None
        return await model(converted, _response(llm_response), "response", path)

    async def before_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any) -> dict[str, Any] | None:
        why = await asyncio.to_thread(denied, client, str(getattr(tool, "name", "")), args, server)
        return {"error": why} if why else None

    async def after_tool_callback(tool: Any, args: dict[str, Any], tool_context: Any, tool_response: Any) -> Any:
        new = await asyncio.to_thread(safe_output, client, tool_response)
        return None if new is tool_response else new

    return {"before_model_callback": before_model_callback, "after_model_callback": after_model_callback,
            "before_tool_callback": before_tool_callback, "after_tool_callback": after_tool_callback}
