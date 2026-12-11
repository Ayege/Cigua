# Written against litellm 1.112.3 (CustomGuardrail, CustomLogger call hooks).
# https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail
"""A LiteLLM proxy guardrail.

    # litellm config.yaml
    guardrails:
      - guardrail_name: cigua
        litellm_params:
          guardrail: cigua_sdk.integrations.litellm_guardrail.CiguaGuardrail
          mode: [pre_call, post_call]
          api_base: http://cigua-guard:8080
          api_key: os.environ/CIGUA_API_KEY
          agent: spiffe://acme.dev/ns/llm/sa/litellm   # optional

Each call and each reply is sent to the guard whole (/v1/scan/message), in
the format of the route the client called (chat completions, Responses,
Anthropic messages), so the guard reads it as the gateway does: text,
images, audio and files, and the tool calls of a reply (their arguments,
and the agent's AgentPolicy for each call).

- pre_call: the request's messages (and system), or a Responses call's
  input and instructions, are inspected; redacted text replaces the
  original. Other calls (embeddings, images, audio) are not inspected.
- post_call: the reply is inspected and redacted in place. The request's
  system prompt and model go with it, for the prompt-leak rule and the
  binding of encrypted reasoning items (CG-AG-009).
- post_call on a stream (async_post_call_streaming_iterator_hook): the
  chunks are held back until the stream ends, and the whole reply is
  inspected before the first chunk reaches the client. LiteLLM runs
  async_post_call_success_hook on a stream only after it was delivered, so
  that hook cannot stop one. A stream cannot be redacted: the guard blocks
  it instead. A stream longer than max_stream_bytes (4 MiB of events) is
  blocked unread; keep it below the guard's request limit (8 MiB).
  The guardrail never releases a stream window by window: that trade is the
  route profile's (streaming.mode, ADR-0031 amendment of 2026-12-10). For
  windowed streams, send LiteLLM's upstream calls through the gateway.

agent is the identity whose AgentPolicy decides the tool calls of a reply.
Without one, a guard that has any AgentPolicy blocks every reply that calls a
tool (zero trust, CG-AG-004), as the gateway does. route picks the guard's
SecurityProfile.

A block, or a redact verdict without text, raises LiteLLM's
GuardrailRaisedException (status 400, blocked_content set, the CiguaBlocked
as its cause): the client gets a 400 and LiteLLM logs an intervention
(guardrail_intervened). No verdict raises CiguaUnavailable, which LiteLLM
answers with a 500 and logs as a guardrail failure
(guardrail_failed_to_respond). Either way the call fails and nothing of
the reply is sent.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from typing import Any, AsyncIterator, Iterator

from litellm.exceptions import GuardrailRaisedException
from litellm.integrations.custom_guardrail import CustomGuardrail

from ..scan import CiguaBlocked, CiguaScan, Verdict
from ._scan import CHAT, as_text, message, reason
from ._text import texts

# The fields of a model reply: chat and text completions, Responses, Anthropic messages.
_REPLY = ("choices", "output", "content")


def _path(user_api_key_dict: Any) -> str:
    """The route the client called; it names the message format for the guard."""
    route = getattr(user_api_key_dict, "request_route", None)
    return route if isinstance(route, str) and route else CHAT


def _request(data: dict, call_type: Any) -> tuple[str, ...]:
    """The fields of data the model reads (the rest is LiteLLM's own); () for a call that is not a conversation."""
    if "messages" in data:  # chat completions, Anthropic messages
        return ("model", "system", "messages")
    if "responses" in str(call_type):
        return ("model", "instructions", "input")
    return ()


def _context(data: Any) -> dict[str, str]:
    """What a reply scanned on its own needs from its request: the system prompt (joined as the guard joins it) and the model."""
    if not isinstance(data, dict):
        return {}
    system = [data.get("system"), data.get("instructions")]  # Anthropic messages, Responses
    for m in data.get("messages") or data.get("input") or []:
        if isinstance(m, dict) and m.get("role") in ("system", "developer"):
            system.append(m.get("content"))
    model = data.get("model")
    return {"system": "\n\n".join(t for x in system for t in texts(x)), "model": model if isinstance(model, str) else ""}


def _reply(response: Any) -> bool:
    """response is a model reply, not embeddings, images or audio (speech has content too, as bytes)."""
    get = response.get if isinstance(response, dict) else lambda k: getattr(response, k, None)
    return any(isinstance(get(k), list) for k in _REPLY)


def _event(chunk: Any) -> str:
    """One stream chunk as the client reads it: raw SSE text as it is, an object as one data: event."""
    if isinstance(chunk, bytes):
        return chunk.decode("utf-8", "replace")
    if isinstance(chunk, str):
        return chunk
    dump = getattr(chunk, "model_dump", None)  # without the empty fields: the stream stays well under the bound
    return "data: " + as_text(dump(exclude_none=True) if callable(dump) else chunk) + "\n\n"


class CiguaGuardrail(CustomGuardrail):
    def __init__(self, api_base: str | None = None, api_key: str | None = None, max_concurrency: int = 8,
                 max_stream_bytes: int = 4 << 20, agent: str = "", route: str = "", **kwargs: Any):
        # max_concurrency is accepted, and ignored, for configs written for
        # earlier versions, which scanned each text on its own: a call is now
        # one request.
        self.max_stream_bytes = max_stream_bytes
        self.client = CiguaScan(api_base or os.environ.get("CIGUA_API", "http://localhost:8080"),
                                api_key=api_key or os.environ.get("CIGUA_API_KEY"), agent=agent, route=route)
        super().__init__(**kwargs)

    @contextlib.contextmanager
    def _intervention(self) -> Iterator[None]:
        """A block, raised as LiteLLM's guardrail exception: LiteLLM answers 400 and logs an intervention, not a failure."""
        try:
            yield
        except CiguaBlocked as e:
            raise GuardrailRaisedException(guardrail_name=self.guardrail_name, message=reason(e.verdict),
                                           status_code=400, blocked_content=True) from e

    async def async_pre_call_hook(self, user_api_key_dict: Any, cache: Any, data: dict, call_type: str) -> dict:
        keys = _request(data, call_type)
        if keys:
            with self._intervention():
                await asyncio.to_thread(message, self.client, data, "request", _path(user_api_key_dict), keys)
        return data

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict: Any, response: Any) -> Any:
        if _reply(response):
            with self._intervention():
                await asyncio.to_thread(message, self.client, response, "response", _path(user_api_key_dict), **_context(data))
        return response

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict: Any, response: Any,
                                                      request_data: dict) -> AsyncIterator[Any]:
        chunks, events, size = [], [], 0
        with self._intervention():
            async for chunk in response:
                event = _event(chunk)
                size += len(event.encode())
                if size > self.max_stream_bytes:
                    close = getattr(response, "aclose", None)
                    if callable(close):
                        with contextlib.suppress(Exception):  # stop the upstream; the block below is what counts
                            await close()
                    raise CiguaBlocked(Verdict(action="block", reasons=[
                        f"streamed reply longer than {self.max_stream_bytes} bytes: not inspected"]))
                chunks.append(chunk)
                events.append(event)
            if events:
                v = await asyncio.to_thread(self.client.scan_message, "".join(events), "response",
                                            _path(user_api_key_dict), "text/event-stream", **_context(request_data))
                if not v.passes:
                    raise CiguaBlocked(v)
        for chunk in chunks:
            yield chunk
