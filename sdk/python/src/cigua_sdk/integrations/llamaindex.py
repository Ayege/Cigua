# Written against llama-index-core 0.14.26 (llama-index-instrumentation 0.6.0).
# https://developers.llamaindex.ai/python/framework/module_guides/observability/callbacks/
# https://developers.llamaindex.ai/python/framework/module_guides/observability/instrumentation/
# https://developers.llamaindex.ai/python/framework/module_guides/deploying/agents/tools/
"""LlamaIndex: a callback handler, a tool wrapper and a query engine wrapper.

    from llama_index.core import Settings
    from llama_index.core.callbacks import CallbackManager
    from cigua_sdk.integrations.llamaindex import CiguaCallbackHandler, CiguaQueryEngine, guard_tools

    Settings.callback_manager = CallbackManager([CiguaCallbackHandler(cigua)])
    agent = FunctionAgent(tools=guard_tools(cigua, tools), llm=llm)
    engine = CiguaQueryEngine(cigua, index.as_query_engine())

What each one can do:

- CiguaCallbackHandler (the CallbackManager API): every LLM call's messages
  or prompt, and its reply, are inspected. The messages go to the guard
  whole, as a chat completions request (/v1/scan/message): text blocks,
  image, audio, video and document blocks (their inline data, or the local
  file at their path, read as LlamaIndex reads it to send, up to
  max_file_bytes, 16 MiB by default: a larger file, or a path that is not a
  regular file, blocks the call, and the bytes read are put in the block so
  the model gets what was inspected; a URL is a reference the guard never
  fetches), and tool messages as tool results. CallbackManager does not
  catch what a handler raises, so CiguaBlocked stops the call. The reply
  goes as the content of a chat completion, its blocks converted the same
  way. A handler cannot rewrite the text, so a redact verdict blocks too, and
  it cannot hold a stream back: a streamed reply (stream_chat, astream_chat)
  reaches the caller as it comes, and the handler sees it only when it ends.
- The instrumentation API (dispatcher event and span handlers) is
  observe-only: the dispatcher discards whatever a handler raises
  ("except BaseException: pass"), so nothing can be blocked there and no
  hook is offered for it. LlamaIndex agents no longer send tool calls to the
  CallbackManager either; guard the tools themselves.
- guard_tool / guard_tools: the agent's AgentPolicy decides before the tool
  runs (CiguaBlocked, which the agent hands to the model as the tool's
  error). The output is inspected as TOOL_RESULT and replaced in its own
  shape: redacted strings where the guard redacts, a notice where it blocks.
- CiguaQueryEngine: the query is inspected (and redacted) before the engine
  runs and the answer after it. A streamed answer has no text to inspect
  here and is blocked; use the callback handler or the gateway for streams.

No import of LlamaIndex is needed: the handler and the wrappers work by the
methods the framework calls.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import mimetypes
import os
import stat
from typing import Any, Iterable

from ..scan import PROMPT, RESPONSE, CiguaBlocked, CiguaScan, Verdict
from ._scan import CHAT, arguments, document, media, safe_output, subclassed
from ._text import joined

# The payload and media type fields of LlamaIndex's media blocks.
_MEDIA = (("image", "image_mimetype"), ("audio", "format"), ("video", "video_mimetype"), ("data", "document_mimetype"))


def _role(m: Any) -> str:
    role = getattr(m, "role", "")
    return str(getattr(role, "value", role))


def _text(m: Any) -> str:
    """The text of a ChatMessage (its text blocks) or of a response object."""
    for name in ("content", "text"):
        v = getattr(m, name, None)
        if isinstance(v, str):
            return v
    return joined([getattr(b, "text", "") for b in getattr(m, "blocks", None) or []])


def _base64(data: bytes) -> str:
    """A block's payload as base64: LlamaIndex stores it encoded, raw bytes are encoded here."""
    try:
        base64.b64decode(data, validate=True)
        return data.decode("ascii")
    except (binascii.Error, ValueError):
        return base64.b64encode(data).decode()


def _refused(why: str) -> CiguaBlocked:
    """CiguaBlocked for what cannot be inspected: it is never passed on unread."""
    return CiguaBlocked(Verdict(action="block", reasons=[why]))


def _local(path: Any, limit: int) -> bytes:
    """The bytes of a block's local file, read as LlamaIndex reads them to send; CiguaBlocked when they cannot be inspected."""
    try:
        # O_NONBLOCK: a FIFO put at the path opens at once and is refused below, instead of waiting for a writer.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise _refused(f"the local file of a message block is not a regular file: {path}")
            with open(fd, "rb", closefd=False) as f:
                data = f.read(limit + 1)
        finally:
            os.close(fd)
    except OSError as e:
        raise _refused(f"the local file of a message block cannot be read: {e}") from None
    if len(data) > limit:
        raise _refused(f"the local file of a message block is over {limit} bytes, the most that is inspected: {path}")
    return data


def _block(b: Any, max_file_bytes: int) -> Any:
    """A content block as a chat content part: text, media inline as a data URI, a URL as a reference.

    A block given by a local path is read here (resolve_binary reads the
    bytes, then the path, then the URL), and the bytes go into the block.
    """
    if isinstance(getattr(b, "text", None), str):
        return {"type": "text", "text": b.text}
    path = getattr(b, "path", None)
    for field, kind in _MEDIA:
        data = getattr(b, field, None)
        if data is None and path and hasattr(b, field):
            data = base64.b64encode(_local(path, max_file_bytes))  # encoded, as LlamaIndex keeps a payload
            setattr(b, field, data)
        if isinstance(data, (bytes, bytearray)):
            mime = str(getattr(b, kind, None) or "")
            if field == "audio" and mime and "/" not in mime:
                mime = "audio/" + mime  # AudioBlock.format: wav, mp3
            if not mime and path:
                mime = mimetypes.guess_type(str(path))[0] or ""
            uri = f"data:{mime};base64,{_base64(bytes(data))}"
            return media(uri, field == "image")
    url = getattr(b, "url", None)
    return media(str(url), image=True) if url else document(b)


def _chat(m: Any, max_file_bytes: int) -> dict[str, Any]:
    """A ChatMessage as an OpenAI chat message."""
    role = {"chatbot": "assistant", "model": "assistant"}.get(_role(m), _role(m) or "user")
    blocks = getattr(m, "blocks", None)
    out: dict[str, Any] = {"role": role, "content": [_block(b, max_file_bytes) for b in blocks] if blocks else _text(m)}
    call_id = (getattr(m, "additional_kwargs", None) or {}).get("tool_call_id")
    if role == "tool" and call_id:
        out["tool_call_id"] = str(call_id)
    return out


class CiguaCallbackHandler:
    """CallbackManager handler (the shape of llama_index.core.callbacks.base_handler.BaseCallbackHandler)."""

    def __init__(self, client: CiguaScan, max_file_bytes: int = 16 << 20):
        self.client, self.max_file_bytes = client, max_file_bytes
        self.event_starts_to_ignore: list[Any] = []
        self.event_ends_to_ignore: list[Any] = []

    def _scan(self, text: Any, direction: str, provenance: str = "") -> None:
        if not isinstance(text, str) or not text.strip():
            return
        v = self.client.scan(text, direction, provenance=provenance)
        if not v.passes:
            raise CiguaBlocked(v)

    def on_event_start(self, event_type: Any, payload: dict | None = None, event_id: str = "", parent_id: str = "", **kwargs: Any) -> str:
        if str(getattr(event_type, "value", event_type)) == "llm" and payload:
            messages = payload.get("messages")
            if messages:
                v = self.client.scan_message({"messages": document([_chat(m, self.max_file_bytes) for m in messages])}, "request", CHAT)
                if not v.passes:
                    raise CiguaBlocked(v)
            self._scan(payload.get("formatted_prompt"), PROMPT, "unknown")  # it may hold retrieved text
        return event_id

    def on_event_end(self, event_type: Any, payload: dict | None = None, event_id: str = "", **kwargs: Any) -> None:
        if str(getattr(event_type, "value", event_type)) == "llm" and payload:
            chat, completion = payload.get("response"), payload.get("completion")
            if chat is not None:
                reply = {**_chat(getattr(chat, "message", chat), self.max_file_bytes), "role": "assistant"}
            elif completion is not None:
                reply = {"role": "assistant", "content": _text(completion)}
            else:
                return
            v = self.client.scan_message({"choices": [{"index": 0, "message": document(reply)}]}, "response", CHAT)
            if not v.passes:
                raise CiguaBlocked(v)

    def start_trace(self, trace_id: str | None = None) -> None:
        pass

    def end_trace(self, trace_id: str | None = None, trace_map: dict | None = None) -> None:
        pass


def _name(tool: Any) -> str:
    meta = getattr(tool, "metadata", None)
    get = getattr(meta, "get_name", None)
    return str(get() if callable(get) else getattr(meta, "name", "") or "")


def _output(client: CiguaScan, out: Any) -> Any:
    """A ToolOutput with its text and its raw output inspected; any other result inspected as it is."""
    if not hasattr(out, "raw_output"):
        return safe_output(client, out)
    text = out.content if isinstance(getattr(out, "content", None), str) else ""
    new = safe_output(client, text)
    if new != text:
        out.content = new
    out.raw_output = new if out.raw_output == text else safe_output(client, out.raw_output)
    return out


def guard_tool(client: CiguaScan, tool: Any, server: str = "") -> Any:
    """tool (a BaseTool) with call and acall guarded; the tool given is left as it is."""
    kind = type(tool)

    def call(self: Any, *a: Any, **kw: Any) -> Any:
        client.check_tool(_name(self), arguments(kw or (a[0] if a else {})), server)
        return _output(client, kind.call(self, *a, **kw))

    async def acall(self: Any, *a: Any, **kw: Any) -> Any:
        await asyncio.to_thread(client.check_tool, _name(self), arguments(kw or (a[0] if a else {})), server)
        return await asyncio.to_thread(_output, client, await kind.acall(self, *a, **kw))

    methods: dict[str, Any] = {"call": call}
    if hasattr(kind, "acall"):
        methods["acall"] = acall
    return subclassed(tool, **methods)


def guard_tools(client: CiguaScan, tools: Iterable[Any], server: str = "") -> list[Any]:
    return [guard_tool(client, t, server) for t in tools]


class CiguaQueryEngine:
    """A query engine (or chat engine: anything with query/aquery) behind the guard."""

    def __init__(self, client: CiguaScan, engine: Any):
        self.client, self.engine = client, engine

    def __getattr__(self, name: str) -> Any:
        return getattr(self.engine, name)

    def _query(self, query: Any) -> Any:
        if isinstance(query, str):
            return self.client.check(query, PROMPT)
        text = getattr(query, "query_str", None)  # a QueryBundle
        if isinstance(text, str) and text.strip():
            query.query_str = self.client.check(text, PROMPT)
        return query

    def _answer(self, response: Any) -> Any:
        text = getattr(response, "response", None)
        if not isinstance(text, str):  # a streaming or structured response: nothing here can be inspected
            raise _refused("the response has no text to inspect")
        if text.strip():
            response.response = self.client.check(text, RESPONSE)
        return response

    def query(self, query: Any) -> Any:
        return self._answer(self.engine.query(self._query(query)))

    async def aquery(self, query: Any) -> Any:
        query = await asyncio.to_thread(self._query, query)
        return await asyncio.to_thread(self._answer, await self.engine.aquery(query))
