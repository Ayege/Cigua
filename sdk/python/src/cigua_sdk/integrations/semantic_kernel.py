# Written against semantic-kernel 1.47.0 (Python).
# https://learn.microsoft.com/en-us/semantic-kernel/concepts/enterprise-readiness/filters
"""Semantic Kernel filters.

    from cigua_sdk.integrations.semantic_kernel import add_cigua_filters
    add_cigua_filters(kernel, cigua)

or one at a time, kernel.add_filter(filter_type, filter), from cigua_filters:

- prompt_rendering: the rendered prompt is inspected before it reaches the
  model and replaced by the redacted text when the guard redacts.
  CiguaBlocked stops the function. A chat prompt (one with <message> tags)
  is parsed as Semantic Kernel parses it for a chat service
  (ChatHistory.from_rendered_prompt) and sent whole as a chat completions
  request: each message with its role, images too (B116); a redacted text
  goes back into the history, which becomes the rendered prompt. A message
  with function calls or results is inspected but cannot be rewritten: a
  redaction there blocks.
- function_invocation: the result of every function is inspected after it
  ran: a prompt function's reply as the content of a chat completion, its
  text, reasoning, images, audio and files (redacted in place, CiguaBlocked
  on a block), any other function's value as TOOL_RESULT, replaced in its
  own shape.
- auto_function_invocation (a function the model chose to call): the agent's
  AgentPolicy decides first. A denial, or no verdict, skips the function
  (next is not awaited) and its result becomes the reason, which the model
  reads. The result of a function that ran is inspected as TOOL_RESULT and
  replaced in its own shape.

A streamed result (kernel.invoke_stream) is held until it ends, then
inspected whole, then yielded: a prompt function's reply as the content of a
chat completion (each choice's text and reasoning, joined; a redacted text
goes into the choice's first chunk of that kind, the others are emptied;
CiguaBlocked, raised where the stream is read, on a block), any other
function's chunks as TOOL_RESULT in their own shape. Function calls in a
streamed reply are decided by the auto filter when they run.

guard_chat_service(cigua, service) is a chat completion service (or a text
completion service) whose every model call goes through the guard, with or
without a kernel function: an agent's invoke and invoke_stream
(ChatCompletionAgent(service=...)), get_chat_message_contents and
get_streaming_chat_message_contents called directly, and each round of the
service's own function-calling loop. The chat history is sent whole, as a
chat completions request (text, reasoning, images, audio and files, function
calls and results), and redacted in place; the reply's text, reasoning and
media are inspected as the content of a chat completion, with the history's
system prompt, and redacted in place. A streamed reply is held back until
the model's stream ends: nothing is yielded before the whole reply passed,
and CiguaBlocked is raised where the stream is read. A redacted reply drops
the provider's own copy of it (inner_content). The function calls the model
makes are not decided here: the kernel's auto filter decides them, so add
the filters to the kernel the service runs in (an agent's: agent.kernel).
Without them, a call that would run the model's function calls (function
calling on, functions in the kernel) raises CiguaBlocked before the model is
asked; calls the caller runs itself are the caller's to check. With both on,
a prompt function's reply is inspected twice. Agents that hold their own
client (OpenAIAssistantAgent, OpenAIResponsesAgent, AzureAIAgent,
BedrockAgent) call no chat service: use the gateway for them. Importing this
module imports no Semantic Kernel; a chat prompt and a denied call use its
classes.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import inspect
from typing import Any, AsyncIterator, Awaitable, Callable

from ..scan import PROMPT, CiguaBlocked, CiguaScan, Verdict
from ._scan import CHAT, Attr, Slot, as_text, converted, denied, document, media, safe_output, slot, subclassed

Filter = Callable[[Any, Callable[[Any], Awaitable[None]]], Awaitable[None]]

# Set while a function the model called runs, so its result is inspected once (by the auto filter).
_auto: contextvars.ContextVar[bool] = contextvars.ContextVar("cigua_sk_auto", default=False)


# The kinds of content item that are text (TextContent, ReasoningContent and their streamed forms).
_TEXT = ("text", "reasoning")


def _kind(item: Any) -> str:
    return str(getattr(item, "content_type", "") or "")


def _part(item: Any) -> dict[str, Any]:
    """A content item as a chat content part: text as a slot, media as a data URI or a reference, anything else as
    the JSON text it is (a redaction there cannot be put back: it blocks)."""
    kind = _kind(item)
    if kind in _TEXT and isinstance(getattr(item, "text", None), str):
        return {"type": "text", "text": slot(Attr(item), "text")}
    if kind in ("image", "audio", "binary"):
        data = getattr(item, "data", None)  # the bytes, as base64: SK's own data_uri of bytes may not be
        if isinstance(data, (bytes, bytearray)) and data:
            uri = f"data:{getattr(item, 'mime_type', '') or ''};base64,{base64.b64encode(bytes(data)).decode()}"
        else:
            uri = getattr(item, "data_uri", "") or str(getattr(item, "uri", "") or "")
        if uri:
            return media(uri, kind == "image", "file_data" if uri.startswith("data:") else "file_url")
    return {"type": "text", "text": as_text(document(item))}


def _role(m: Any) -> str:
    role = getattr(m, "role", "")
    return str(getattr(role, "value", role) or "user")


def _messages(history: Any) -> tuple[dict[str, Any], str]:
    """A ChatHistory as a chat completions request whose strings are slots of the history, and its system prompt."""
    out: list[dict[str, Any]] = []
    system: list[str] = []
    for m in getattr(history, "messages", None) or []:
        parts: list[Any] = []
        calls: list[dict[str, Any]] = []
        for item in getattr(m, "items", None) or []:
            kind = _kind(item)
            if kind == "function_call":
                args = getattr(item, "arguments", None)
                calls.append({"id": str(getattr(item, "id", "") or ""), "type": "function", "function": {
                    "name": str(getattr(item, "name", "") or ""),
                    "arguments": slot(Attr(item), "arguments") if isinstance(args, str) else as_text(args or {})}})
            elif kind == "function_result":  # what SK sends: the result as text
                result = getattr(item, "result", None)
                out.append({"role": "tool", "tool_call_id": str(getattr(item, "id", "") or ""),
                            "content": slot(Attr(item), "result") if isinstance(result, str) else str(result)})
            else:
                parts.append(_part(item))
        role = _role(m)
        if role in ("system", "developer"):
            system += [str(getattr(i, "text", "")) for i in getattr(m, "items", None) or [] if _kind(i) == "text"]
        if parts or calls:
            msg: dict[str, Any] = {"role": role, "content": parts or None}
            if calls:
                msg["tool_calls"] = calls
            out.append(msg)
    return {"messages": out}, "\n\n".join(system)


def _choices(replies: Any) -> dict[str, Any]:
    """A service's replies (ChatMessageContent or TextContent) as a chat completion whose strings are slots of them.

    Function calls are left out: the auto filter decides each when it runs.
    """
    choices = []
    for i, m in enumerate(replies or []):
        if isinstance(m, str):
            content = [{"type": "text", "text": slot(replies, i)}]
        else:
            items = getattr(m, "items", None)
            content = [_part(x) for x in ([m] if items is None else items) if _kind(x) != "function_call"]
        choices.append({"index": i, "message": {"role": "assistant", "content": content}})
    return {"choices": choices}


def _prompt_reply(result: Any) -> dict[str, Any] | None:
    """A prompt function's result as a chat completion whose strings are slots of it; None when it holds something
    that is not a reply (inspected as a tool's output then)."""
    value = result.value
    if isinstance(value, str):
        return {"choices": [{"index": 0, "message": {"role": "assistant", "content": [{"type": "text", "text": slot(Attr(result), "value")}]}}]}
    replies = value if isinstance(value, list) else [value]
    if not all(isinstance(x, str) or getattr(x, "items", None) is not None or _kind(x) in _TEXT for x in replies):
        return None
    return _choices(replies)


def _streamed(held: list[Any]) -> tuple[list[tuple[int, list[tuple[Any, Any]]]], dict[int, list[Any]]]:
    """A streamed reply's text slots, (choice, slots) by choice and kind (text, reasoning), in order; and each choice's
    other items (not function calls) as chat content parts.

    A chunk is a list of StreamingChatMessageContent (their items) or of
    StreamingTextContent, or a string.
    """
    groups: dict[tuple[int, str], list[tuple[Any, Any]]] = {}
    others: dict[int, list[Any]] = {}
    for i, chunk in enumerate(held):
        for j, x in enumerate(chunk if isinstance(chunk, list) else [chunk]):
            if isinstance(x, str):
                groups.setdefault((0, "text"), []).append((chunk, j) if isinstance(chunk, list) else (held, i))
                continue
            choice = getattr(x, "choice_index", 0) or 0
            for t in [x] if _kind(x) in _TEXT else getattr(x, "items", None) or []:
                kind = _kind(t)
                if kind in _TEXT and isinstance(getattr(t, "text", None), str):
                    groups.setdefault((choice, kind), []).append((Attr(t), "text"))
                elif kind != "function_call":
                    others.setdefault(choice, []).append(_part(t))
    return [(choice, texts) for (choice, _), texts in groups.items()], others


async def _drained(stream: Any) -> list[Any]:
    """Every chunk of a stream (an async generator, or a function's generator), read to its end."""
    return [chunk async for chunk in stream] if hasattr(stream, "__aiter__") else await asyncio.to_thread(list, stream)


def _forget(replies: Any) -> None:
    """Drop the provider's own reply (inner_content) from replies, or chunks, a redaction changed: it holds the
    original text."""
    for m in replies:
        for x in m if isinstance(m, list) else [m]:
            for obj in [x, *(getattr(x, "items", None) or [])]:
                if getattr(obj, "inner_content", None) is not None:
                    obj.inner_content = None


def _put_back(client: CiguaScan, held: list[Any], system: str) -> None:
    """A held streamed reply inspected whole as a chat completion; each redacted text goes into its first chunk."""
    groups, others = _streamed(held)
    if not groups and not others:
        return
    whole = [{"text": "".join(box[key] for box, key in texts)} for _, texts in groups]
    choices: dict[int, list[Any]] = {}
    for (choice, _), w in zip(groups, whole):
        choices.setdefault(choice, []).append({"type": "text", "text": Slot(w, "text")})
    for choice, parts in others.items():
        choices.setdefault(choice, []).extend(parts)
    before = [w["text"] for w in whole]
    doc = {"choices": [{"index": c, "message": {"role": "assistant", "content": parts}} for c, parts in sorted(choices.items())]}
    if converted(client, doc, "response", CHAT, **({"system": system} if system else {})).passes:
        return
    for w, text, (_, texts) in zip(whole, before, groups):
        if w["text"] != text:  # redacted: the text goes into its first chunk
            for n, (box, key) in enumerate(texts):
                box[key] = w["text"] if n == 0 else ""
    _forget(held)


async def _held_reply(client: CiguaScan, stream: Any, system: str = "") -> AsyncIterator[Any]:
    """A streamed reply, yielded after the whole of it was inspected as the content of a chat completion."""
    held = await _drained(stream)
    await asyncio.to_thread(_put_back, client, held, system)
    for chunk in held:
        yield chunk


async def _held_output(client: CiguaScan, stream: Any) -> AsyncIterator[Any]:
    """A function's streamed output, yielded after its chunks were inspected as TOOL_RESULT in their own shape."""
    held = await _drained(stream)
    new = await asyncio.to_thread(safe_output, client, held)
    for chunk in new if isinstance(new, list) else [new]:
        yield chunk


def _rendered(client: CiguaScan, prompt: str) -> str:
    """The rendered prompt to send: prompt, or the guard's redaction of it. Raises CiguaBlocked."""
    if "<message" not in prompt:  # a text prompt: a chat service sends it as one user message, a text service as text
        return client.check(prompt, PROMPT, provenance="unknown")  # a rendered template: it may hold retrieved text
    from semantic_kernel.contents import ChatHistory, ImageContent, TextContent

    try:
        history = ChatHistory.from_rendered_prompt(prompt)
    except Exception:  # not a history Semantic Kernel can send either: inspected as the text it is
        return client.check(prompt, PROMPT, provenance="unknown")  # a rendered template: it may hold retrieved text

    def chat(m: Any) -> Any:
        if not all(isinstance(i, (TextContent, ImageContent)) for i in m.items):
            return document(m.to_dict())  # function calls and results: inspected, never rewritten
        return {"role": str(getattr(m.role, "value", m.role)), "content": [
            {"type": "text", "text": slot(Attr(i), "text")} if isinstance(i, TextContent) else _part(i) for i in m.items]}

    v = converted(client, {"messages": [chat(m) for m in history.messages]}, "request", CHAT, prompt_origin="unknown")
    return prompt if v.passes else history.to_prompt()


def cigua_filters(client: CiguaScan, max_concurrency: int = 8) -> dict[str, Filter]:
    async def prompt_rendering(context: Any, next: Callable[[Any], Awaitable[None]]) -> None:
        await next(context)
        if isinstance(context.rendered_prompt, str) and context.rendered_prompt.strip():
            context.rendered_prompt = await asyncio.to_thread(_rendered, client, context.rendered_prompt)

    async def function_invocation(context: Any, next: Callable[[Any], Awaitable[None]]) -> None:
        await next(context)
        result = context.result
        if result is None or result.value is None or _auto.get():
            return
        prompt = getattr(context.function, "is_prompt", False)
        if hasattr(result.value, "__aiter__") or inspect.isgenerator(result.value):  # invoke_stream
            result.value = _held_reply(client, result.value) if prompt else _held_output(client, result.value)
            return
        doc = _prompt_reply(result) if prompt else None
        if doc is not None:
            if not (await asyncio.to_thread(converted, client, doc, "response", CHAT)).passes:
                _forget(result.value if isinstance(result.value, list) else [result.value])
        else:
            new = await asyncio.to_thread(safe_output, client, result.value)
            if new is not result.value:
                result.value = new

    async def auto_function_invocation(context: Any, next: Callable[[Any], Awaitable[None]]) -> None:
        fn = context.function
        why = await asyncio.to_thread(denied, client, str(getattr(fn, "name", "")), dict(context.arguments or {}),
                                      str(getattr(fn, "plugin_name", "") or ""))
        if why:
            if context.function_result is None:
                from semantic_kernel.functions.function_result import FunctionResult

                context.function_result = FunctionResult(function=fn.metadata, value=why)
            else:
                context.function_result.value = why
            return
        token = _auto.set(True)
        try:
            await next(context)
        finally:
            _auto.reset(token)
        result = context.function_result
        if result is not None and result.value is not None:
            new = await asyncio.to_thread(safe_output, client, result.value)
            if new is not result.value:
                result.value = new

    auto_function_invocation._cigua_auto = True  # type: ignore[attr-defined]  # guard_chat_service looks for it
    return {"prompt_rendering": prompt_rendering, "function_invocation": function_invocation,
            "auto_function_invocation": auto_function_invocation}


def add_cigua_filters(kernel: Any, client: CiguaScan, max_concurrency: int = 8) -> None:
    for kind, f in cigua_filters(client, max_concurrency).items():
        kernel.add_filter(kind, f)


def _replied(client: CiguaScan, replies: Any, system: str) -> Any:
    """A service's replies inspected as a chat completion, redacted in place; CiguaBlocked on a block."""
    if not converted(client, _choices(replies), "response", CHAT, **({"system": system} if system else {})).passes:
        _forget(replies)
    return replies


def _unguarded_calls(service: Any, settings: Any, kernel: Any) -> None:
    """CiguaBlocked when the service's own loop would run the model's function calls with no auto filter of ours in
    the kernel: nothing else decides them."""
    behavior = getattr(settings, "function_choice_behavior", None)
    if (kernel is None or not getattr(service, "SUPPORTS_FUNCTION_CALLING", False) or not getattr(kernel, "plugins", None)
            or not getattr(behavior, "auto_invoke_kernel_functions", False)):
        return
    if any(getattr(f, "_cigua_auto", False) for _, f in getattr(kernel, "auto_function_invocation_filters", None) or []):
        return
    raise CiguaBlocked(Verdict(action="block", reasons=[
        "guard_chat_service: the kernel runs the model's function calls with no Cigua filter to decide them; "
        "add_cigua_filters(kernel, cigua) on the kernel the service runs in (an agent's: agent.kernel)"]))


def _request(client: CiguaScan, history: Any) -> str:
    """A chat history inspected whole as a chat request, redacted in place; returns its system prompt."""
    doc, system = _messages(history)
    converted(client, doc, "request", CHAT)
    return system


def guard_chat_service(client: CiguaScan, service: Any) -> Any:
    """A Semantic Kernel chat (or text) completion service whose every model call goes through the guard.

    The service given is left as it is; the one returned is still an
    instance of its class. It wraps the methods each connector implements
    (_inner_get_chat_message_contents and its streaming form, or the text
    ones), which every public method and the function-calling loop call.
    """
    kind = type(service)
    methods: dict[str, Any] = {}

    async def chat(self: Any, chat_history: Any, settings: Any, *a: Any, **kw: Any) -> Any:
        system = await asyncio.to_thread(_request, client, chat_history)
        replies = await kind._inner_get_chat_message_contents(self, chat_history, settings, *a, **kw)
        return await asyncio.to_thread(_replied, client, replies, system)

    async def chat_stream(self: Any, chat_history: Any, settings: Any, *a: Any, **kw: Any) -> AsyncIterator[Any]:
        system = await asyncio.to_thread(_request, client, chat_history)
        async for chunk in _held_reply(client, kind._inner_get_streaming_chat_message_contents(
                self, chat_history, settings, *a, **kw), system):
            yield chunk

    async def text(self: Any, prompt: str, settings: Any, *a: Any, **kw: Any) -> Any:
        prompt = await asyncio.to_thread(client.check, prompt, PROMPT, provenance="unknown") if prompt.strip() else prompt
        return await asyncio.to_thread(_replied, client, await kind._inner_get_text_contents(self, prompt, settings, *a, **kw), "")

    async def text_stream(self: Any, prompt: str, settings: Any, *a: Any, **kw: Any) -> AsyncIterator[Any]:
        prompt = await asyncio.to_thread(client.check, prompt, PROMPT, provenance="unknown") if prompt.strip() else prompt
        async for chunk in _held_reply(client, kind._inner_get_streaming_text_contents(self, prompt, settings, *a, **kw)):
            yield chunk

    async def contents(self: Any, chat_history: Any, settings: Any, **kw: Any) -> Any:
        _unguarded_calls(self, settings, kw.get("kernel"))
        return await kind.get_chat_message_contents(self, chat_history, settings, **kw)

    async def contents_stream(self: Any, chat_history: Any, settings: Any, **kw: Any) -> AsyncIterator[Any]:
        _unguarded_calls(self, settings, kw.get("kernel"))
        async for chunk in kind.get_streaming_chat_message_contents(self, chat_history, settings, **kw):
            yield chunk

    for name, method in (("_inner_get_chat_message_contents", chat), ("_inner_get_streaming_chat_message_contents", chat_stream),
                         ("_inner_get_text_contents", text), ("_inner_get_streaming_text_contents", text_stream)):
        if hasattr(kind, name):
            methods[name] = method
    if not methods:
        raise TypeError(f"{kind.__name__} is not a Semantic Kernel chat or text completion service")
    for name, method in (("get_chat_message_contents", contents), ("get_streaming_chat_message_contents", contents_stream)):
        if hasattr(kind, name):  # where the function-calling loop starts: it runs the calls the model makes
            methods[name] = method
    return subclassed(service, **methods)
