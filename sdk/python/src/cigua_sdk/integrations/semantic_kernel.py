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
  ran: a prompt function's reply as RESPONSE (redacted in place,
  CiguaBlocked on a block), any other function's value as TOOL_RESULT,
  replaced in its own shape.
- auto_function_invocation (a function the model chose to call): the agent's
  AgentPolicy decides first. A denial, or no verdict, skips the function
  (next is not awaited) and its result becomes the reason, which the model
  reads. The result of a function that ran is inspected as TOOL_RESULT and
  replaced in its own shape.

A streamed result (invoke_stream) is an async generator when the filter sees
it: its text is not inspected here, only the prompt and the tool calls are.
Use the gateway for streamed replies. Importing this module imports no
Semantic Kernel; a chat prompt and a denied call use its classes.
"""

from __future__ import annotations

import asyncio
import contextvars
from typing import Any, Awaitable, Callable

from ..scan import PROMPT, RESPONSE, CiguaScan
from ._scan import CHAT, Attr, converted, denied, document, redact, safe_output, slot

Filter = Callable[[Any, Callable[[Any], Awaitable[None]]], Awaitable[None]]

# Set while a function the model called runs, so its result is inspected once (by the auto filter).
_auto: contextvars.ContextVar[bool] = contextvars.ContextVar("cigua_sk_auto", default=False)


def _reply(result: Any) -> list[tuple[Any, Any]] | None:
    """The (container, key) of each text of a prompt function's result; None when it holds something that is not text."""
    value = result.value
    if isinstance(value, str):
        return [(Attr(result), "value")]
    out: list[tuple[Any, Any]] = []
    for i, x in enumerate(value if isinstance(value, list) else [value]):
        if isinstance(x, str) and isinstance(value, list):
            out.append((value, i))
        elif isinstance(getattr(x, "content", None), str):  # ChatMessageContent
            out.append((Attr(x), "content"))
        elif isinstance(getattr(x, "text", None), str):  # TextContent
            out.append((Attr(x), "text"))
        else:
            return None
    return out


def _rendered(client: CiguaScan, prompt: str) -> str:
    """The rendered prompt to send: prompt, or the guard's redaction of it. Raises CiguaBlocked."""
    if "<message" not in prompt:  # a text prompt: a chat service sends it as one user message, a text service as text
        return client.check(prompt, PROMPT)
    from semantic_kernel.contents import ChatHistory, ImageContent, TextContent

    try:
        history = ChatHistory.from_rendered_prompt(prompt)
    except Exception:  # not a history Semantic Kernel can send either: inspected as the text it is
        return client.check(prompt, PROMPT)

    def chat(m: Any) -> Any:
        if not all(isinstance(i, (TextContent, ImageContent)) for i in m.items):
            return document(m.to_dict())  # function calls and results: inspected, never rewritten
        return {"role": str(getattr(m.role, "value", m.role)), "content": [
            {"type": "text", "text": slot(Attr(i), "text")} if isinstance(i, TextContent)
            else {"type": "image_url", "image_url": {"url": i.data_uri or str(i.uri or "")}} for i in m.items]}

    v = converted(client, {"messages": [chat(m) for m in history.messages]}, "request", CHAT)
    return prompt if v.passes else history.to_prompt()


def cigua_filters(client: CiguaScan, max_concurrency: int = 8) -> dict[str, Filter]:
    async def prompt_rendering(context: Any, next: Callable[[Any], Awaitable[None]]) -> None:
        await next(context)
        if isinstance(context.rendered_prompt, str) and context.rendered_prompt.strip():
            context.rendered_prompt = await asyncio.to_thread(_rendered, client, context.rendered_prompt)

    async def function_invocation(context: Any, next: Callable[[Any], Awaitable[None]]) -> None:
        await next(context)
        result = context.result
        if result is None or result.value is None or _auto.get() or hasattr(result.value, "__aiter__"):
            return
        texts = _reply(result) if getattr(context.function, "is_prompt", False) else None
        if texts is not None:
            await asyncio.to_thread(redact, client, texts, RESPONSE, max_concurrency)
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

    return {"prompt_rendering": prompt_rendering, "function_invocation": function_invocation,
            "auto_function_invocation": auto_function_invocation}


def add_cigua_filters(kernel: Any, client: CiguaScan, max_concurrency: int = 8) -> None:
    for kind, f in cigua_filters(client, max_concurrency).items():
        kernel.add_filter(kind, f)
