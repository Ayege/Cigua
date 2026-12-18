# Written against ag2 0.14.0 (the `autogen` package: ConversableAgent; the hooks named here except the
# safeguard_ ones are also in pyautogen 0.2) and autogen-agentchat / autogen-core 0.7.5.
# https://docs.ag2.ai/0.9.9/docs/api-reference/autogen/ConversableAgent/
# https://github.com/ag2ai/ag2/blob/v0.14.0/autogen/agentchat/conversable_agent.py (hook_lists, register_hook)
# https://microsoft.github.io/autogen/stable/user-guide/core-user-guide/components/tools.html
# https://microsoft.github.io/autogen/stable/user-guide/core-user-guide/components/model-clients.html
# AG2 1.x: written against ag2 1.4.1 (the `ag2` package): ag2/middleware/base.py (BaseMiddleware, Middleware),
# ag2/agent.py (_wrap_in_middleware), ag2/tools/final/function_tool.py (on_tool_execution), ag2/events.
"""AutoGen / AG2: hooks and a reply function for ConversableAgent, and wrappers for tools and model clients.

Classic API (ag2 0.x and pyautogen 0.2: ConversableAgent):

    from cigua_sdk.integrations.autogen import guard_tool, register
    register(assistant, cigua)                       # register_hook, for the hooks the agent has
    register(user_proxy, cigua, sends=PROMPT)
    user_proxy.register_for_execution()(guard_tool(cigua, fetch))

- process_all_messages_before_reply: the messages the agent is about to
  answer (OpenAI chat dicts) are sent to the guard whole, as a chat
  completions request (/v1/scan/message), so their images, audio and files
  are inspected too, and tool messages count as tool results. The hook
  returns the messages with redacted text in place; CiguaBlocked stops the
  reply.
- process_message_before_send: the message the agent sends is inspected as
  a reply (the content of a chat completion; its tool calls are decided
  when the tool runs) unless sends says otherwise (a user proxy sends
  prompts: a request), and returned redacted. A string message is
  inspected as text. CiguaBlocked stops the send.
- safeguard_tool_inputs / safeguard_tool_outputs (ag2 only): the agent's
  AgentPolicy decides before a tool runs (CiguaBlocked), and the tool's
  result is replaced when the guard redacts or blocks it. ag2 calls these
  on the synchronous tool path only, so guard the tool functions as well.
- cigua_reply(cigua) is the same input check as a reply function, for
  register_reply(trigger, cigua_reply(cigua), position=0): a block, or no
  verdict, becomes the agent's final reply and no other reply function runs.

autogen-agentchat / autogen-core (0.4 and later):

    agent = AssistantAgent("bot", model_client=guard_model_client(cigua, model_client),
                           tools=[guard_tool(cigua, tool)])

- guard_model_client: the messages of create and create_stream are sent to
  the guard whole, as a chat completions request (images as data URIs,
  function results as tool messages), and redacted in place; the reply goes
  as a chat completion, its text and thought with the request's system
  prompt, and is redacted in place (CiguaBlocked on a block). Its function
  calls are decided when the tool runs (guard_tool). A stream is held back
  until its end, when the whole reply has been inspected: only the final
  CreateResult is yielded, none of the chunks before it.
- guard_tool: a function, or a tool with run_json. The agent's AgentPolicy
  decides before it runs (CiguaBlocked); the result is inspected as
  TOOL_RESULT and replaced in its own shape.

AG2 1.x (the `ag2` package: Agent and middleware):

    agent = Agent("bot", config=config, middleware=[cigua_middleware(cigua)])

- on_llm_call: the events the model is about to read (requests with their
  text, images, documents, audio and URLs, earlier replies, tool results)
  are sent to the guard whole, as a chat completions request, and the model
  reads a copy with redacted text in place; the agent's history keeps the
  original. A redaction in a tool call's arguments or in data parts cannot
  be put back: it blocks. The reply's text is inspected and redacted before
  the agent keeps or returns it. CiguaBlocked stops the turn.
- on_tool_execution: the agent's AgentPolicy decides before a tool runs; a
  denial, or no verdict, becomes the tool's error (a ToolErrorEvent), which
  the model reads, and the tool does not run. The text and data parts of the
  result, an error's text included, are inspected as TOOL_RESULT in one
  request and replaced in their own shape. Binary parts of a result are not
  inspected.
- A provider client that streams publishes its chunks, and the reply's
  text, to the agent's stream while it runs, before the middleware has the
  reply. The model call gets a context whose `send` holds the text events
  (ModelMessageChunk, ModelMessage, MultipartModelMessage) until the reply
  passed: an observer of the stream reads the reply as it streamed when it
  passes, one chunk and one message of the redacted text when the guard
  redacted it, and nothing of a blocked reply, a failed call, or text with
  no message in the reply. Held chunks arrive together at the end of the
  call, not as they stream. A provider's own copy of the whole turn (a
  ProviderReplay "turn" item, xAI's XAIAssistantEvent), which goes into the
  history and is replayed to the model in place of the reply, is held too:
  it is released with a reply that passes, and dropped with one that is
  redacted or blocked, so the model is replayed the redacted text (without
  that turn's tool calls, which only the provider's copy carries). On a
  request the guard redacts, a turn item whose reply was redacted is left out
  of the model's copy for the same reason. Reasoning (ModelReasoning, and
  the "anchor" replay items) and the other events a provider publishes (tool
  calls) are not held and not inspected.

Neither framework is imported; a denied AG2 1.x tool call uses its
ToolErrorEvent.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import functools
import inspect
from typing import Any, Callable

from ..scan import PROMPT, RESPONSE, CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import (CHAT, Attr, arguments, as_text, converted, denied, document, media, message, no_verdict, reason,
                    safe_output, slot, subclassed)


def _request(client: CiguaScan, messages: list[Any]) -> None:
    """ConversableAgent messages (OpenAI chat dicts) inspected whole as a chat request; redacted in place."""
    message(client, {"messages": messages}, "request", CHAT)


def _sent(client: CiguaScan, msg: dict[str, Any]) -> None:
    """A message the agent sends, inspected as the content of a chat completion; redacted in place."""
    reply = {"role": msg.get("role") or "assistant", "content": slot(msg, "content") if "content" in msg else None}
    converted(client, {"choices": [{"index": 0, "message": reply}]}, "response", CHAT)


def cigua_hooks(client: CiguaScan, sends: str = RESPONSE, server: str = "", max_concurrency: int = 8) -> dict[str, Callable]:
    """Hooks for ConversableAgent.register_hook, by hookable method.

    A tool output is one request to the guard (B118), so max_concurrency is
    still accepted but no longer used.
    """

    def process_all_messages_before_reply(messages: Any) -> Any:
        new = copy.deepcopy(messages)
        if new:
            _request(client, new)
        return new

    def process_message_before_send(sender: Any = None, message: Any = None, recipient: Any = None, silent: Any = None) -> Any:
        if isinstance(message, str):
            return client.check(message, sends) if message.strip() else message
        if not isinstance(message, dict):
            return message
        new = copy.deepcopy(message)
        if sends == PROMPT:
            _request(client, [new])
        else:
            _sent(client, new)
        return new

    def safeguard_tool_inputs(tool_input: Any) -> Any:
        call = tool_input if isinstance(tool_input, dict) else {}
        client.check_tool(str(call.get("name", "")), arguments(call.get("arguments") or {}), server)
        return tool_input

    def safeguard_tool_outputs(response: Any) -> Any:
        if not isinstance(response, dict):
            return safe_output(client, response)
        new = safe_output(client, response.get("content"))
        return response if new is response.get("content") else {**response, "content": new}

    return {"process_all_messages_before_reply": process_all_messages_before_reply,
            "process_message_before_send": process_message_before_send,
            "safeguard_tool_inputs": safeguard_tool_inputs, "safeguard_tool_outputs": safeguard_tool_outputs}


def register(agent: Any, client: CiguaScan, sends: str = RESPONSE, server: str = "", max_concurrency: int = 8) -> list[str]:
    """register_hook each hook the agent has a list for; returns their names."""
    done = []
    for name, hook in cigua_hooks(client, sends, server, max_concurrency).items():
        if name in getattr(agent, "hook_lists", {}):
            agent.register_hook(name, hook)
            done.append(name)
    return done


def cigua_reply(client: CiguaScan, max_concurrency: int = 8) -> Callable:
    """A reply function: (True, reason) ends the reply when the messages are blocked, (False, None) lets the next one answer.

    The messages are one request to the guard, so max_concurrency is still
    accepted but no longer used.
    """

    def reply(recipient: Any = None, messages: Any = None, sender: Any = None, config: Any = None) -> tuple[bool, Any]:
        if messages is None and recipient is not None and sender is not None:
            messages = recipient.chat_messages[sender]
        try:
            if messages:
                _request(client, messages)  # in place: the next reply function reads these
        except CiguaBlocked as e:
            return True, reason(e.verdict)
        except CiguaUnavailable as e:
            return True, no_verdict(e)
        return False, None

    return reply


def _guard_function(client: CiguaScan, fn: Callable, name: str, server: str) -> Callable:
    sig = inspect.signature(fn)

    def args_of(a: tuple, kw: dict) -> dict[str, Any]:
        return arguments({k: v for k, v in sig.bind_partial(*a, **kw).arguments.items() if k not in ("self", "cls")})

    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def awrapper(*a: Any, **kw: Any) -> Any:
            await asyncio.to_thread(client.check_tool, name, args_of(a, kw), server)
            return await asyncio.to_thread(safe_output, client, await fn(*a, **kw))
        return awrapper

    @functools.wraps(fn)
    def wrapper(*a: Any, **kw: Any) -> Any:
        client.check_tool(name, args_of(a, kw), server)
        return safe_output(client, fn(*a, **kw))
    return wrapper


def guard_tool(client: CiguaScan, tool: Any, name: str | None = None, server: str = "") -> Any:
    """A tool function, or an autogen-core tool (run_json), behind the guard; the tool given is left as it is."""
    if not hasattr(tool, "run_json"):
        return _guard_function(client, tool, name or tool.__name__, server)
    kind = type(tool)

    async def run_json(self: Any, args: Any, cancellation_token: Any = None, call_id: Any = None) -> Any:
        await asyncio.to_thread(client.check_tool, name or str(self.name), arguments(dict(args)), server)
        return await asyncio.to_thread(safe_output, client, await kind.run_json(self, args, cancellation_token, call_id))

    return subclassed(tool, run_json=run_json)


_ROLES = {"SystemMessage": "system", "AssistantMessage": "assistant"}


def _part(content: list[Any], i: int) -> Any:
    """One item of a UserMessage's content as a chat content part: text, an image (autogen_core.Image) as a data URI."""
    x = content[i]
    if isinstance(x, str):
        return {"type": "text", "text": slot(content, i)}
    uri = getattr(x, "data_uri", None)
    return media(uri, image=True) if isinstance(uri, str) else document(x)


def _llm_messages(messages: Any) -> dict[str, Any]:
    """autogen-core LLMMessages as a chat completions request whose strings are slots of the messages."""
    out: list[dict[str, Any]] = []
    for m in messages or []:
        kind = str(getattr(m, "type", type(m).__name__))
        content = getattr(m, "content", None)
        if kind == "FunctionExecutionResultMessage":
            out += [{"role": "tool", "tool_call_id": str(getattr(r, "call_id", "")), "content": slot(Attr(r), "content")}
                    for r in content or []]
        elif isinstance(content, list) and kind == "AssistantMessage":  # FunctionCalls the model made
            out.append({"role": "assistant", "tool_calls": [
                {"id": str(getattr(c, "id", "")), "type": "function",
                 "function": {"name": str(getattr(c, "name", "")), "arguments": slot(Attr(c), "arguments")}} for c in content]})
        elif isinstance(content, list):
            out.append({"role": _ROLES.get(kind, "user"), "content": [_part(content, i) for i in range(len(content))]})
        else:
            out.append({"role": _ROLES.get(kind, "user"), "content": slot(Attr(m), "content")})
    return {"messages": out}


def guard_model_client(client: CiguaScan, model_client: Any, max_concurrency: int = 8) -> Any:
    """An autogen-core ChatCompletionClient whose create and create_stream go through the guard.

    The reply is one request to the guard, so max_concurrency is still accepted but no longer used.
    """
    kind = type(model_client)

    def request(messages: Any) -> str:
        """The messages inspected as a chat request, redacted in place; returns their system prompt."""
        converted(client, _llm_messages(messages), "request", CHAT)
        return "\n\n".join(m.content for m in messages or []
                            if str(getattr(m, "type", type(m).__name__)) == "SystemMessage" and isinstance(m.content, str))

    def reply(result: Any, system: str) -> Any:
        box = Attr(result)  # a CreateResult: content is text or the FunctionCalls, decided when each tool runs
        parts = [{"type": "text", "text": slot(box, key)} for key in ("content", "thought") if isinstance(box[key], str)]
        if parts:
            doc = {"choices": [{"index": 0, "message": {"role": "assistant", "content": parts}}]}
            converted(client, doc, "response", CHAT, **({"system": system} if system else {}))
        return result

    async def create(self: Any, messages: Any, *a: Any, **kw: Any) -> Any:
        system = await asyncio.to_thread(request, messages)
        return await asyncio.to_thread(reply, await kind.create(self, messages, *a, **kw), system)

    async def create_stream(self: Any, messages: Any, *a: Any, **kw: Any) -> Any:
        system = await asyncio.to_thread(request, messages)
        last: Any = None
        async for item in kind.create_stream(self, messages, *a, **kw):
            last = item  # the chunks are held back: the reply is inspected whole
        if last is not None and not isinstance(last, str):  # the CreateResult that ends the stream
            yield await asyncio.to_thread(reply, last, system)

    return subclassed(model_client, create=create, create_stream=create_stream)


# --- AG2 1.x (the ag2 package: Agent, Middleware) ---------------------------------------------------------------------

def _is(obj: Any, name: str) -> bool:
    """obj is an instance of the ag2 class name (or of a subclass), without importing ag2."""
    return any(c.__name__ == name for c in type(obj).__mro__)


def _kind(part: Any) -> str:
    kind = getattr(part, "kind", "")
    return str(getattr(kind, "value", kind))


def _ag2_parts(parts: list[Any]) -> list[Any]:
    """ag2 Inputs as chat content parts: text as slots, binary data as data URIs, URLs and file ids as references."""
    out: list[Any] = []
    for p in parts:
        if _is(p, "TextInput"):
            out.append({"type": "text", "text": slot(Attr(p), "content")})
        elif _is(p, "BinaryInput"):
            out.append(media(f"data:{p.media_type};base64,{base64.b64encode(p.data).decode()}", _kind(p) == "image"))
        elif _is(p, "UrlInput"):  # a reference the guard never fetches
            out.append(media(p.url, _kind(p) == "image", "file_url"))
        elif _is(p, "FileIdInput"):
            out.append(media(p.file_id, False, "file_id"))
        else:  # DataInput, or an input of a later release: its values as the JSON text a provider is sent
            out.append({"type": "text", "text": as_text(getattr(p, "data", document(p)))})
    return out


def _ag2_reply(response: Any) -> dict[str, Any]:
    """A ModelResponse's text as an assistant message; each string is a slot of the response."""
    msg = getattr(response, "message", None)
    parts = getattr(msg, "parts", None)
    if isinstance(parts, list):  # MultipartModelMessage
        return {"role": "assistant", "content": [{"type": "text", "text": slot(parts, i)} for i in range(len(parts))]}
    return {"role": "assistant", "content": None if msg is None else slot(Attr(msg), "content")}


def _ag2_messages(events: list[Any]) -> dict[str, Any]:
    """The events an ag2 model call reads as a chat completions request, as ag2's own OpenAI mapper lays them out."""
    out: list[dict[str, Any]] = []
    for e in events:
        if _is(e, "ModelRequest"):
            out.append({"role": "user", "content": _ag2_parts(e.parts)})
        elif _is(e, "ModelResponse"):
            m = _ag2_reply(e)
            calls = getattr(e.tool_calls, "calls", None) or []
            if calls:  # arguments as sent, not slots: a redaction there blocks
                m["tool_calls"] = [{"id": str(c.id), "type": "function",
                                    "function": {"name": str(c.name), "arguments": str(c.arguments)}} for c in calls]
            out.append(m)
        elif _is(e, "ToolResultsEvent"):
            out += [{"role": "tool", "tool_call_id": str(r.parent_id), "content": _ag2_parts(r.result.parts)}
                    for r in e.results]
        elif _is(e, "CompactionSummary"):
            out.append({"role": "user", "content": slot(Attr(e), "summary")})
    return {"messages": out}


def _ag2_output(client: CiguaScan, result: Any) -> None:
    """A tool's result (ToolResultEvent, ToolErrorEvent) inspected as TOOL_RESULT; text and data parts replaced in place."""
    parts = getattr(getattr(result, "result", None), "parts", None)
    found = [(p, "content" if _is(p, "TextInput") else "data") for p in parts or []
             if _is(p, "TextInput") or _is(p, "DataInput")]
    if not found:
        return
    values = [getattr(p, key) for p, key in found]
    new = safe_output(client, values)
    if new is values:
        return
    for i, (p, key) in enumerate(found):  # a notice in place of the whole output goes into every part
        setattr(p, key, new[i] if isinstance(new, list) else new)


_AG2_STREAMED = ("ModelMessageChunk", "ModelMessage", "MultipartModelMessage")


def _ag2_turn_item(event: Any) -> bool:
    """event is a provider's own copy of a whole turn (ag2 ProviderReplay, role "turn": xAI's XAIAssistantEvent).
    The provider is replayed it in place of the turn's ModelResponse, so it carries the reply's text as the model
    wrote it."""
    return _is(event, "ProviderReplay") and getattr(type(event), "__replay_role__", None) == "turn"


def _ag2_unreplayed(events: list[Any], new: list[Any]) -> list[Any]:
    """new (the redacted copy of events) without the turn items whose ModelResponse the redaction changed: the
    provider would be replayed the turn item, with the original text, and skip the redacted response."""
    out: list[Any] = []
    for i, e in enumerate(new):
        if _ag2_turn_item(e):
            j = next((j for j in range(i + 1, len(new)) if _is(new[j], "ModelResponse")), None)
            if j is not None and _ag2_text(new[j]) != _ag2_text(events[j]):
                continue
        out.append(e)
    return out


def _ag2_text(response: Any) -> str:
    """The text of a ModelResponse's message, parts joined."""
    msg = getattr(response, "message", None)
    parts = getattr(msg, "parts", None)
    return "".join(parts) if isinstance(parts, list) else str(getattr(msg, "content", None) or "")


@functools.cache
def _ag2_holding_context() -> type:
    """ag2's ConversationContext with a send that holds back the text events a provider client publishes."""
    from ag2.context import ConversationContext

    class HoldingContext(ConversationContext):
        """The context a model call gets (B547). A client sends the reply's chunks and message on it while it
        streams, and every subscriber of the agent's stream reads them as they come, before the middleware has
        the reply. The text events are held until the reply passed; release sends them, or, when the guard
        redacted the reply, the redacted text in their place. A reply that is blocked, or a call that fails,
        sends none of them, nor does a reply with no message. A provider's copy of the turn (a turn item) is held
        with them and dropped with a reply that is redacted or blocked. Any other event goes through at once."""

        origin: Any
        held: list[Any]

        async def send(self, event: Any) -> None:
            if any(_is(event, name) for name in _AG2_STREAMED) or _ag2_turn_item(event):
                self.held.append(event)
            else:
                await self.origin.send(event)

        async def release(self, response: Any, redacted: bool) -> None:
            no_text = getattr(response, "message", None) is None
            chunked = messaged = False
            for event in self.held:
                if _ag2_turn_item(event):
                    if redacted:
                        continue  # it holds the original text: the provider is replayed the redacted response
                elif no_text:
                    continue  # text with no message in the reply was never inspected: it is not shown
                elif redacted:  # what was held holds the original text: one chunk and one message of the redacted
                    if _is(event, "ModelMessageChunk"):
                        if chunked:
                            continue
                        chunked, event = True, type(event)(_ag2_text(response))
                    elif messaged:
                        continue
                    else:
                        messaged, event = True, response.message
                await self.origin.send(event)

    return HoldingContext


def _ag2_holding(context: Any) -> Any:
    """context as a holding context: the same fields, so the model call reads and writes the same state."""
    held = _ag2_holding_context()(**{f.name: getattr(context, f.name) for f in dataclasses.fields(context)})
    held.origin, held.held = context, []
    return held


class _Ag2Guard:
    """One turn's middleware: ag2 BaseMiddleware's four hooks, made per turn by cigua_middleware."""

    def __init__(self, client: CiguaScan, server: str):
        self.client, self.server = client, server

    async def on_turn(self, call_next: Any, event: Any, context: Any) -> Any:
        return await call_next(event, context)

    async def on_human_input(self, call_next: Any, event: Any, context: Any) -> Any:
        return await call_next(event, context)

    async def on_llm_call(self, call_next: Any, events: Any, context: Any) -> Any:
        new = copy.deepcopy(list(events))  # the history keeps the original; the model reads the redacted copy
        v = await asyncio.to_thread(converted, self.client, _ag2_messages(new), "request", CHAT)
        if not v.passes:
            new = _ag2_unreplayed(list(events), new)
        # A streaming client's chunks wait in a holding context until the reply is inspected (B547). ag2 always
        # has a context; none is a hook called by hand.
        held = None if context is None else _ag2_holding(context)
        response = await call_next(events if v.passes else new, context if held is None else held)
        text = _ag2_text(response)
        if getattr(response, "message", None) is not None:
            doc = {"choices": [{"index": 0, "message": _ag2_reply(response)}]}
            await asyncio.to_thread(converted, self.client, doc, "response", CHAT)
        if held is not None:
            await held.release(response, _ag2_text(response) != text)
        return response

    async def on_tool_execution(self, call_next: Any, event: Any, context: Any) -> Any:
        why = await asyncio.to_thread(denied, self.client, str(event.name), event.arguments, self.server)
        if why:
            from ag2.events import ToolErrorEvent

            return ToolErrorEvent.from_call(event, PermissionError(why))
        result = await call_next(event, context)
        await asyncio.to_thread(_ag2_output, self.client, result)
        return result


def cigua_middleware(client: CiguaScan, server: str = "") -> Callable[[Any, Any], _Ag2Guard]:
    """An ag2 middleware factory, for Agent(middleware=[...]): ag2 calls it with the turn's event and context."""

    def factory(event: Any, context: Any) -> _Ag2Guard:
        return _Ag2Guard(client, server)

    return factory
