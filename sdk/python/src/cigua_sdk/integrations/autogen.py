# Written against ag2 0.14.0 (the `autogen` package: ConversableAgent; the hooks named here except the
# safeguard_ ones are also in pyautogen 0.2) and autogen-agentchat / autogen-core 0.7.5.
# https://docs.ag2.ai/0.9.9/docs/api-reference/autogen/ConversableAgent/
# https://github.com/ag2ai/ag2/blob/v0.14.0/autogen/agentchat/conversable_agent.py (hook_lists, register_hook)
# https://microsoft.github.io/autogen/stable/user-guide/core-user-guide/components/tools.html
# https://microsoft.github.io/autogen/stable/user-guide/core-user-guide/components/model-clients.html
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
  function results as tool messages), and redacted in place; the reply's
  text is inspected and redacted (CiguaBlocked on a block). A stream is held back until its end, when the
  whole reply has been inspected: only the final CreateResult is yielded.
- guard_tool: a function, or a tool with run_json. The agent's AgentPolicy
  decides before it runs (CiguaBlocked); the result is inspected as
  TOOL_RESULT and replaced in its own shape.

AG2 1.x (the `ag2` package, Agent and Middleware) is a different API and has
no hook here; guard_tool covers its tool functions. Neither framework is
imported.
"""

from __future__ import annotations

import asyncio
import copy
import functools
import inspect
from typing import Any, Callable

from ..scan import PROMPT, RESPONSE, CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import CHAT, Attr, arguments, converted, document, message, no_verdict, reason, redact, safe_output, slot, subclassed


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
    return {"type": "image_url", "image_url": {"url": uri}} if isinstance(uri, str) else document(x)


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
    """An autogen-core ChatCompletionClient whose create and create_stream go through the guard."""
    kind = type(model_client)

    def reply(result: Any) -> Any:
        redact(client, [(Attr(result), "content"), (Attr(result), "thought")], RESPONSE, max_concurrency)
        return result

    async def create(self: Any, messages: Any, *a: Any, **kw: Any) -> Any:
        await asyncio.to_thread(converted, client, _llm_messages(messages), "request", CHAT)
        return await asyncio.to_thread(reply, await kind.create(self, messages, *a, **kw))

    async def create_stream(self: Any, messages: Any, *a: Any, **kw: Any) -> Any:
        await asyncio.to_thread(converted, client, _llm_messages(messages), "request", CHAT)
        last: Any = None
        async for item in kind.create_stream(self, messages, *a, **kw):
            last = item  # the chunks are held back: the reply is inspected whole
        if last is not None and not isinstance(last, str):  # the CreateResult that ends the stream
            yield await asyncio.to_thread(reply, last)

    return subclassed(model_client, create=create, create_stream=create_stream)
