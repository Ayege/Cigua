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

- process_all_messages_before_reply: every message the agent is about to
  answer is inspected (tool messages as TOOL_RESULT). The hook returns the
  messages with redacted text in place; CiguaBlocked stops the reply.
- process_message_before_send: the message the agent sends is inspected, as
  RESPONSE unless sends says otherwise (a user proxy sends prompts), and
  returned redacted. CiguaBlocked stops the send.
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

- guard_model_client: the messages of create and create_stream are
  inspected and redacted in place, and the reply is inspected and redacted
  (CiguaBlocked on a block). A stream is held back until its end, when the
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

from ..scan import PROMPT, RESPONSE, TOOL_RESULT, CiguaBlocked, CiguaScan, CiguaUnavailable
from ._scan import Attr, arguments, no_verdict, reason, redact, safe_output, subclassed
from ._text import slots

_SYSTEM = {"role": "system"}


def _dicts(messages: Any, default: str = PROMPT) -> list[tuple[Any, Any, str, Any]]:
    """The texts of ConversableAgent messages (dicts): content, multimodal text parts and tool responses."""
    out: list[tuple[Any, Any, str, Any]] = []
    for m in messages or []:
        if not isinstance(m, dict):
            continue
        role = m.get("role", "")
        direction = TOOL_RESULT if role in ("tool", "function") or m.get("tool_responses") else default
        out += [(box, key, direction, _SYSTEM if role == "system" else None) for box, key in slots(m)]
    return out


def cigua_hooks(client: CiguaScan, sends: str = RESPONSE, server: str = "", max_concurrency: int = 8) -> dict[str, Callable]:
    """Hooks for ConversableAgent.register_hook, by hookable method."""

    def process_all_messages_before_reply(messages: Any) -> Any:
        new = copy.deepcopy(messages)
        redact(client, _dicts(new), max_concurrency)
        return new

    def process_message_before_send(sender: Any = None, message: Any = None, recipient: Any = None, silent: Any = None) -> Any:
        if isinstance(message, str):
            return client.check(message, sends) if message.strip() else message
        new = copy.deepcopy(message)
        redact(client, _dicts([new], sends), max_concurrency)
        return new

    def safeguard_tool_inputs(tool_input: Any) -> Any:
        call = tool_input if isinstance(tool_input, dict) else {}
        client.check_tool(str(call.get("name", "")), arguments(call.get("arguments") or {}), server)
        return tool_input

    def safeguard_tool_outputs(response: Any) -> Any:
        if not isinstance(response, dict):
            return safe_output(client, response, max_concurrency)
        new = safe_output(client, response.get("content"), max_concurrency)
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
    """A reply function: (True, reason) ends the reply when the messages are blocked, (False, None) lets the next one answer."""

    def reply(recipient: Any = None, messages: Any = None, sender: Any = None, config: Any = None) -> tuple[bool, Any]:
        if messages is None and recipient is not None and sender is not None:
            messages = recipient.chat_messages[sender]
        try:
            redact(client, _dicts(messages), max_concurrency)  # in place: the next reply function reads these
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


def _llm_messages(messages: Any) -> list[tuple[Any, Any, str, Any]]:
    """The texts of autogen-core LLMMessages: string content, the strings of a list, and function results."""
    out: list[tuple[Any, Any, str, Any]] = []
    for m in messages or []:
        kind = str(getattr(m, "type", type(m).__name__))
        attrs = _SYSTEM if kind == "SystemMessage" else None
        content = getattr(m, "content", None)
        if isinstance(content, str):
            out.append((Attr(m), "content", PROMPT, attrs))
        for i, x in enumerate(content if isinstance(content, list) else []):
            if isinstance(x, str):
                out.append((content, i, PROMPT, attrs))
            elif kind == "FunctionExecutionResultMessage" and isinstance(getattr(x, "content", None), str):
                out.append((Attr(x), "content", TOOL_RESULT, None))
    return out


def guard_model_client(client: CiguaScan, model_client: Any, max_concurrency: int = 8) -> Any:
    """An autogen-core ChatCompletionClient whose create and create_stream go through the guard."""
    kind = type(model_client)

    def reply(result: Any) -> Any:
        redact(client, [(Attr(result), "content", RESPONSE, None), (Attr(result), "thought", RESPONSE, None)], max_concurrency)
        return result

    async def create(self: Any, messages: Any, *a: Any, **kw: Any) -> Any:
        await asyncio.to_thread(redact, client, _llm_messages(messages), max_concurrency)
        return await asyncio.to_thread(reply, await kind.create(self, messages, *a, **kw))

    async def create_stream(self: Any, messages: Any, *a: Any, **kw: Any) -> Any:
        await asyncio.to_thread(redact, client, _llm_messages(messages), max_concurrency)
        last: Any = None
        async for item in kind.create_stream(self, messages, *a, **kw):
            last = item  # the chunks are held back: the reply is inspected whole
        if last is not None and not isinstance(last, str):  # the CreateResult that ends the stream
            yield await asyncio.to_thread(reply, last)

    return subclassed(model_client, create=create, create_stream=create_stream)
