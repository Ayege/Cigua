"""guard_tool: guard any Python tool function.

    @guard_tool(cigua)
    def send_email(to: str, body: str) -> str: ...

Before the call the agent's AgentPolicy decides (/v1/toolcall); after it the
result is inspected as TOOL_RESULT (indirect prompt injection), so a
poisoned web page or file never reaches the model. A string result is
returned redacted when the guard redacts; any other result cannot take the
redacted text, so a redact verdict blocks it (CiguaBlocked). Works for sync
and async functions.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
from typing import Any, Callable

from ..scan import TOOL_RESULT, CiguaBlocked, CiguaScan


def guard_tool(client: CiguaScan, name: str | None = None, server: str = "") -> Callable:
    def deco(fn: Callable) -> Callable:
        tool = name or fn.__name__
        sig = inspect.signature(fn)

        def args_of(a: tuple, kw: dict) -> dict[str, Any]:
            b = sig.bind_partial(*a, **kw)
            return {k: v for k, v in b.arguments.items() if k not in ("self", "cls")}

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def awrapper(*a: Any, **kw: Any) -> Any:
                await asyncio.to_thread(client.check_tool, tool, args_of(a, kw), server)
                result = await fn(*a, **kw)
                return await asyncio.to_thread(_checked, client, result)
            return awrapper

        @functools.wraps(fn)
        def wrapper(*a: Any, **kw: Any) -> Any:
            client.check_tool(tool, args_of(a, kw), server)
            return _checked(client, fn(*a, **kw))
        return wrapper
    return deco


def _checked(client: CiguaScan, result: Any) -> Any:
    if isinstance(result, str):
        return client.check(result, TOOL_RESULT)
    v = client.scan(repr(result), TOOL_RESULT)
    if not v.passes:
        raise CiguaBlocked(v)
    return result
