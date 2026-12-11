# Written against openai-agents 0.26.2; the tool guardrails need 0.3.3 or later.
# https://openai.github.io/openai-agents-python/guardrails/
"""OpenAI Agents SDK guardrails.

    from cigua_sdk.integrations.openai_agents import (
        cigua_input_guardrail, cigua_output_guardrail, cigua_tool_guardrails)
    agent = Agent(..., input_guardrails=[cigua_input_guardrail(cigua)],
                  output_guardrails=[cigua_output_guardrail(cigua)],
                  tools=[function_tool(fetch, **cigua_tool_guardrails(cigua))])

- cigua_input_guardrail: the run's input is inspected whole, as a
  Responses request (/v1/scan/message): text, images and files, and tool
  outputs as tool results. A block trips the guardrail
  (InputGuardrailTripwireTriggered); the verdict is in output_info.
- cigua_output_guardrail: the final output is inspected as RESPONSE; a
  block trips the guardrail (OutputGuardrailTripwireTriggered).
- cigua_tool_input_guardrail: the agent's AgentPolicy decides the call
  (/v1/toolcall, which also inspects the arguments). A denial, or no
  verdict, rejects the call: the tool does not run and the model reads the
  reason as its result.
- cigua_tool_output_guardrail: the tool's output is inspected as
  TOOL_RESULT. The model reads the redacted output where the guard redacts,
  a notice where it blocks or gives no verdict (reject_content, which
  replaces the output with text).

An agent guardrail cannot rewrite the text it checks, so a redact verdict
trips it too; use the gateway (network intercept) to redact. Tool
guardrails run for function tools, and for every tool of a local MCP server
given them (tool_input_guardrails=, tool_output_guardrails=). Hosted tools
(web search, file search, hosted MCP, code interpreter), the built-in
computer and shell tools, handoffs and Agent.as_tool do not run them: guard
those with the gateway.
"""

from __future__ import annotations

import asyncio
from typing import Any

from agents import GuardrailFunctionOutput, input_guardrail, output_guardrail

from ..scan import RESPONSE, CiguaScan
from ._scan import RESPONSES, as_text, denied, document, safe_output
from ._text import joined


def cigua_input_guardrail(client: CiguaScan) -> Any:
    @input_guardrail(name="cigua")
    async def cigua_input(ctx: Any, agent: Any, input: Any) -> GuardrailFunctionOutput:
        v = await asyncio.to_thread(client.scan_message, document({"input": input}), "request", RESPONSES)
        return GuardrailFunctionOutput(output_info=v.raw, tripwire_triggered=not v.passes)
    return cigua_input


def cigua_output_guardrail(client: CiguaScan) -> Any:
    @output_guardrail(name="cigua")
    async def cigua_output(ctx: Any, agent: Any, output: Any) -> GuardrailFunctionOutput:
        v = await asyncio.to_thread(client.scan, joined(output) or str(output), RESPONSE)
        return GuardrailFunctionOutput(output_info=v.raw, tripwire_triggered=not v.passes)
    return cigua_output


def cigua_tool_input_guardrail(client: CiguaScan, server: str = "") -> Any:
    """A tool input guardrail; server names the MCP server whose tools it guards."""
    from agents import ToolGuardrailFunctionOutput, tool_input_guardrail

    @tool_input_guardrail(name="cigua")
    async def cigua_tool_input(data: Any) -> Any:
        ctx = data.context
        why = await asyncio.to_thread(denied, client, str(ctx.tool_name), ctx.tool_arguments or {}, server)
        return ToolGuardrailFunctionOutput.reject_content(why) if why else ToolGuardrailFunctionOutput.allow()
    return cigua_tool_input


def cigua_tool_output_guardrail(client: CiguaScan, max_concurrency: int = 8) -> Any:
    """A tool output guardrail. An output is one request to the guard (B118): max_concurrency is accepted, not used."""
    from agents import ToolGuardrailFunctionOutput, tool_output_guardrail

    @tool_output_guardrail(name="cigua")
    async def cigua_tool_output(data: Any) -> Any:
        new = await asyncio.to_thread(safe_output, client, data.output)
        if new is data.output:
            return ToolGuardrailFunctionOutput.allow()
        # The replacement is the text the model reads in place of the output.
        return ToolGuardrailFunctionOutput.reject_content(new if isinstance(new, str) else as_text(new))
    return cigua_tool_output


def cigua_tool_guardrails(client: CiguaScan, server: str = "", max_concurrency: int = 8) -> dict[str, list[Any]]:
    """Both tool guardrails, as the keyword arguments of function_tool or an MCP server."""
    return {"tool_input_guardrails": [cigua_tool_input_guardrail(client, server)],
            "tool_output_guardrails": [cigua_tool_output_guardrail(client, max_concurrency)]}
