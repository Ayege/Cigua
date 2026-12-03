"""OpenAI Agents SDK guardrails.

    from cigua_sdk.integrations.openai_agents import cigua_input_guardrail, cigua_output_guardrail
    agent = Agent(..., input_guardrails=[cigua_input_guardrail(cigua)],
                  output_guardrails=[cigua_output_guardrail(cigua)])

A block trips the guardrail (InputGuardrailTripwireTriggered /
OutputGuardrailTripwireTriggered); the verdict is in output_info. A guardrail
cannot rewrite the text it checks, so a redact verdict trips it too; use the
gateway (network intercept) to redact.
"""

from __future__ import annotations

import asyncio
from typing import Any

from agents import GuardrailFunctionOutput, input_guardrail, output_guardrail

from ..scan import PROMPT, RESPONSE, CiguaScan
from ._text import joined


def cigua_input_guardrail(client: CiguaScan) -> Any:
    @input_guardrail(name="cigua")
    async def cigua_input(ctx: Any, agent: Any, input: Any) -> GuardrailFunctionOutput:
        v = await asyncio.to_thread(client.scan, joined(input), PROMPT)
        return GuardrailFunctionOutput(output_info=v.raw, tripwire_triggered=not v.passes)
    return cigua_input


def cigua_output_guardrail(client: CiguaScan) -> Any:
    @output_guardrail(name="cigua")
    async def cigua_output(ctx: Any, agent: Any, output: Any) -> GuardrailFunctionOutput:
        v = await asyncio.to_thread(client.scan, joined(output) or str(output), RESPONSE)
        return GuardrailFunctionOutput(output_info=v.raw, tripwire_triggered=not v.passes)
    return cigua_output
