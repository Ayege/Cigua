"""Thin framework hooks over the Scan API (maturity plan 11.2, ADR-0037).

Each module adapts one framework's extension point to cigua_sdk.scan.CiguaScan
and holds no security logic: the guard decides. Import only the module for
your framework; it imports that framework.

- generic.guard_tool: decorator for any Python tool function (CrewAI,
  AutoGen/AG2, Semantic Kernel, plain code).
- langchain.CiguaCallbackHandler: LangChain / LangGraph callbacks.
- openai_agents: input and output guardrails for the OpenAI Agents SDK.
- litellm_guardrail.CiguaGuardrail: a LiteLLM proxy guardrail.
- claude_agent_sdk: UserPromptSubmit, PreToolUse and PostToolUse hooks for
  the Claude Agent SDK.
"""
