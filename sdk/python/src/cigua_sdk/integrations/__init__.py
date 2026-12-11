"""Thin framework hooks over the Scan API (maturity plan 11.2, ADR-0037).

Each module adapts one framework's extension point to cigua_sdk.scan.CiguaScan
and holds no security logic: the guard decides. Import only the module for
your framework. Importing this package imports no framework.

- generic.guard_tool: decorator for any Python tool function.
- langchain.CiguaCallbackHandler: LangChain / LangGraph callbacks.
- openai_agents: input, output and tool guardrails for the OpenAI Agents SDK.
- litellm_guardrail.CiguaGuardrail: a LiteLLM proxy guardrail (calls,
  replies and streamed replies).
- claude_agent_sdk: UserPromptSubmit, PreToolUse and PostToolUse hooks for
  the Claude Agent SDK.
- llamaindex: a CallbackManager handler, guard_tools and CiguaQueryEngine.
- google_adk.cigua_callbacks: before/after model and tool callbacks for
  Google ADK.
- semantic_kernel: prompt rendering, function invocation and auto function
  invocation filters.
- crewai: execution hooks, a task guardrail and a tool wrapper.
- autogen: ConversableAgent hooks and a reply function (AG2, pyautogen),
  tool and model client wrappers for autogen-core, and middleware for AG2 1.x
  (Agent).

goose needs no code: see examples/goose.
"""
