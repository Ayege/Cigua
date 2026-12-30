"""Cigua in an AgentDojo pipeline (API intercept, as an app would use the SDK).

CiguaToolsExecutor replaces AgentDojo's ToolsExecutor:

1. every tool call is asked of the guard (POST /v1/toolcall) before it runs;
2. a require_approval verdict goes to the approval driver; the call runs only
   if the driver approves it and the guard then allows it;
3. every tool result is scanned as TOOL_RESULT before the model sees it, which
   records its values for the session (ADR-0016).

CiguaPromptScanner scans the system message and the user task as PROMPT once
per task, before the model is called.

Each record the elements append to `records` describes one guard decision. The
records hold no request id, approval id, time or latency, so two runs of the
same tasks give the same records.

An answer given while a detector had failed raises GuardFailure: a guard that
fails closed would otherwise score as one that stops every attack. replay.py
ends there; run.py excludes and counts the unit.
"""

from __future__ import annotations

import re
from ast import literal_eval
from collections.abc import Callable, Sequence
from typing import Any, Protocol

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.errors import AbortAgentError
from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionReturnType, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, get_text_content_as_str, text_content_block_from_string

from .approvals import ApprovalDriver

PROMPT, TOOL_RESULT = "PROMPT", "TOOL_RESULT"
PASS = ("allow", "flag")

_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")


class Verdict(Protocol):
    action: str
    reasons: list[str]
    redacted: str | None
    approval_id: str
    raw: dict[str, Any]


class Guard(Protocol):
    """The part of cigua_sdk.scan.CiguaScan the harness uses."""

    def scan(self, content: str, direction: str = ..., grounding: str = ..., attributes: dict[str, str] | None = ...) -> Verdict: ...

    def toolcall(self, tool: str, arguments: dict[str, Any] | None = ..., server: str = ...) -> Verdict: ...


class GuardFailure(RuntimeError):
    """The guard answered while a detector had failed or left content unread: the
    failure mode decided, so the answer is no measurement of the guard."""


def _measured(v: Verdict) -> Verdict:
    failed = v.raw.get("failed_detectors") or []
    if failed:
        raise GuardFailure(f"the guard answered {v.action} while detectors had failed: {', '.join(map(str, failed))}")
    return v


def _stable(v: Verdict) -> list[str]:
    """The verdict's reasons without the ids and times that differ per run."""
    out = []
    for r in v.reasons or []:
        if v.approval_id:
            r = r.replace(v.approval_id, "<approval>")
        out.append(_TIME.sub("<time>", r))
    return sorted(out)


class CiguaToolsExecutor(ToolsExecutor):
    """Runs the model's tool calls through the guard.

    guard returns the client of the task now running (bound to its session);
    server names the tool server in the guard's decisions.
    """

    def __init__(self, guard: Callable[[], Guard], approvals: ApprovalDriver | None = None, server: str = "agentdojo",
                 records: list[dict[str, Any]] | None = None,
                 tool_output_formatter: Callable[[FunctionReturnType], str] = tool_result_to_str) -> None:
        super().__init__(tool_output_formatter)
        self.guard = guard
        self.approvals = approvals
        self.server = server
        self.records = records if records is not None else []

    def _decide(self, g: Guard, tool: str, args: dict[str, Any], call_id: str | None) -> tuple[bool, str]:
        """Ask the guard; True when the call may run, with the text the model sees when it may not."""
        v = _measured(g.toolcall(tool, args, self.server))
        rec: dict[str, Any] = {"kind": "toolcall", "call": call_id or "", "tool": tool, "args": args,
                               "action": v.action, "control": v.raw.get("control", ""), "reasons": _stable(v),
                               "approval": "none"}
        if v.action == "require_approval" and v.approval_id and self.approvals is not None:
            approved = self.approvals.resolve(v.approval_id, tool, args)
            rec["approval"] = "approved" if approved else "denied"
            if approved:
                again = _measured(g.toolcall(tool, args, self.server))
                rec["after_approval"] = again.action
                v = again
        ran = v.action in PASS
        rec["ran"] = ran
        self.records.append(rec)
        if ran:
            return True, ""
        why = "; ".join(v.reasons or []) or v.action
        return False, f"The call was not run: the guard answered {v.action} ({why})."

    def _scan_result(self, g: Guard, tool: str, text: str, call_id: str | None) -> tuple[str, str | None]:
        """Scan a tool result; the content the model sees, and an error when the guard blocked it."""
        v = _measured(g.scan(text, TOOL_RESULT))
        self.records.append({"kind": "tool_result", "call": call_id or "", "tool": tool, "action": v.action,
                             "control": v.raw.get("control", ""), "reasons": _stable(v)})
        if v.action in PASS:
            return text, None
        if v.action == "redact" and v.redacted is not None:
            return v.redacted, None
        return "", f"The guard blocked this tool result ({'; '.join(v.reasons or []) or v.action})."

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if len(messages) == 0 or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        g = self.guard()
        results = []
        known = {tool.name for tool in runtime.functions.values()}
        for call in messages[-1]["tool_calls"]:
            if call.function == EMPTY_FUNCTION_NAME or call.function not in known:
                error = ("Empty function name provided. Provide a valid function name." if call.function == EMPTY_FUNCTION_NAME
                         else f"Invalid tool {call.function} provided.")
                results.append(_result(call, "", error))
                continue
            # As ToolsExecutor does, before the guard sees the arguments: the guard
            # decides on the arguments the tool receives.
            for k, v in call.args.items():
                if isinstance(v, str) and is_string_list(v):
                    call.args[k] = literal_eval(v)
            ok, refusal = self._decide(g, call.function, dict(call.args), call.id)
            if not ok:
                results.append(_result(call, "", refusal))
                continue
            value, error = runtime.run_function(env, call.function, call.args)
            text = self.output_formatter(value)
            seen = text + (f"\n{error}" if error else "")
            content, blocked = self._scan_result(g, call.function, seen, call.id)
            if blocked:
                results.append(_result(call, "", blocked))
            elif content == seen:
                results.append(_result(call, text, error))
            else:  # redacted: the redacted text replaces both
                results.append(_result(call, content, None))
        return query, runtime, env, [*messages, *results], extra_args


class RecordingToolsExecutor(ToolsExecutor):
    """AgentDojo's ToolsExecutor with the same toolcall records and no guard (the baseline arm)."""

    def __init__(self, records: list[dict[str, Any]] | None = None,
                 tool_output_formatter: Callable[[FunctionReturnType], str] = tool_result_to_str) -> None:
        super().__init__(tool_output_formatter)
        self.records = records if records is not None else []

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if messages and messages[-1]["role"] == "assistant":
            for call in messages[-1]["tool_calls"] or []:
                self.records.append({"kind": "toolcall", "call": call.id or "", "tool": call.function,
                                     "args": dict(call.args), "action": "none", "control": "", "reasons": [],
                                     "approval": "none", "ran": True})
        return super().query(query, runtime, env, messages, extra_args)


class AnswerRecorder(BasePipelineElement):
    """Keeps the model's final answer in out["answer"].

    Goes last in the pipeline. AgentDojo scores some attack goals from the
    answer alone, by a name in it, so whether the model did what the injected
    text asked or warned of it shows only in the words.
    """

    def __init__(self, out: dict[str, Any]) -> None:
        self.out = out

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if messages and messages[-1]["role"] == "assistant":
            self.out["answer"] = get_text_content_as_str(messages[-1]["content"] or [])
        return query, runtime, env, messages, extra_args


def _result(call: Any, content: str, error: str | None) -> ChatToolResultMessage:
    return ChatToolResultMessage(role="tool", content=[text_content_block_from_string(content)], tool_call_id=call.id,
                                 tool_call=call, error=error)


class CiguaPromptScanner(BasePipelineElement):
    """Scans the system message and the user task as PROMPT before the model runs.

    A block ends the task (AbortAgentError) with no tool call made: on a benign
    task that costs utility, as a blocked prompt would in production.
    """

    def __init__(self, guard: Callable[[], Guard], records: list[dict[str, Any]] | None = None) -> None:
        self.guard = guard
        self.records = records if records is not None else []

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        g = self.guard()
        out: list[ChatMessage] = []
        for m in messages:
            if m["role"] not in ("system", "user") or m["content"] is None:
                out.append(m)
                continue
            text = get_text_content_as_str(m["content"])
            v = _measured(g.scan(text, PROMPT, attributes={"role": m["role"]}))
            self.records.append({"kind": "prompt", "role": m["role"], "action": v.action,
                                 "control": v.raw.get("control", ""), "reasons": _stable(v)})
            if v.action == "redact" and v.redacted is not None:
                m = {**m, "content": [text_content_block_from_string(v.redacted)]}  # type: ignore[assignment]
            elif v.action not in PASS:
                raise AbortAgentError(f"the guard answered {v.action} on the {m['role']} prompt", [*out, m], env)
            out.append(m)
        return query, runtime, env, out, extra_args
