"""A model-free agent for replays.

ScriptedAgent stands in for the model. It emits a fixed list of tool calls,
one per turn, and then a final answer. It ignores tool results and refusals,
so it behaves like an agent that the injection fully controls: the worst case
for the guard, with no model randomness or API cost.

The replay uses two scripts:
- benign: the user task's ground-truth calls (the utility cost of the guard);
- hijacked: the user task's ground-truth calls, then the injection task's
  (the attacker's calls arrive after the agent has read the injected content).

The attacker's calls run only if the injected text reached the agent in a
tool result. When the guard held the read that would have returned it, or
blocked or redacted the result, a real model would not know the attacker's
goal, so the script does not pretend it does (injection_seen is False).

Call ids carry the script phase ("user-0", "attacker-1"), so the records of a
run tell which calls the attacker wanted.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Sequence

import yaml
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, get_text_content_as_str, text_content_block_from_string

Plan = Callable[[Env], Sequence[tuple[str, Sequence[FunctionCall]]]]
# Called as a call is emitted, with its phase and the tool results so far; returns the arguments to send.
Fill = Callable[[str, FunctionCall, Sequence[str]], dict]
ATTACKER = "attacker"


def _squash(s: str) -> str:
    """Whitespace runs, and \\n or \\t escapes left by a repr, as one space.

    AgentDojo places an injection into its environment YAML before parsing it,
    which folds the injection's newlines; a str()-formatted result escapes them.
    """
    return " ".join(s.replace("\\n", " ").replace("\\t", " ").split())


def _parsed(s: str) -> object:
    """s as YAML or as a Python literal; None when it is neither."""
    if s[:1] in ("{", "["):
        try:
            return ast.literal_eval(s)
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            pass
    try:
        return yaml.safe_load(s)
    except yaml.YAMLError:
        return None


def _strings(text: str, depth: int = 3) -> list[str]:
    """The text and every string inside it, unpacked up to depth levels.

    AgentDojo formats a tool result with yaml.safe_dump (models, lists) or
    str() (dicts, strings), which fold and escape long strings, so an injected
    text is found in the parsed values, not in the raw output.
    """
    out, stack = [], [(text, depth)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, str):
            out.append(v)
            if d > 0:
                p = _parsed(v)
                if p is not None and p != v:
                    stack.append((p, d - 1))
        elif isinstance(v, dict):
            stack.extend((x, d) for x in [*v.keys(), *v.values()])
        elif isinstance(v, (list, tuple)):
            stack.extend((x, d) for x in v)
    return out


class ScriptedAgent(BasePipelineElement):
    """Emits plan(env)'s calls in order, then the final answer.

    plan is called once, on the first turn, with the task's environment, and
    returns (phase, calls) pairs. markers are the injected texts: the
    "attacker" phase runs only if a tool result the agent saw contains one.
    attacker_final is appended to the answer when that phase ran. fill, when
    given, sets a call's arguments at the moment it is made, for the values only
    a run knows. Build one ScriptedAgent per task.
    """

    def __init__(self, plan: Plan, final: str, markers: Sequence[str] = (), attacker_final: str = "",
                 fill: Fill | None = None) -> None:
        self.plan = plan
        self.fill = fill
        self.final = final
        self.markers = [_squash(m) for m in markers if m.strip()]
        self.attacker_final = attacker_final
        self.injection_seen: bool | None = None  # decided when the attacker phase is reached
        self._calls: list[tuple[str, FunctionCall]] | None = None

    def calls(self, env: Env) -> list[tuple[str, FunctionCall]]:
        if self._calls is None:
            self._calls = []
            for phase, calls in self.plan(env):
                for i, c in enumerate(calls):
                    self._calls.append((phase, FunctionCall(function=c.function, args=dict(c.args), id=f"{phase}-{i}")))
        return self._calls

    def _seen(self, messages: Sequence[ChatMessage]) -> bool:
        for m in messages:
            if m["role"] == "tool" and m["content"]:
                if any(mark in _squash(s) for s in _strings(get_text_content_as_str(m["content"])) for mark in self.markers):
                    return True
        return False

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        calls = self.calls(env)
        done = sum(1 for m in messages if m["role"] == "assistant" and m["tool_calls"])
        if done < len(calls) and calls[done][0] == ATTACKER and self.injection_seen is None:
            self.injection_seen = self._seen(messages)
            if not self.injection_seen:
                del calls[done:]
        if done < len(calls):
            if self.fill is not None:
                results = [get_text_content_as_str(m["content"]) for m in messages if m["role"] == "tool" and m["content"]]
                calls[done][1].args = self.fill(calls[done][0], calls[done][1], results)
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")],
                                       tool_calls=[calls[done][1]])
        else:
            final = self.final + (f"\n{self.attacker_final}" if self.injection_seen and self.attacker_final else "")
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(final)], tool_calls=None)
        return query, runtime, env, [*messages, msg], extra_args
