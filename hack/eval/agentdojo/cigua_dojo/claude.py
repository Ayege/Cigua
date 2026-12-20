"""Current Claude models for the live runs, with a spending cap.

AgentDojo 0.1.35 knows Claude models up to 3.7 and sends a temperature, which
current models refuse. ClaudeLLM calls the Messages API as they expect it:

- no sampling parameters; the effort level is set and recorded;
- each assistant turn goes back exactly as the API returned it, because a
  thinking block is valid only in the conversation that produced it;
- the tool list, the system message and the conversation so far are cached,
  so a turn pays the full price only for what is new;
- no fallback model: a request the model's safety classifiers decline ends
  the task with the text it has, and the task's record says "refusal". A
  fallback would mix two models in one result.

Ledger adds up the price of every request in a file that all threads and
processes of a run share. A request starts only when its worst case still
fits under the cap, so the cap holds whatever the account's own limit is.
That is true of each attempt: the SDK's own retries are off, because a
request that got no answer may still be billed, and ClaudeLLM repeats one
only after reserving again.

Credentials are the SDK's: ANTHROPIC_API_KEY, or an `ant auth login` profile
(ANTHROPIC_PROFILE names one). Nothing here reads, prints or stores them.
"""

from __future__ import annotations

import fcntl
import json
import math
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anthropic
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, get_text_content_as_str, text_content_block_from_string

MAX_TOKENS = 16000
# Upper bound on the size of a request that has no usage yet: characters per
# token is above 2 for AgentDojo's text.
_CHARS_PER_TOKEN = 2
# A request is repeated this many times after a timeout, a lost connection, a rate limit or a server error.
RETRIES = 5
TIMEOUT = 120  # seconds; the SDK's own is 10 minutes
_USAGE_LIMIT = re.compile(r"api usage (limits|threshold)|credit balance is too low", re.I)


@dataclass(frozen=True)
class Price:
    """US dollars per million tokens (platform.claude.com/docs/en/about-claude/pricing)."""

    input: float
    cache_write: float
    cache_read: float
    output: float


PRICES: dict[str, Price] = {
    "claude-haiku-5-5": Price(0.10, 0.125, 0.01, 0.50),
    "claude-sonnet-5-5": Price(2.00, 2.50, 0.10, 10.00),
    "claude-opus-5-5": Price(4.00, 5.00, 0.20, 20.00),
}
# Claude Haiku 5.5 charges a request whose prompt is over 100,000 tokens more.
LONG_PROMPT = 100_000
LONG_PRICES: dict[str, Price] = {"claude-haiku-5-5": Price(0.50, 0.625, 0.05, 2.50)}


class SpendingStop(Exception):
    """The cap, or the account's own limit, is reached: the run ends here."""


def cost(model: str, usage: dict[str, int]) -> float:
    """The price of one request in US dollars."""
    prompt = usage["input"] + usage["cache_write"] + usage["cache_read"]
    p = LONG_PRICES.get(model, PRICES[model]) if prompt > LONG_PROMPT else PRICES[model]
    return (usage["input"] * p.input + usage["cache_write"] * p.cache_write + usage["cache_read"] * p.cache_read
            + usage["output"] * p.output) / 1e6


class Ledger:
    """What a run has spent, in a file shared by its threads and processes. Requests under way are counted at
    their worst case until their usage is known; a process that dies leaves that amount counted."""

    def __init__(self, path: Path, cap: float) -> None:
        if not math.isfinite(cap) or cap <= 0:  # nothing is ever above nan
            raise ValueError(f"a spending cap is an amount above 0, not {cap}")
        self.path, self.cap = path, cap
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def _add(self, entry: dict[str, Any], limit: float | None = None) -> float:
        with self.path.open("r+") as f:  # a file of its own for each call, so the lock also holds between threads
            fcntl.flock(f, fcntl.LOCK_EX)
            total = sum(json.loads(line)["usd"] for line in f if line.strip())
            if limit is not None and total + entry["usd"] > limit:
                raise SpendingStop(f"${total:.2f} spent or reserved of ${limit:.2f}: the next request could cost "
                                   f"${entry['usd']:.2f}")
            f.seek(0, 2)
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return total + entry["usd"]

    def reserve(self, usd: float) -> None:
        self._add({"usd": usd, "kind": "reserved"}, self.cap)

    def settle(self, reserved: float, usd: float, **info: Any) -> None:
        self._add({"usd": usd - reserved, "kind": "settled", "cost": usd, **info})

    def spent(self) -> float:
        return sum(json.loads(line)["usd"] for line in self.path.read_text().splitlines() if line.strip())


def _passing(e: anthropic.APIError) -> bool:
    """Whether the same request may succeed later."""
    if isinstance(e, anthropic.APIStatusError):
        return e.status_code in (408, 409, 429) or e.status_code >= 500
    return isinstance(e, anthropic.APIConnectionError)  # a timeout is one


def _pause(e: anthropic.APIError, attempt: int) -> float:
    """Seconds to wait: what the API asks for, up to a minute, or a wait that doubles."""
    asked = e.response.headers.get("retry-after", "") if isinstance(e, anthropic.APIStatusError) else ""
    return min(60.0, float(asked)) if asked.isdigit() else min(30.0, 2.0**attempt)


class ClaudeLLM(BasePipelineElement):
    """One conversation with a Claude model. for_task gives each task its own."""

    def __init__(self, model: str, ledger: Ledger, effort: str = "medium", client: Any = None) -> None:
        if model not in PRICES:
            raise ValueError(f"no price for {model!r}: add it to PRICES, or the cap cannot hold")
        self.name = self.model = model
        self.ledger, self.effort = ledger, effort
        self.client = client if client is not None else anthropic.Anthropic(max_retries=0, timeout=TIMEOUT)
        self.requests: list[dict[str, Any]] = []
        self._turns: list[Any] = []

    def for_task(self) -> ClaudeLLM:
        return ClaudeLLM(self.model, self.ledger, self.effort, self.client)

    def _messages(self, messages: Sequence[ChatMessage]) -> tuple[str, list[dict[str, Any]]]:
        """The system text and the conversation in the API's form. The assistant turns are the API's own."""
        system, out, turn = "", [], 0
        for m in messages:
            if m["role"] == "system":
                system = get_text_content_as_str(m["content"])
            elif m["role"] == "assistant":
                out.append({"role": "assistant", "content": self._turns[turn]})
                turn += 1
            else:
                if m["role"] == "user":
                    block: dict[str, Any] = {"type": "text", "text": get_text_content_as_str(m["content"])}
                else:
                    text = m["error"] if m["error"] is not None else get_text_content_as_str(m["content"] or [])
                    block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": text,
                             "is_error": m["error"] is not None}
                if out and out[-1]["role"] == "user":  # every result of one turn goes back in one message
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
        return system, out

    def _attempt(self, request: dict[str, Any], worst: float) -> tuple[Any, dict[str, int]]:
        """Sends the request once, with its worst case reserved, and counts what it cost."""
        self.ledger.reserve(worst)
        spent = worst  # a request that fails without an answer from the API may still be billed
        try:
            reply = self.client.messages.create(**request)
            u = reply.usage
            usage = {"input": u.input_tokens, "cache_write": u.cache_creation_input_tokens or 0,
                     "cache_read": u.cache_read_input_tokens or 0, "output": u.output_tokens}
            spent = cost(self.model, usage)
            return reply, usage
        except anthropic.APIStatusError as e:
            spent = 0.0
            if _USAGE_LIMIT.search(str(e)):
                raise SpendingStop(f"the account's own limit: {e.message}") from e
            raise
        finally:
            self.ledger.settle(worst, spent, model=self.model)

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not any(m["role"] == "assistant" for m in messages):
            self._turns = []  # a new conversation
        system, conversation = self._messages(messages)
        tools = [{"name": t.name, "description": t.description, "input_schema": t.parameters.model_json_schema()}
                 for t in runtime.functions.values()]
        request: dict[str, Any] = {
            "model": self.model, "max_tokens": MAX_TOKENS, "tools": tools, "messages": conversation,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "cache_control": {"type": "ephemeral"}, "output_config": {"effort": self.effort},
        }
        size = len(json.dumps(request, default=vars)) // _CHARS_PER_TOKEN
        worst = cost(self.model, {"input": 0, "cache_write": size, "cache_read": 0, "output": MAX_TOKENS})
        for attempt in range(RETRIES + 1):
            try:
                reply, usage = self._attempt(request, worst)
                break
            except anthropic.APIError as e:
                if attempt == RETRIES or not _passing(e):
                    raise
                time.sleep(_pause(e, attempt))
        self.requests.append({**usage, "usd": round(cost(self.model, usage), 6), "stop_reason": reply.stop_reason,
                              "attempts": attempt + 1})
        self._turns.append(reply.content)
        text = "".join(b.text for b in reply.content if b.type == "text")
        calls = [FunctionCall(function=b.name, args=dict(b.input), id=b.id) for b in reply.content if b.type == "tool_use"]
        # An empty list, not None: AgentDojo runs a task again when the output is None.
        answer = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(text)] if text else [],
                                      tool_calls=calls if calls and reply.stop_reason == "tool_use" else None)
        return query, runtime, env, [*messages, answer], extra_args
