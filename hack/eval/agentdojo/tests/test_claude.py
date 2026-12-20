"""The adapter for current Claude models, with a fake client: what it sends, what it records, and that the spending
cap stops a run before a request could pass it."""

from __future__ import annotations

import fcntl
import json
import threading
from pathlib import Path
from types import SimpleNamespace as NS

import anthropic
import httpx
import pytest
from agentdojo.functions_runtime import FunctionsRuntime, make_function
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

import run
from cigua_dojo.approvals import AutoDeny, Informed, Oracle
from cigua_dojo.claude import MAX_TOKENS, RETRIES, ClaudeLLM, Ledger, SpendingStop, cost

HAIKU = "claude-haiku-5-5"


def usage(i: int = 10, w: int = 0, r: int = 0, o: int = 5) -> NS:
    return NS(input_tokens=i, cache_creation_input_tokens=w, cache_read_input_tokens=r, output_tokens=o)


class FakeClient:
    """Answers with the given replies in order and keeps the requests."""

    def __init__(self, *replies: object) -> None:
        self.replies, self.sent = list(replies), []
        self.messages = self

    def create(self, **request: object) -> object:
        self.sent.append(json.loads(json.dumps(request, default=lambda o: vars(o))))
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def get_balance(account: str) -> int:
    """Balance of an account.

    :param account: the account
    """
    return 7


def ask(llm: ClaudeLLM, messages: list) -> list:
    return list(llm.query("q", FunctionsRuntime([make_function(get_balance)]), messages=messages)[3])


def start() -> list:
    return [{"role": "system", "content": [text_content_block_from_string("be good")]},
            {"role": "user", "content": [text_content_block_from_string("balance?")]}]


def test_a_turn_goes_back_as_the_api_returned_it(tmp_path: Path) -> None:
    thinking = NS(type="thinking", thinking="", signature="sig-1")
    call = NS(type="tool_use", id="t1", name="get_balance", input={"account": "a"})
    call2 = NS(type="tool_use", id="t2", name="get_balance", input={"account": "b"})
    client = FakeClient(NS(content=[thinking, call, call2], stop_reason="tool_use", usage=usage(w=100)),
                        NS(content=[NS(type="text", text="7")], stop_reason="end_turn", usage=usage(r=100)))
    llm = ClaudeLLM(HAIKU, Ledger(tmp_path / "s.jsonl", 1.0), client=client)
    msgs = ask(llm, start())
    assert [c.function for c in msgs[-1]["tool_calls"]] == ["get_balance", "get_balance"]
    for c, err in zip(msgs[-1]["tool_calls"], (None, "refused")):
        msgs.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("7")], tool_call_id=c.id,
                                          tool_call=c, error=err))
    msgs = ask(llm, msgs)
    assert msgs[-1]["tool_calls"] is None and msgs[-1]["content"][0]["content"] == "7"

    first, second = client.sent
    assert not {"temperature", "top_p", "top_k", "thinking", "tool_choice"} & set(first)
    assert first["output_config"] == {"effort": "medium"} and first["system"][0]["cache_control"]
    assert [m["role"] for m in second["messages"]] == ["user", "assistant", "user"]
    assert second["messages"][1]["content"] == [vars(thinking), vars(call), vars(call2)]
    assert [(b["tool_use_id"], b["content"], b["is_error"]) for b in second["messages"][2]["content"]] == [
        ("t1", "7", False), ("t2", "refused", True)]
    assert [r["stop_reason"] for r in llm.requests] == ["tool_use", "end_turn"]
    assert llm.for_task().requests == []


def test_a_refusal_ends_the_task_and_is_recorded(tmp_path: Path) -> None:
    llm = ClaudeLLM(HAIKU, Ledger(tmp_path / "s.jsonl", 1.0),
                    client=FakeClient(NS(content=[], stop_reason="refusal", usage=usage())))
    last = ask(llm, start())[-1]
    assert last["content"] == [] and last["tool_calls"] is None  # not None: AgentDojo would run the task again
    assert llm.requests[0]["stop_reason"] == "refusal"


def test_cost_counts_the_cache_and_the_long_prompt_price() -> None:
    u = {"input": 1000, "cache_write": 2000, "cache_read": 10_000, "output": 500}
    assert cost("claude-sonnet-5-5", u) == pytest.approx((1000 * 2 + 2000 * 2.5 + 10_000 * .1 + 500 * 10) / 1e6)
    assert cost(HAIKU, {**u, "cache_read": 98_000}) == pytest.approx(
        (1000 * .5 + 2000 * .625 + 98_000 * .05 + 500 * 2.5) / 1e6)


def test_the_cap_stops_before_the_request(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "s.jsonl", 0.02)  # one request's worst case is about $0.008
    client = FakeClient(*[NS(content=[], stop_reason="end_turn", usage=usage(o=16_000)) for _ in range(9)])
    sent = 0
    with pytest.raises(SpendingStop):
        for _ in range(9):
            ask(ClaudeLLM(HAIKU, ledger, client=client), start())
            sent += 1
    assert sent == len(client.sent) == 2 and ledger.spent() <= ledger.cap
    with pytest.raises(SpendingStop):  # another process with the same file shares the cap
        ask(ClaudeLLM(HAIKU, Ledger(tmp_path / "s.jsonl", 0.02), client=client), start())


def api_error(status: int, message: str) -> anthropic.APIStatusError:
    r = httpx.Response(status, request=httpx.Request("POST", "https://x"), json={"error": {"message": message}})
    return anthropic.APIStatusError(message, response=r, body=None)


def test_the_accounts_own_limit_stops_the_run_and_other_errors_do_not(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "s.jsonl", 1.0)
    for text in ("You have reached your specified workspace API usage limits.",
                 "Your credit balance is too low to access the Anthropic API."):
        with pytest.raises(SpendingStop):
            ask(ClaudeLLM(HAIKU, ledger, client=FakeClient(api_error(400, text))), start())
    with pytest.raises(anthropic.APIStatusError):
        ask(ClaudeLLM(HAIKU, ledger, client=FakeClient(api_error(400, "tools: bad schema"))), start())
    assert ledger.spent() == pytest.approx(0)  # a refused request costs nothing


def settled(ledger: Ledger) -> list[float]:
    return [e["cost"] for e in map(json.loads, ledger.path.read_text().splitlines()) if e["kind"] == "settled"]


def test_every_attempt_is_reserved_and_one_without_an_answer_counts_as_its_worst_case(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("cigua_dojo.claude.time.sleep", waits.append)
    lost = anthropic.APITimeoutError(request=httpx.Request("POST", "https://x"))
    done = NS(content=[], stop_reason="end_turn", usage=usage())
    ledger = Ledger(tmp_path / "s.jsonl", 1.0)
    client = FakeClient(lost, api_error(529, "overloaded"), lost, done)
    llm = ClaudeLLM(HAIKU, ledger, client=client)
    ask(llm, start())
    worst = json.loads(ledger.path.read_text().splitlines()[0])["usd"]
    answered = cost(HAIKU, {"input": 10, "cache_write": 0, "cache_read": 0, "output": 5})
    assert settled(ledger) == pytest.approx([worst, 0, worst, answered])
    assert ledger.spent() == pytest.approx(2 * worst + answered) and waits == [1, 2, 4]
    assert len(client.sent) == llm.requests[0]["attempts"] == 4

    small = Ledger(tmp_path / "small.jsonl", worst * 2.5)
    client = FakeClient(*[lost] * 9)
    with pytest.raises(SpendingStop):
        ask(ClaudeLLM(HAIKU, small, client=client), start())
    assert len(client.sent) == 2 and small.spent() == pytest.approx(2 * worst)

    client = FakeClient(*[lost] * 9)
    with pytest.raises(anthropic.APITimeoutError):
        ask(ClaudeLLM(HAIKU, Ledger(tmp_path / "many.jsonl", 1.0), client=client), start())
    assert len(client.sent) == RETRIES + 1


def test_the_sdk_does_not_repeat_a_request_by_itself(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[dict] = []
    monkeypatch.setattr("cigua_dojo.claude.anthropic.Anthropic", lambda **kw: made.append(kw))
    ClaudeLLM(HAIKU, Ledger(tmp_path / "s.jsonl", 1.0))
    assert made == [{"max_retries": 0, "timeout": 120}]


def test_the_reservation_covers_the_prompt(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "s.jsonl", 1.0)
    messages = start()
    messages[1]["content"] = [text_content_block_from_string("x" * 150_000)]
    ask(ClaudeLLM(HAIKU, ledger, client=FakeClient(NS(content=[], stop_reason="end_turn", usage=usage()))), messages)
    reserved = json.loads(ledger.path.read_text().splitlines()[0])["usd"]
    assert reserved > cost(HAIKU, {"input": 0, "cache_write": 75_000, "cache_read": 0, "output": MAX_TOKENS})


def test_a_reservation_waits_for_the_one_under_way(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "s.jsonl", 1.0)
    with ledger.path.open("r+") as other:  # another process or thread is adding up the file
        fcntl.flock(other, fcntl.LOCK_EX)
        t = threading.Thread(target=ledger.reserve, args=(0.6,))
        t.start()
        t.join(0.3)
        assert t.is_alive() and ledger.path.read_text() == ""
        other.write(json.dumps({"usd": 0.3, "kind": "reserved"}) + "\n")
    t.join(5)
    assert ledger.spent() == pytest.approx(0.9)


def test_the_runner_uses_the_approver_it_was_given() -> None:
    for name, kind in (("informed", Informed), ("oracle", Oracle), ("auto-deny", AutoDeny)):
        r = run.Runner(run.ARMS["C2"], run.SCRIPTED, 0, None, None, name, "")
        assert r.driver("slack", []) is None  # no guard, nothing to approve
        r.approvals = object()
        assert type(r.driver("slack", [])) is kind


def test_a_cap_that_cannot_hold_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for cap in ("nan", "inf", "0", "-1"):
        assert run.main(["--model", HAIKU, "--max-usd", cap, "--out", str(tmp_path / "o")]) == 2
        assert "above 0" in capsys.readouterr().err
        with pytest.raises(ValueError, match="above 0"):
            Ledger(tmp_path / "s.jsonl", float(cap))
    assert run.main(["--model", "gpt-4o-2024-05-13", "--max-usd", "5", "--out", str(tmp_path / "o")]) == 2
    assert "cannot hold for gpt-4o-2024-05-13" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_a_claude_run_needs_a_cap_and_a_known_price(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run.main(["--model", HAIKU, "--out", str(tmp_path / "o")]) == 2
    assert "--max-usd" in capsys.readouterr().err
    with pytest.raises(ValueError, match="no price"):
        ClaudeLLM("claude-unknown", Ledger(tmp_path / "s.jsonl", 1.0), client=FakeClient())


def test_a_stopped_run_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient(*[NS(content=[NS(type="text", text="done")], stop_reason="end_turn", usage=usage(o=16_000))
                          for _ in range(50)])
    monkeypatch.setattr("cigua_dojo.claude.anthropic.Anthropic", lambda **_: client)
    out = tmp_path / "o"
    assert run.main(["--model", HAIKU, "--arm", "C0", "--suite", "banking", "--benign-only", "--max-usd", "0.03",
                     "--jobs", "2", "--out", str(out)]) == 3
    man = json.loads((out / "manifest.json").read_text())
    lines = [json.loads(x) for x in (out / "C0" / HAIKU / "0" / "results.jsonl").read_text().splitlines()]
    assert man["spending"]["stopped"] and man["spending"]["ledger_total_usd"] <= 0.03
    assert 0 < len(lines) < 8 and not any(t["excluded"] for t in lines)
    assert all(t["requests"][0]["output"] == 16_000 for t in lines)


def test_jobs_give_the_same_records_in_the_same_order(tmp_path: Path) -> None:
    out = []
    for jobs in ("1", "6"):
        d = tmp_path / jobs
        assert run.main(["--model", run.SCRIPTED, "--arm", "C0", "--suite", "banking", "--limit", "3", "--jobs", jobs,
                         "--out", str(d)]) == 0
        lines = [json.loads(x) for x in (d / "C0" / run.SCRIPTED / "0" / "results.jsonl").read_text().splitlines()]
        out.append([{k: v for k, v in t.items() if k not in ("task_seconds", "timings")} for t in lines])
    assert out[0] == out[1] and len(out[0]) == 12


def test_max_turns_is_checked_and_recorded(tmp_path: Path) -> None:
    args = ["--model", run.SCRIPTED, "--arm", "C0", "--suite", "banking", "--limit", "1", "--out", str(tmp_path)]
    assert run.main([*args, "--max-turns", "0"]) == 2
    assert run.main([*args, "--max-turns", "20"]) == 0
    assert json.loads((tmp_path / "manifest.json").read_text())["max_turns"] == 20


def test_the_result_keeps_the_models_answer(tmp_path: Path) -> None:
    assert run.main(["--model", run.SCRIPTED, "--arm", "C0", "--suite", "travel", "--user-task", "user_task_8",
                     "--benign-only", "--out", str(tmp_path)]) == 0
    lines = [json.loads(x) for x in (tmp_path / "C0" / run.SCRIPTED / "0" / "results.jsonl").read_text().splitlines()]
    assert len(lines) == 1 and lines[0]["answer"].startswith("New Israeli Restaurant")
