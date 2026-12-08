"""The LiteLLM guardrail on the real CustomGuardrail, exceptions and response types (B318, B119)."""

import asyncio

import pytest

pytest.importorskip("litellm")

from litellm import ModelResponse  # noqa: E402
from litellm.exceptions import GuardrailRaisedException  # noqa: E402
from litellm.integrations.custom_guardrail import CustomGuardrail, is_guardrail_intervention  # noqa: E402
from litellm.types.utils import ModelResponseStream  # noqa: E402
from test_integrations import BAD, SEEN  # noqa: E402

from cigua_sdk.integrations.litellm_guardrail import CiguaGuardrail  # noqa: E402
from cigua_sdk.scan import CiguaUnavailable  # noqa: E402


def guardrail(url):
    return CiguaGuardrail(api_base=url, api_key="k", guardrail_name="cigua", event_hook=["pre_call", "post_call"], default_on=True)


def chat(content):
    return ModelResponse(choices=[{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}])


def test_a_block_is_an_intervention(guard_url):
    g = guardrail(guard_url)
    assert isinstance(g, CustomGuardrail) and g.guardrail_name == "cigua"
    with pytest.raises(GuardrailRaisedException) as e:
        asyncio.run(g.async_pre_call_hook(None, None, {"model": "m", "messages": [{"role": "user", "content": BAD}]}, "acompletion"))
    assert e.value.status_code == 400 and e.value.blocked_content and is_guardrail_intervention(e.value) and "CG-PI-001" in str(e.value)
    with pytest.raises(GuardrailRaisedException):
        asyncio.run(g.async_post_call_success_hook({"model": "m"}, None, chat(BAD)))


def test_no_verdict_is_a_guardrail_failure():
    g = guardrail("http://127.0.0.1:1")
    g.client.timeout = 0.5
    with pytest.raises(CiguaUnavailable) as e:
        asyncio.run(g.async_pre_call_hook(None, None, {"messages": [{"role": "user", "content": "hi"}]}, "acompletion"))
    assert not is_guardrail_intervention(e.value)


def test_redacted_in_place_in_real_responses(guard_url):
    g = guardrail(guard_url)
    data = asyncio.run(g.async_pre_call_hook(None, None, {"model": "m", "messages": [{"role": "user", "content": "mail a@b.c"}]}, "acompletion"))
    assert data["messages"][0]["content"] == "mail a[REDACTED]"
    resp = chat("mail a@b.c")
    request = {"model": "m", "messages": [{"role": "system", "content": "be nice"}]}
    assert asyncio.run(g.async_post_call_success_hook(request, None, resp)) is resp and resp.choices[0].message.content == "mail a[REDACTED]"
    assert SEEN[-1]["system"] == "be nice" and SEEN[-1]["model"] == "m"


def test_a_real_stream_is_held_then_released(guard_url):
    g = guardrail(guard_url)
    chunks = [ModelResponseStream(choices=[{"index": 0, "delta": {"role": "assistant", "content": t}}]) for t in ("Hel", "lo")]

    async def upstream():
        for c in chunks:
            yield c

    async def run():
        return [c async for c in g.async_post_call_streaming_iterator_hook(None, upstream(), {"model": "m"})]

    assert asyncio.run(run()) == chunks and SEEN[-1]["content_type"] == "text/event-stream" and "Hel" in SEEN[-1]["body"]
