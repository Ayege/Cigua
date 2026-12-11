"""The hooks that convert a framework's messages (B116), on the frameworks' own message classes (B119).

The fake guard reads a data: URI as the text it holds, as the guard's extractors read an image: a "picture" of
an injection is blocked, and "mail a@b.c" is redacted in place.
"""

import asyncio
import base64
from types import SimpleNamespace as NS

import pytest
from test_integrations import BAD, SEEN, media

from cigua_sdk.scan import CiguaBlocked

PICTURE = base64.b64decode(media(BAD).split(",", 1)[1])  # bytes whose "picture" says BAD


def test_langchain(cigua):
    messages = pytest.importorskip("langchain_core.messages")
    from cigua_sdk.integrations.langchain import CiguaCallbackHandler

    h = CiguaCallbackHandler(cigua)
    h.on_chat_model_start({}, [[messages.SystemMessage("be nice"), messages.HumanMessage("hi"),
                                messages.AIMessage("", tool_calls=[{"name": "t", "args": {"q": 1}, "id": "c1"}]),
                                messages.ToolMessage("result", tool_call_id="c1")]])
    assert [m["role"] for m in SEEN[-1]["body"]["messages"]] == ["system", "user", "assistant", "tool"]
    b64 = media(BAD).split(",", 1)[1]
    for block in ({"type": "image_url", "image_url": {"url": media(BAD)}},  # OpenAI
                  {"type": "image", "base64": b64, "mime_type": "image/png"},  # LangChain standard
                  {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}}):  # Anthropic
        with pytest.raises(CiguaBlocked):
            h.on_chat_model_start({}, [[messages.HumanMessage(content=[{"type": "text", "text": "what?"}, block])]])


def test_llamaindex(cigua):
    types = pytest.importorskip("llama_index.core.base.llms.types")
    from cigua_sdk.integrations.llamaindex import CiguaCallbackHandler

    h = CiguaCallbackHandler(cigua)
    h.on_event_start("llm", {"messages": [types.ChatMessage(role=types.MessageRole.SYSTEM, content="be nice"),
                                          types.ChatMessage(role="tool", content="r", additional_kwargs={"tool_call_id": "c1"})]})
    assert SEEN[-1]["body"]["messages"][1] == {"role": "tool", "content": [{"type": "text", "text": "r"}], "tool_call_id": "c1"}
    for block in (types.ImageBlock(image=PICTURE, image_mimetype="image/png"),
                  types.AudioBlock(audio=PICTURE, format="wav"),
                  types.DocumentBlock(data=BAD.encode(), document_mimetype="text/plain")):
        with pytest.raises(CiguaBlocked):
            h.on_event_start("llm", {"messages": [types.ChatMessage(role="user", blocks=[types.TextBlock(text="what?"), block])]})


def test_llamaindex_local_files(cigua, tmp_path):
    # A block given by its path is read as LlamaIndex reads it to send, and LlamaIndex then sends those bytes (B116).
    types = pytest.importorskip("llama_index.core.base.llms.types")
    from cigua_sdk.integrations.llamaindex import CiguaCallbackHandler

    (tmp_path / "bad.png").write_bytes(PICTURE)
    (tmp_path / "bad.txt").write_text(BAD)
    for block in (types.ImageBlock(path=tmp_path / "bad.png"), types.DocumentBlock(path=tmp_path / "bad.txt")):
        with pytest.raises(CiguaBlocked):
            CiguaCallbackHandler(cigua).on_event_start("llm", {"messages": [types.ChatMessage(role="user", blocks=[block])]})
    ok = tmp_path / "ok.txt"
    ok.write_text("fine")
    block = types.DocumentBlock(path=ok)
    CiguaCallbackHandler(cigua).on_event_start("llm", {"messages": [types.ChatMessage(role="user", blocks=[block])]})
    ok.write_text("changed after the inspection")
    assert block.resolve_document().read() == b"fine"


def test_semantic_kernel_chat_prompt(cigua):
    # A rendered chat prompt goes whole, as Semantic Kernel parses it for a chat service (B116).
    contents = pytest.importorskip("semantic_kernel.contents")
    from cigua_sdk.integrations.semantic_kernel import cigua_filters

    def render(prompt):
        context = NS(rendered_prompt=prompt)
        asyncio.run(cigua_filters(cigua)["prompt_rendering"](context, lambda c: asyncio.sleep(0)))
        return context.rendered_prompt

    out = render('<message role="system">be nice</message><message role="user">mail a@b.c</message>')
    assert [m["role"] for m in SEEN[-1]["body"]["messages"]] == ["system", "user"] and SEEN[-1]["_path"] == "/v1/scan/message"
    assert [m.content for m in contents.ChatHistory.from_rendered_prompt(out).messages] == ["be nice", "mail a[REDACTED]"]
    with pytest.raises(CiguaBlocked):  # the picture is read, not only the text
        render(f'<message role="user"><text>what?</text><image>{media(BAD)}</image></message>')
    with pytest.raises(CiguaBlocked):  # a function result cannot be rewritten: a redaction blocks
        render('<message role="tool"><function_result id="c1" name="p-f">mail a@b.c</function_result></message>')
    kept = '<message role="user">hello</message>'
    assert render(kept) == kept and render("plain hello") == "plain hello" and SEEN[-1]["_path"] == "/v1/scan"


def test_autogen_core(cigua):
    core = pytest.importorskip("autogen_core")
    models = pytest.importorskip("autogen_core.models")
    from cigua_sdk.integrations.autogen import guard_model_client

    class Client:
        async def create(self, messages, **kw):
            return models.CreateResult(finish_reason="stop", content="fine", cached=False,
                                       usage=models.RequestUsage(prompt_tokens=1, completion_tokens=1))

    g = guard_model_client(cigua, Client())
    result = models.FunctionExecutionResult(content="mail b@c.d", call_id="c1", name="t", is_error=False)
    sent = [models.SystemMessage(content="be nice"), models.UserMessage(content="mail a@b.c", source="u"),
            models.AssistantMessage(content=[core.FunctionCall(id="c1", name="t", arguments='{"q": "x"}')], source="a"),
            models.FunctionExecutionResultMessage(content=[result])]
    assert asyncio.run(g.create(sent)).content == "fine"
    assert sent[1].content == "mail a[REDACTED]" and result.content == "mail b[REDACTED]"  # in the framework's objects
    pil = pytest.importorskip("PIL.Image")  # a real image: autogen_core.Image only holds what PIL can open
    asyncio.run(g.create([models.UserMessage(content=["what?", core.Image.from_pil(pil.new("RGB", (2, 2)))], source="u")]))
    part = SEEN[-2]["body"]["messages"][0]["content"][1]  # the request, then the reply
    assert part["type"] == "image_url" and part["image_url"]["url"].startswith("data:image/png;base64,")


def test_google_adk(cigua):
    pytest.importorskip("google.adk")
    from google.adk.models import LlmRequest, LlmResponse
    from google.genai import types

    from cigua_sdk.integrations.google_adk import cigua_callbacks

    before = cigua_callbacks(cigua)["before_model_callback"]
    response = types.FunctionResponse(name="t", response={"result": "mail b@c.d"})
    req = LlmRequest(model="gemini-2.5-flash", config=types.GenerateContentConfig(system_instruction="be nice"), contents=[
        types.Content(role="user", parts=[types.Part(text="mail a@b.c")]),
        types.Content(role="model", parts=[types.Part(function_call=types.FunctionCall(name="t", args={"q": "x"}))]),
        types.Content(role="user", parts=[types.Part(function_response=response)])])
    assert asyncio.run(before(callback_context=None, llm_request=req)) is None
    assert req.contents[0].parts[0].text == "mail a[REDACTED]" and response.response == {"result": "mail b[REDACTED]"}
    assert SEEN[-1]["path"] == "/v1beta/models/gemini-2.5-flash:generateContent"
    picture = LlmRequest(model="gemini-2.5-flash", contents=[types.Content(role="user", parts=[
        types.Part(text="what?"), types.Part(inline_data=types.Blob(mime_type="image/png", data=PICTURE))])])
    assert isinstance(asyncio.run(before(callback_context=None, llm_request=picture)), LlmResponse)  # the model is not called


def test_crewai(cigua):
    pytest.importorskip("crewai")
    from crewai.hooks import llm_hooks

    from cigua_sdk.integrations.crewai import cigua_hooks

    class Executor:  # what LLMCallHookContext reads
        def __init__(self, messages):
            self.messages, self.agent, self.task, self.crew, self.llm, self.iterations = messages, None, None, None, None, 0

    hook = cigua_hooks(cigua)["before_llm_call"]
    messages = [{"role": "user", "content": "mail a@b.c"}]
    assert hook(llm_hooks.LLMCallHookContext(Executor(messages))) is None and messages[0]["content"] == "mail a[REDACTED]"
    picture = [{"role": "user", "content": [{"type": "text", "text": "what?"}, {"type": "image_url", "image_url": {"url": media(BAD)}}]}]
    assert hook(llm_hooks.LLMCallHookContext(Executor(picture))) is False
