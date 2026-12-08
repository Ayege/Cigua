# Written against langchain-core 1.9.2.
"""LangChain / LangGraph callbacks.

    from cigua_sdk.integrations.langchain import CiguaCallbackHandler
    llm.invoke(msgs, config={"callbacks": [CiguaCallbackHandler(cigua)]})

A chat model call is sent to the guard whole, as a chat completions request
(/v1/scan/message, the messages converted by LangChain's own
convert_to_openai_messages), so the guard reads it as the gateway does:
roles, tool messages as tool results, and the images, audio and files of
the messages. Tool calls are decided when the tool runs (on_tool_start).

Callbacks can stop a run but cannot rewrite its text, so a redact verdict is
treated as a block here; use the gateway (network intercept) to redact.
"""

from __future__ import annotations

from typing import Any

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import convert_to_openai_messages

from ..scan import PROMPT, RESPONSE, TOOL_RESULT, CiguaBlocked, CiguaScan, Verdict
from ._scan import CHAT, document
from ._text import joined


class CiguaCallbackHandler(BaseCallbackHandler):
    raise_error = True  # LangChain re-raises CiguaBlocked to the caller

    def __init__(self, client: CiguaScan):
        super().__init__()
        self.client = client

    def _scan(self, text: str, direction: str) -> None:
        if not text.strip():
            return
        v = self.client.scan(text, direction)
        if not v.passes:
            raise CiguaBlocked(v)

    def on_chat_model_start(self, serialized: Any, messages: list[list[Any]], **kwargs: Any) -> None:
        for batch in messages:
            try:
                body = {"messages": document(convert_to_openai_messages(batch, text_format="block"))}
            except ValueError as e:  # a content block LangChain cannot read: never sent unread
                raise CiguaBlocked(Verdict(action="block", reasons=[f"a message the hook cannot read: {e}"[:200]])) from None
            v = self.client.scan_message(body, "request", CHAT)
            if not v.passes:
                raise CiguaBlocked(v)

    def on_llm_start(self, serialized: Any, prompts: list[str], **kwargs: Any) -> None:
        for p in prompts:
            self._scan(p, PROMPT)

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        for gens in getattr(response, "generations", []):
            for g in gens:
                self._scan(getattr(g, "text", "") or joined(getattr(g, "message", "")), RESPONSE)

    def on_tool_start(self, serialized: Any, input_str: str, **kwargs: Any) -> None:
        name = (serialized or {}).get("name", "") if isinstance(serialized, dict) else ""
        args = kwargs.get("inputs") or {"input": input_str}
        self.client.check_tool(name, args if isinstance(args, dict) else {"input": str(args)})

    def on_tool_end(self, output: Any, **kwargs: Any) -> None:
        self._scan(joined(output) or str(output), TOOL_RESULT)
