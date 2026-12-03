"""LangChain / LangGraph callbacks.

    from cigua_sdk.integrations.langchain import CiguaCallbackHandler
    llm.invoke(msgs, config={"callbacks": [CiguaCallbackHandler(cigua)]})

Callbacks can stop a run but cannot rewrite its text, so a redact verdict is
treated as a block here; use the gateway (network intercept) to redact.
"""

from __future__ import annotations

from typing import Any

from langchain_core.callbacks import BaseCallbackHandler

from ..scan import PROMPT, RESPONSE, TOOL_RESULT, CiguaBlocked, CiguaScan
from ._text import joined


class CiguaCallbackHandler(BaseCallbackHandler):
    raise_error = True  # LangChain re-raises CiguaBlocked to the caller

    def __init__(self, client: CiguaScan):
        super().__init__()
        self.client = client

    def _scan(self, text: str, direction: str, **attrs: str) -> None:
        if not text.strip():
            return
        v = self.client.scan(text, direction, attributes=attrs or None)
        if v.blocked or v.action == "redact":
            raise CiguaBlocked(v)

    def on_chat_model_start(self, serialized: Any, messages: list[list[Any]], **kwargs: Any) -> None:
        for batch in messages:
            for m in batch:
                kind = getattr(m, "type", "")
                text = joined(getattr(m, "content", ""))
                if kind == "tool":
                    self._scan(text, TOOL_RESULT)
                elif kind == "system":
                    self._scan(text, PROMPT, role="system")
                else:
                    self._scan(text, PROMPT)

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
