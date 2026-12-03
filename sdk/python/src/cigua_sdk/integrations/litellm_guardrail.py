"""A LiteLLM proxy guardrail.

    # litellm config.yaml
    guardrails:
      - guardrail_name: cigua
        litellm_params:
          guardrail: cigua_sdk.integrations.litellm_guardrail.CiguaGuardrail
          mode: [pre_call, post_call]
          api_base: http://cigua-guard:8080
          api_key: os.environ/CIGUA_API_KEY

pre_call inspects (and redacts) every message; post_call inspects the reply.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

from litellm.integrations.custom_guardrail import CustomGuardrail

from ..scan import PROMPT, RESPONSE, TOOL_RESULT, CiguaBlocked, CiguaScan


class CiguaGuardrail(CustomGuardrail):
    def __init__(self, api_base: str | None = None, api_key: str | None = None, **kwargs: Any):
        self.client = CiguaScan(api_base or os.environ.get("CIGUA_API", "http://localhost:8080"),
                                api_key=api_key or os.environ.get("CIGUA_API_KEY"))
        super().__init__(**kwargs)

    async def async_pre_call_hook(self, user_api_key_dict: Any, cache: Any, data: dict, call_type: str) -> dict:
        for m in data.get("messages") or []:
            content = m.get("content")
            if not isinstance(content, str) or not content.strip():
                continue
            role = m.get("role", "")
            direction = TOOL_RESULT if role in ("tool", "function") else PROMPT
            attrs = {"role": "system"} if role in ("system", "developer") else None
            v = await asyncio.to_thread(self.client.scan, content, direction, "", attrs)
            if v.blocked:
                raise CiguaBlocked(v)
            if v.redacted is not None:
                m["content"] = v.redacted
        return data

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict: Any, response: Any) -> Any:
        for choice in getattr(response, "choices", None) or []:
            msg = getattr(choice, "message", None)
            text = getattr(msg, "content", None)
            if isinstance(text, str) and text.strip():
                v = await asyncio.to_thread(self.client.scan, text, RESPONSE)
                if v.blocked:
                    raise CiguaBlocked(v)
        return response
