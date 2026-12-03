"""A LiteLLM proxy guardrail.

    # litellm config.yaml
    guardrails:
      - guardrail_name: cigua
        litellm_params:
          guardrail: cigua_sdk.integrations.litellm_guardrail.CiguaGuardrail
          mode: [pre_call, post_call]
          api_base: http://cigua-guard:8080
          api_key: os.environ/CIGUA_API_KEY

pre_call inspects (and redacts) every message, the text parts of multimodal
content included; post_call inspects (and redacts) the reply. A redact verdict
without text blocks. The Scan API takes one text per request, so the texts of
a call are scanned concurrently, max_concurrency (8) at a time.
"""

from __future__ import annotations

import os
from typing import Any

from litellm.integrations.custom_guardrail import CustomGuardrail

from ..scan import PROMPT, RESPONSE, TOOL_RESULT, CiguaScan
from ._scan import scan_all
from ._text import slots


class CiguaGuardrail(CustomGuardrail):
    def __init__(self, api_base: str | None = None, api_key: str | None = None, max_concurrency: int = 8, **kwargs: Any):
        self.max_concurrency = max_concurrency
        self.client = CiguaScan(api_base or os.environ.get("CIGUA_API", "http://localhost:8080"),
                                api_key=api_key or os.environ.get("CIGUA_API_KEY"))
        super().__init__(**kwargs)

    async def async_pre_call_hook(self, user_api_key_dict: Any, cache: Any, data: dict, call_type: str) -> dict:
        found, scans = [], []
        for m in data.get("messages") or []:
            role = m.get("role", "")
            direction = TOOL_RESULT if role in ("tool", "function") else PROMPT
            attrs = {"role": "system"} if role in ("system", "developer") else None
            for box, key in slots(m):  # string content, or the text parts of a list
                found.append((box, key))
                scans.append((box[key], direction, "", attrs))
        for (box, key), v in zip(found, await scan_all(self.client, scans, self.max_concurrency)):
            box[key] = v.apply(box[key])
        return data

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict: Any, response: Any) -> Any:
        msgs = [getattr(c, "message", None) for c in getattr(response, "choices", None) or []]
        msgs = [m for m in msgs if isinstance(getattr(m, "content", None), str) and m.content.strip()]
        verdicts = await scan_all(self.client, [(m.content, RESPONSE) for m in msgs], self.max_concurrency)
        for m, v in zip(msgs, verdicts):
            m.content = v.apply(m.content)
        return response
