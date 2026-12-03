# cigua-sdk (Python)

Write Cigua plugins in Python. The quickest start is the scaffold:

```sh
cigua plugin new my-detector --detection CG-PI-001   # pyproject wired to this SDK, detector, tests, README
```

Step by step: [Write a detector plugin](../../docs/guides/10-write-a-detector-plugin.md).
The package is built for PyPI by the release workflow (`python-sdk` job).

 Detectors subclass `cigua_sdk.Detector` and call `serve()`; scanners call `run_scanner(name, fn)`.

```python
from cigua_sdk import Detector, Detection, Result, serve

class MyDetector(Detector):
    name, version = "my-detector", "0.1.0"
    detection_ids = ["CG-PI-001"]     # ids from catalog/detections.yaml

    def detect(self, req):
        score = my_model(req.text)     # wrap an upstream project here
        return Result([Detection("CG-PI-001", score)]) if score > 0.5 else Result()

serve(MyDetector(), "0.0.0.0:50051")
```

Check it with `cigua plugin verify --endpoint localhost:50051`.

Generated stubs (`src/cigua/plugin/v1`) come from `contracts/proto` via `make proto-python`. Tests: `uv run --extra dev pytest`.

## Scan API client and framework hooks

For apps that call the model or their tools directly (API intercept,
ADR-0037). The client is stdlib only and fails closed by default.

Errors:

| Raised | When | `fail_open=True` |
|---|---|---|
| `CiguaBlocked` | the guard blocks or requires approval | raised |
| `CiguaUnavailable` | no verdict: network error, timeout, a connection closed or a reply cut short, HTTP 408, 429 or 5xx, or a reply that is not a verdict (empty body, not a JSON object, missing or unknown `action`) | returns an allow verdict with the error in `reasons` |
| `CiguaConfigError` | the guard refused the request: 401 or 403 (API key), 400, 404, other 4xx and redirects (wrong URL or request), 501 (agent policies not configured) | raised |

`CiguaConfigError` is a subclass of `CiguaUnavailable` and has the HTTP
`status`: code that catches `CiguaUnavailable` still sees every call that got
no verdict. Catch `CiguaConfigError` first to tell a misconfigured client from
an outage. `fail_open` never turns it into allow.

Each thread keeps one connection to the guard open and reuses it; a
connection the guard closed while idle is replaced and the request sent once
more. With a proxy configured for the URL (`http_proxy`, `https_proxy`,
`no_proxy`) every request goes through the proxy on its own connection. A 429
or 503 that carries `Retry-After` in seconds is retried once when the wait
fits in `timeout`, which then bounds the whole call; otherwise it is an
outage as above.

A redact verdict is never read as allow. `Verdict.passes` is true for allow
and flag only; `Verdict.apply(text)` (and `CiguaScan.check`) returns the text
to forward, redacted when the guard redacted, and raises `CiguaBlocked` when
the guard blocks or redacts without a replacement text. A hook that can
replace the content forwards the redacted text; one that cannot blocks:

| Hook | Redact verdict |
|---|---|
| `guard_tool` | a string result is returned redacted; any other result raises `CiguaBlocked` |
| LangChain callbacks | raises `CiguaBlocked` (callbacks cannot rewrite text) |
| OpenAI Agents guardrails | trips the guardrail (guardrails cannot rewrite text) |
| LiteLLM guardrail | messages (`pre_call`) and the reply (`post_call`) are redacted |
| Claude Agent SDK hooks | `UserPromptSubmit` blocks; `PostToolUse` puts the redacted text in place of each string the guard redacts |

```python
from cigua_sdk.scan import CiguaScan
from cigua_sdk.integrations.generic import guard_tool

cigua = CiguaScan("http://cigua-guard:8080", api_key=KEY, agent="spiffe://acme.dev/ns/a/sa/bot")
text = cigua.check(user_text)          # redacted text, or raises CiguaBlocked

@guard_tool(cigua)                     # AgentPolicy before, TOOL_RESULT check after
def search(query: str) -> str: ...
```

The LiteLLM guardrail inspects string content and the text parts of
multimodal (list) content; images, audio and files are not inspected here.
The Scan API takes one text per request, so the texts of a call are scanned
concurrently, `max_concurrency` (default 8) at a time.

The Claude Agent SDK hooks answer for themselves when the guard gives no
verdict: the prompt is blocked, the tool call denied, the tool output withheld
and the run stopped (a `PostToolUse` hook that raises would let the model read
the output). `PostToolUse` inspects every string of the tool output. The SDK
refuses a replacement that is not in the tool's own output shape, so the hook
returns the output with only the strings the guard blocks withheld or
redacted, at the cost of one scan per string when the output does not pass.
If no string can be singled out, every string is withheld and the run stops.

Hooks in `cigua_sdk.integrations`: `langchain.CiguaCallbackHandler`,
`openai_agents.cigua_input_guardrail` / `cigua_output_guardrail`,
`litellm_guardrail.CiguaGuardrail`, `claude_agent_sdk.cigua_hooks` (register
with `on_failure="block"`). They import their framework only when used and
hold no security logic. Details: [integrations](../../docs/integrations.md#agent-frameworks-api-intercept).
