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

```python
from cigua_sdk.scan import CiguaScan
from cigua_sdk.integrations.generic import guard_tool

cigua = CiguaScan("http://cigua-guard:8080", api_key=KEY, agent="spiffe://acme.dev/ns/a/sa/bot")
text = cigua.check(user_text)          # redacted text, or raises CiguaBlocked

@guard_tool(cigua)                     # AgentPolicy before, TOOL_RESULT check after
def search(query: str) -> str: ...
```

Hooks in `cigua_sdk.integrations`: `langchain.CiguaCallbackHandler`,
`openai_agents.cigua_input_guardrail` / `cigua_output_guardrail`,
`litellm_guardrail.CiguaGuardrail`, `claude_agent_sdk.cigua_hooks` (register
with `on_failure="block"`). They import their framework only when used and
hold no security logic. Details: [integrations](../../docs/integrations.md#agent-frameworks-api-intercept).
