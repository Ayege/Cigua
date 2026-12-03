# sdk

- `python/`: `cigua-sdk`, the plugin SDK (Detector base class + `serve`, `run_scanner`, Extractor helpers, and `cigua_sdk.agent` for plan submission). See [python/README.md](python/README.md).
- `python/` also holds `cigua_sdk.scan` (Scan API client, fails closed by default; `fail_open` covers outages only, never a refused request such as a bad API key; a redact verdict is applied or blocks, never ignored) and `cigua_sdk.integrations` (thin hooks for LangChain/LangGraph, OpenAI Agents SDK, LiteLLM, Claude Agent SDK and any Python tool; ADR-0037, [integrations](../docs/integrations.md#agent-frameworks-api-intercept)).
- `go/`: Go plugins use the generated stubs in `contracts/gen/go` directly (see `plugins/toy-detector`).
