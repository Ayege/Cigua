# Agent security (M3)

| Capability | How | Where |
|---|---|---|
| Agent identity (zero trust) | SPIFFE ids from SPIRE (`deploy/spire`), carried by mTLS (`x-forwarded-client-cert`) or a gateway-authenticated header (`--identity-header`) | `adapters/inbound/extproc` |
| Tool-call policy | `AgentPolicy` CRD → Rego `thureon.agent`: allow/deny globs, argument constraints (pattern, enum, max length, deny substrings), default block | `policies/rego/thureon/agent.rego` |
| Human approval | `requireApproval` rules → 403/JSON-RPC error with `approval_id`; humans decide via `POST /v1/approvals/{id}/approve` or `thureon approvals approve`; single-use, exact-arguments, 1 h expiry, no self-approval | `core/app/approvals.go` |
| Goal hijack / indirect injection | Tool results (MCP `tools/call` results, chat `tool` messages, Responses `function_call_output`, Anthropic `tool_result`) inspected as TOOL_RESULT → TH-PI-003 + TH-AG-001 | `adapters/inbound/guard` + detectors |
| Memory / context poisoning | Injected instructions in arguments of memory-like tools → TH-AG-003; other tool arguments → TH-AG-002 | `plugins/ml-detectors` |
| MCP runtime inspection | `tools/call` authorized and inspected; `tools/list` descriptions inspected (runtime tool poisoning) | guard |
| A2A authorization | `AgentPolicy.allowedPeers`; message parts inspected | guard + Rego |
| Thureon MCP server | `thureon mcp`: scan_path, inspect_text, check_tool_call, catalog tools for AI coding assistants | `cmd/thureon/wire_mcp.go` |
| Fleet configuration | Operator renders SecurityProfile/GatewayPolicy/AgentPolicy into the `thureon-guard-config` ConfigMap; guards hot-reload every 10 s and keep the last good config on errors | `adapters/inbound/k8s/guardconfig.go` |

Approvals are stored per guard replica (in memory). Run approvals on a single
replica, or add a shared store (open item).

```sh
hack/e2e/phase5-agents.sh   # goal hijack via MCP tool result blocked, + 13 more checks
```
