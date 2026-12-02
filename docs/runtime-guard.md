# Runtime guard and AI gateway (M1, M2)

## Modes

| Mode | How | Code |
|---|---|---|
| Network intercept | Envoy `ext_proc` (Envoy Gateway, Istio waypoint, agentgateway, Agent Router) | `adapters/inbound/extproc`, `cmd/thureon-guard` |
| API intercept | Scan API `POST /v1/scan`, `/v1/scan/message`, `/v1/toolcall` | `adapters/inbound/httpapi` |
| Local (shift-left) | `thureon guard --local --upstream URL` reverse proxy for AI coding assistants and agents (e.g. goose) | `adapters/inbound/proxy` |

All three use the same engine (`adapters/inbound/guard` → `core/app`).

## Protocols

| Format | Request segments | Response segments |
|---|---|---|
| OpenAI Chat Completions | user → PROMPT, system/developer → PROMPT (role=system), tool → TOOL_RESULT | content → RESPONSE, tool_calls → TOOL_CALL (+ AgentPolicy) |
| Open Responses (AAIF) | input/instructions, function_call_output → TOOL_RESULT | output_text, function_call/mcp_call → TOOL_CALL |
| Anthropic Messages | system (role=system), user text, tool_result → TOOL_RESULT | text, tool_use → TOOL_CALL |
| MCP JSON-RPC (AAIF) | tools/call → TOOL_CALL + AgentPolicy | result content → TOOL_RESULT; tools/list descriptions → TOOL_RESULT (runtime tool-poisoning check) |
| A2A JSON-RPC (AAIF) | message parts → PROMPT; peer authorization via AgentPolicy.allowedPeers | task/message parts → RESPONSE |
| SSE streams | — | deltas reassembled (chat, Responses, Anthropic) and inspected |

## Obfuscation normalization

Before policy, each detector also sees a normalized copy of the text when
normalization changes it. The copy has zero-width characters removed,
fullwidth forms folded, mixed-script homoglyphs mapped, leetspeak words folded,
spaced-out letters joined and base64 payloads decoded. Detections are merged
per id (higher score wins). Plain text pays no extra detector call
([ADR-0010](adr/0010-normalization-pre-pass.md)). Detector plugins must be
safe for concurrent `Detect` calls.

## Actions

`allow`, `flag`, `redact` (spans replaced by `[REDACTED]` inside the original
JSON), `require_approval`, `block` (protocol-correct reply: OpenAI-style 403,
Anthropic `permission_error`, JSON-RPC error `-32001` for MCP/A2A). Failure
mode per direction: tool calls/results closed, chat open (SecurityProfile).

## Limits and metrics

- Per-route token budgets from `GatewayPolicy.spec.tokensPerMinute` (429).
- Request rate limits, authentication and provider failover: Envoy Gateway
  (`deploy/gateway/envoy-gateway/gateway.yaml`, validated against v1.10 CRDs).
- Prometheus: `thureon_verdicts_total`, `thureon_detections_total`,
  `thureon_inspection_seconds`, `thureon_llm_tokens_total`,
  `thureon_llm_cost_usd_total`, `thureon_detector_failures_total`.

## Identity

The guard reads the caller's SPIFFE id from Envoy's `x-forwarded-client-cert`
(mTLS). Without mTLS, `--identity-header` names a header the gateway sets
from authentication (e.g. Envoy Gateway JWT `claimToHeaders`). Only enable it
when the gateway overwrites that header.

## Other gateways (AAIF)

- **Agent Router** (Envoy-based, formerly Envoy AI Gateway) and
  **agentgateway** speak the standard Envoy `ext_proc` protocol: point their
  external-processing configuration at `thureon-guard:9002` with buffered
  request/response bodies. Not yet exercised in CI (open item).
- **Istio ambient**: attach the guard to a waypoint with an ext_proc filter;
  not yet exercised in CI (open item).

## Try it

```sh
hack/e2e/phase4-guard.sh   # Envoy + guard + Coraza/CRS + Presidio + HF models + mock LLM
```
