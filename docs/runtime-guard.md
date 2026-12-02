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

## Compressed bodies (Content-Encoding)

The guard decodes before it inspects, so a compressed body cannot hide a
payload from the detectors (threat T100, [ADR-0012](adr/0012-expansion-security-baseline.md)):

| Where | gzip / deflate | brotli | anything else, stacked or corrupt |
|---|---|---|---|
| Standalone Envoy (`deploy/envoy`) | decoded by the `decompressor` filter before `ext_proc` | decoded by the `decompressor` filter | reaches the guard encoded → **blocked (415)** |
| Guard (ext_proc, Scan API, local guard) | decoded in process (Go standard library) | **blocked (415)** | **blocked** (415, or 400 if corrupt) |

- Limits: 8 MiB decoded, a 100:1 ratio above 1 MiB, and one encoding per body
  (`gzip, gzip` is refused). A decompression bomb is blocked with 413.
- An undecodable body is always blocked, whatever the profile's failure mode.
  The guard can't see whether it carries tool calls, so it fails closed.
- Responses: when response inspection is on, the guard removes
  `Accept-Encoding` on the way upstream so replies come back identity-encoded.
  gzip and deflate replies are still decoded. A redacted body is forwarded
  identity-encoded, with `Content-Encoding` removed.
- Envoy Gateway has no request decompressor. Behind it, the guard decodes gzip
  and deflate itself and refuses brotli and zstd.

## Built-in detectors

Three small rules run in process next to the plugins. They are deterministic,
use only the standard library and never fetch anything (SEC-05, SEC-14):

| Id | Detector | Fires on | Default |
|---|---|---|---|
| `TH-EXF-001` | `thureon-exfil` | RESPONSE: markdown images, reference images and `<img>` tags whose URL carries data (a long query, or encoded or prose-like query values or path segments) to a host outside `SecurityProfile.spec.allowedRenderDomains` | images score 0.9 (fire); links score 0.45 (reported; fire only below the default threshold) |
| `TH-CODE-002` | `thureon-packages` | RESPONSE, TOOL_CALL: `pip`/`uv`/`poetry`/`pipx`/`uvx`/`npm`/`yarn`/`pnpm`/`bun`/`npx` installs of a package with an OpenSSF malicious-packages (`MAL-*`) record in the local threat-intel cache | score 1.0, critical |
| `TH-CODE-003` | `thureon-packages` | the same installs, of a name one edit away from a package on the AI watchlist (`catalog/ai-packages.yaml`) | score 0.7; set the rule to `flag` in a profile if it is too strict |

- The threat-intel cache is filled by `thureon intel sync`
  ([ADR-0011](adr/0011-threat-intel-feed.md)). Point the guard at it with
  `--intel-dir` or `THUREON_INTEL_DIR`. Without it, only typosquats are
  reported.
- The cache is read again at most every 5 minutes. A cache that becomes
  unreadable keeps the last good index.
- Install commands are never looked up in a registry on the request path.
  Detecting hallucinated package names that don't exist at all needs an
  offline registry-name cache. That is planned, not built.
- `allowedRenderDomains` is taken from the profile only. The Scan API drops a
  caller-supplied value, so a caller can't allowlist its own exfiltration host.
- Disable the built-in rules with `wiring.GuardOptions.NoBuiltinDetectors`, or
  per id in the profile.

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
