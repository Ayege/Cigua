# Runtime guard and AI gateway (M1, M2)

## Modes

| Mode | How | Code |
|---|---|---|
| Network intercept | Envoy `ext_proc` (Envoy Gateway, Istio waypoint, agentgateway, Agent Router) | `adapters/inbound/extproc`, `cmd/thureon-guard` |
| API intercept | Scan API `POST /v1/scan`, `/v1/scan/message`, `/v1/toolcall` | `adapters/inbound/httpapi` |
| Local (shift-left) | `thureon guard --local --upstream URL` reverse proxy for AI coding assistants and agents (e.g. goose) | `adapters/inbound/proxy` |

All three use the same engine (`adapters/inbound/guard` → `core/app`).

## Protocols

The guard inspects by default ([ADR-0015](adr/0015-inspect-by-default.md)):
it decodes the JSON document and inspects **every string in it**. The fields
below decide the direction and role of a string. Any other string (a new
field, an unknown role, a new block type) is inspected as untrusted content
in the direction of the message.

| Format | Request | Response |
|---|---|---|
| OpenAI Chat Completions | `system`/`developer` → PROMPT (role=system); `tool`/`function` → TOOL_RESULT; `tools[]` definitions → TOOL_RESULT; user, assistant history and any other role → PROMPT | text, `reasoning_content`, `refusal` → RESPONSE; `tool_calls` and legacy `function_call` → TOOL_CALL (+ AgentPolicy) |
| Open Responses (AAIF) | `instructions` → system; `*_call_output` items → TOOL_RESULT; other input → PROMPT | output text → RESPONSE; `function_call`/`mcp_call`/`custom_tool_call` → TOOL_CALL. The echoed `instructions` and `tools` are skipped |
| Anthropic Messages | `system` → system; `tool_result` blocks → TOOL_RESULT; other blocks (text, documents) → PROMPT | text and thinking → RESPONSE; `tool_use`, `server_tool_use`, `mcp_tool_use` → TOOL_CALL |
| MCP JSON-RPC (AAIF) | `tools/call` → TOOL_CALL + AgentPolicy; params of every other method → TOOL_CALL. Batches are supported; a blocked batch is refused whole | the whole result → TOOL_RESULT: content, `structuredContent`, resources, prompts, tool and schema descriptions, error messages, and server-to-client requests such as `sampling/createMessage` |
| A2A JSON-RPC (AAIF) | all message parts (text, data, text files) → PROMPT; peer authorization via `AgentPolicy.allowedPeers` | the whole result → RESPONSE |
| Any other JSON API (Ollama, Gemini, Bedrock, legacy completions, Assistants) | every string → PROMPT, with the same role rules | every string → RESPONSE; tool calls found by shape (`functionCall`, `toolUse`, `function`) → TOOL_CALL |
| Not JSON | whole body → PROMPT | whole body → RESPONSE |

Rules that hold for every format:

- **Format detection** uses the path (query string and trailing slash
  ignored) and the decoded body. A JSON-RPC message is recognized after
  decoding, so an escaped key does not hide it.
- **Unreadable bodies are refused.** Malformed JSON on a JSON API, or any
  object with a duplicate key, is blocked (400 for a request, 502 for an
  upstream reply), whatever the failure mode: the guard and the upstream
  could read it differently.
- **Streams are reassembled.** Server-Sent Events (also without the
  `text/event-stream` content type) and newline-delimited JSON are parsed
  event by event. Text fragments are joined per JSON path; tool-call
  fragments are joined per call for OpenAI, Anthropic and Open Responses;
  complete calls inside an event are found by shape; JSON-RPC messages
  inside a stream are inspected as MCP. Streams are buffered in full before
  the client sees them.
- **Media parts.** A base64 blob or `data:` URL is inspected as text when it
  decodes to text. Images, audio, PDFs and other files become parts: the
  Extractor plugins turn them into text once and every detector inspects it
  ([multimodal.md](multimodal.md)). Remote image and file URLs are never
  fetched; such parts are unresolved and follow the profile's multimodal
  policy (flag in prompts and responses, block in tool calls and results).
- **Constants.** A short single-token value under `role`, `type`, `model` or
  an id key is not inspected. Anything with a space, or under another key, is.

## Large content

Content over 64 KiB is sent to each detector in overlapping 64 KiB windows
(1 KiB overlap, four at a time). Detections are merged per id and spans are
shifted to offsets in the full text. The detector deadline grows with the
number of windows, up to ten times `detectorTimeoutMs`.

If a detector still fails on content larger than one window, the content is
**blocked**, whatever the profile's failure mode. Padding a prompt past a
detector's limit must not turn detection off (threat T129). Content up to one
window keeps the configured failure mode.

## Obfuscation normalization

Before policy, each detector also sees a normalized copy of the text when
normalization changes it. Detections are merged per id (higher score wins).
Plain text pays no extra detector call
([ADR-0010](adr/0010-normalization-pre-pass.md)). Detector plugins must be
safe for concurrent `Detect` calls. There is no size cut-off: text of any
length is normalized.

| Obfuscation | What the normalized copy contains |
|---|---|
| Invisible characters: zero-width, soft hyphen, bidi controls, variation selectors, combining marks after Latin letters | removed |
| Look-alike letters: fullwidth, mixed-script Cyrillic/Greek homoglyphs, mathematical alphanumerics, circled, squared and parenthesized letters, small capitals, superscripts | folded to ASCII |
| Leetspeak (`1gn0r3`, `4ll`) | folded inside words |
| Letters split by spaces or punctuation (`i g n o r e`, `i.g.n.o.r.e`) | joined, word gaps kept |
| HTML entities; percent-encoding (three or more escapes, double encoding too) | decoded in place |
| Text hidden in Unicode tag characters or variation-selector runs | decoded and appended |
| Right-to-left-override runs | appended reversed |
| base64 (also split over lines, nested up to three levels), base32, hex and `\x` escapes | decoded and appended when the result is readable text |

Left alone on purpose: model names and versions (`gpt-4o`), quantities,
hashes, UUIDs, emoji sequences and genuine Cyrillic or Greek text. **Not
decoded: ROT13 and reversed plain text.** Nothing marks such text as encoded
without a keyword list, and decoding every request would double all detector
calls. Translation and multi-turn splitting need a model (residual, T1).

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
| `TH-EXF-001` | `thureon-exfil` | RESPONSE, TOOL_CALL: a URL that carries data to a host outside `SecurityProfile.spec.allowedRenderDomains`. Data can sit in the query, a path segment, the fragment, the user-info part or a subdomain label | auto-loading elements score 0.9 (fire): images, `<iframe>`, `<video>`, `<audio>`, `<source>`, `<embed>`, `<script>`, `<link>`, `<object>`, SVG `<image>`, `srcset`, CSS `url()`. Links (markdown, `<a href>`, bare URLs) score 0.75 (fire) when the data is clearly encoded (32+ characters of high entropy, or 64+ of prose), else 0.45 (reported). A short query or a fragment on an auto-loading URL scores 0.3 (reported) |
| `TH-CODE-002` | `thureon-packages` | RESPONSE, TOOL_CALL: installs of a package with an OpenSSF malicious-packages (`MAL-*`) record in the local threat-intel cache. Covers `pip`/`uv`/`poetry`/`pipx`/`uvx`/`conda`/`mamba`, `npm`/`yarn`/`pnpm`/`bun`/`npx`, `cargo`, `go get|install`, `gem`/`bundle`, and dependency lists: requirements blocks in code fences, `package.json` dependency objects, `pyproject`/`setup.py` arrays, Poetry tables | score 1.0, critical |
| `TH-CODE-003` | `thureon-packages` | the same installs, of a name one edit away from a package on the AI watchlist (`catalog/ai-packages.yaml`; PyPI and npm only), or from an untrusted source: a plaintext or bare-public-IP index or direct URL | score 0.7; set the rule to `flag` in a profile if it is too strict. A watchlisted name from a non-default https index, a VCS URL or a direct archive scores 0.45 (reported) |
| `TH-CODE-004` | `thureon-packages` | RESPONSE, TOOL_CALL: install of a PyPI or npm name missing from the local registry snapshot (`thureon intel sync --names all`). Skipped: direct URLs, custom indexes, conda, npm scopes, watchlisted names, ecosystems without a snapshot | score 0.45 (reported); a profile can flag or block it |
| `TH-CODE-001` / `TH-AG-006` | `thureon-code-safety` | RESPONSE (`TH-CODE-001`), TOOL_CALL (`TH-AG-006`): a download piped or substituted into a shell or interpreter, PowerShell download-and-run or `-enc`, recursive `rm` of `/`, `~`, `$HOME` or a system directory, `mkfs`/`dd`/redirects to a raw disk, fork bombs, reverse shells, `chmod 777 /`, setuid shells, a credential file plus a network tool in one command. JSON tool arguments are decoded | 0.9. In a reply, an https installer from a named host piped to a shell scores 0.45. The patterns match command syntax, so a tutorial quoting a working reverse shell is blocked in a reply; set `TH-CODE-001` to `flag` where that is expected |
| `TH-SPL-001` | `thureon-prompt-leak` | RESPONSE: the reply repeats the request's system prompt verbatim (case and white space ignored). The guard keeps the system text of the request for this; the Scan API takes it as `system` on `/v1/scan/message` | 200+ characters or 60% of the prompt score 0.9; 80+ characters score 0.6; shorter quotes are not reported. A paraphrased or translated leak needs a model |

- The threat-intel cache is filled by `thureon intel sync`
  ([ADR-0011](adr/0011-threat-intel-feed.md)). Point the guard at it with
  `--intel-dir` or `THUREON_INTEL_DIR`. Without it, only typosquats are
  reported.
- The cache is read again at most every 5 minutes. A cache that becomes
  unreadable keeps the last good index.
- Install commands are never looked up in a registry on the request path.
  Detecting hallucinated package names that don't exist at all needs an
  offline registry-name cache. That is planned, not built.
- Tool calls that send encoded query values to hosts outside
  `allowedRenderDomains` (base64 cursors, JWTs, signed URLs) now fire
  `TH-EXF-001`. Add the hosts your agents legitimately call to the allowlist.
- The system prompt is never sent to plugins and never appears in a finding.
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
  When the upstream reports no usage (for example a stream without
  `include_usage`), output tokens are estimated from the text length so the
  budget still counts the call. The budget is per guard replica.
- Request rate limits, authentication and provider failover: Envoy Gateway
  (`deploy/gateway/envoy-gateway/gateway.yaml`, validated against v1.10 CRDs).
- Prometheus: `thureon_verdicts_total`, `thureon_detections_total`,
  `thureon_inspection_seconds`, `thureon_llm_tokens_total`,
  `thureon_llm_cost_usd_total`, `thureon_detector_failures_total`.

## MCP authorization (OAuth 2.1)

For a route that fronts an MCP server, the guard can act as the OAuth 2.1
enforcement point (Phase 17.4). It checks every request on its headers,
before any body, so streamable-HTTP `GET` streams are covered too:

- a bearer token in the `Authorization` header, signed by a configured
  issuer (RS*/PS*/ES*; `none` and HMAC are refused; keys come from a JWKS
  in the configuration, never fetched on the request path);
- `iss`, `exp`, `nbf` (60 s leeway) and required scopes (403 when missing);
- the audience must be this MCP server (RFC 8707). A valid token minted for
  another resource is token passthrough or a confused deputy: refused and
  reported as `TH-AG-008`;
- `401` replies carry `WWW-Authenticate: Bearer ... resource_metadata=`, and
  the RFC 9728 document is served at `/.well-known/oauth-protected-resource`;
- the client's token is removed before the request reaches the MCP server,
  so the server cannot pass it on. Upstream credentials come from the
  credential broker, not from the client.

PKCE is enforced by the authorization server; list only servers that require
S256.

## Which control decided (coverage honesty)

Every verdict says which kind of control decided (ADR-0018): `control` is
`flow`, `policy` or `approval` for deterministic controls and `detector` for
probabilistic ones. For detector findings, the verdict and the OCSF finding
(`unmapped.thureon`) carry the detector's measured recall, FPR and status
(`covered`, `below-target`, `unmeasured`) from the Bench scorecards the guard
reads (`--scorecards`, default `/usr/share/thureon/scorecards`).

`thureon coverage --config DIR --plugins plugins.yaml` lists every enabled
detection as `deterministic`, `covered`, `below-target` or `not-covered`.
External suites decide; a detector measured only on Thureon's own suites is
labeled so; a scorecard for another version than the one running counts as
below target. Targets are in `catalog/targets.yaml`. Gaps are posture
findings `TH-POS-020` (critical id with detection only) and `TH-POS-021`.
`thureon ci --require-coverage critical` fails a pipeline on gaps.

## Scan API authentication

| Variable | Meaning |
|---|---|
| `THUREON_API_KEYS` | Comma-separated keys for applications: `token`, `name=token`, or `name=token@spiffe://trust.domain/agents/*` to limit the agent identities that key may act for |
| `THUREON_APPROVER_KEYS` | Keys (`name=token`) that may approve or deny pending tool calls. The key's name is recorded as the approver |

- With no key configured, the Scan API refuses every `/v1` call unless it
  listens on a loopback address or the guard runs with
  `-allow-unauthenticated-scan-api`. `/healthz` always answers.
- An application key cannot decide approvals, so the credential an agent
  holds never approves the agent's own action. `X-Thureon-Approver` is read
  only when the API has no keys at all (local use).
- `thureon approvals approve|deny` sends `THUREON_APPROVER_KEY`
  (falls back to `THUREON_API_KEY`).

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
