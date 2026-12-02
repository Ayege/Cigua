# Threat model

Status: **initial (Phase 0)**. Revisit at the end of every phase and whenever a
trust boundary changes. Method: STRIDE per trust boundary.

## What Thureon protects

| Asset | Why it matters |
|---|---|
| Prompts, responses, tool calls and results passing the guard | May hold PII, secrets and business data; the decision on them is the product |
| `SecurityProfile`, Rego bundle, `AgentPolicy` | Whoever changes them decides what gets blocked |
| Findings and verdicts (OCSF events) | Audit trail; feed SIEM and red-team regression |
| Signing keys / Sigstore identities, attestations | Root of trust for admission |
| Model, skill and MCP server artifacts | Supply-chain targets (deserialization, backdoors) |
| LLM provider credentials held by the gateway | Direct cost and data exposure |
| Plugin images | Run with access to inspected content |

## Trust boundaries

1. **Client ↔ Gateway/Guard**: untrusted input (prompts, MCP content, A2A messages).
2. **Guard ↔ Detector plugins**: plugins are third-party code that sees the content.
3. **Guard ↔ OPA**: policy decisions; the bundle source must be trusted.
4. **Guard ↔ LLM providers / MCP servers / tools**: responses and tool results are untrusted.
5. **CI / developer laptop ↔ registry ↔ cluster admission**: artifacts and attestations.
6. **Operator ↔ Kubernetes API**: generates Kyverno policies, holds RBAC.
7. **Thureon ↔ SIEM / bus**: findings leave the platform.

## Threats and planned mitigations

| ID | Boundary | STRIDE | Threat | Mitigation | Phase |
|---|---|---|---|---|---|
| T1 | 1 | Tampering | Prompt injection / jailbreak that evades detectors (encoding, language, splitting) | Multiple detectors per category; multilingual models; normalization before detection; red-team regression from runtime findings | 4, 6 |
| T2 | 1, 4 | Elevation | Indirect injection via tool results or MCP content hijacks an agent | Inspect TOOL_RESULT direction; AlignmentCheck; `AgentPolicy` tool allowlists and argument constraints; fail-closed for tool calls | 5 |
| T3 | 2 | Info disclosure | Malicious or compromised plugin exfiltrates content | Tier C admission bar; digest-pinned, signed images; no egress NetworkPolicy by default; least-privilege pod security; content only via gRPC | 1, 4 |
| T4 | 2 | DoS | Slow or crashing detector stalls traffic | Per-detector deadlines; explicit `failureMode` per route; circuit breaking in Envoy; p95 budget alerting | 4 |
| T5 | 3 | Tampering | Policy bundle replaced or weakened | Signed OPA bundles; Rego unit tests in CI; profiles as reviewed CRDs; audit events on change | 1, 3 |
| T6 | 5 | Spoofing | Unsigned or re-signed model/skill admitted | OMS/cosign verification; in-toto scan attestations required by generated Kyverno policies | 3 |
| T7 | 5 | Tampering | Pickle/deserialization payload in a model file | ModelScan, Fickling, picklescan in CLI/CI and admission; scanners run sandboxed and never load models | 2, 3 |
| T8 | 6 | Elevation | Operator RBAC abused to rewrite cluster policy | Narrow ClusterRole; generated policies are owned objects; Kyverno policy changes emit findings | 3 |
| T9 | 1 | Spoofing | Agent impersonates another agent or user | SPIFFE identities; mTLS; OAuth token exchange (Keycloak, ADR) for delegated user identity | 5 |
| T10 | 7 | Info disclosure | Findings leak the sensitive content they describe | Findings carry spans and redacted excerpts, never full payloads by default; configurable retention | 1 |
| T11 | all | Repudiation | No record of who allowed what | Every verdict is an OCSF event with request id, profile version and policy decision id | 1, 4 |
| T12 | build | Tampering | Supply-chain attack on Thureon itself | Maturity gate; Dependabot; SLSA provenance and cosign signatures on releases; OpenSSF Scorecard; actions pinned by SHA | 0, 8 |
| T13 | 1 | DoS / cost | Token flooding or runaway agent loops burn provider budget | Rate and token limits in the gateway; cost accounting; per-agent quotas | 4 |

## Out of scope

- Detector model quality (owned by plugin projects; Thureon measures it with red teaming).
- Host and kernel compromise of cluster nodes (Falco gives detection signals only).
