# Threat model

Status: **updated after Phases 1–8 (2026-12-01)**. Method: STRIDE per trust
boundary. Each mitigation names where it is implemented and how it is tested.

## What Thureon protects

| Asset | Why it matters |
|---|---|
| Prompts, responses, tool calls and results passing the guard | PII, secrets, business data; the decision on them is the product |
| `SecurityProfile`, Rego bundle, `AgentPolicy` | Whoever changes them decides what gets blocked |
| Findings and verdicts (OCSF events) | Audit trail; feed SIEM and red-team regression |
| Signing keys / Sigstore identities, attestations | Root of trust for admission |
| Model, skill and MCP server artifacts | Supply-chain targets (deserialization, backdoors, tool poisoning) |
| LLM provider credentials held by the gateway | Direct cost and data exposure |
| Plugin images | Run with access to inspected content |

## Trust boundaries

1. Client ↔ Gateway/Guard (untrusted prompts, MCP content, A2A messages)
2. Guard ↔ Detector plugins (third-party code sees content)
3. Guard ↔ OPA (policy decisions)
4. Guard ↔ LLM providers / MCP servers / tools (untrusted responses and tool results)
5. CI / laptop ↔ registry ↔ cluster admission (artifacts, attestations)
6. Operator ↔ Kubernetes API (RBAC, generated policy)
7. Thureon ↔ SIEM / bus (findings leave the platform)

## Threats and mitigations

| ID | Boundary | STRIDE | Threat | Mitigation (where) | Verified by |
|---|---|---|---|---|---|
| T1 | 1 | T | Prompt injection / jailbreak evading detectors | Multiple detectors; windowed scanning of long inputs; multilingual model; role-aware inspection (`adapters/inbound/guard`); red-team regression from blocked prompts (`--retain-blocked-prompts`) | phase4/6 e2e; normalization pre-pass (ADR-0010), Bench mutation scores; **residual: translation / multi-turn splitting** |
| T2 | 1, 4 | E | Indirect injection / goal hijack via tool results | TOOL_RESULT inspection for chat, Responses, Anthropic, MCP; TH-PI-003 + TH-AG-001; AgentPolicy; tool calls/results fail closed | phase5 e2e (hijack in MCP result blocked) |
| T3 | 2 | I | Malicious plugin exfiltrates content | Tier C bar, digest pinning (maturity gate), sandboxed scanners (`--network none --read-only --cap-drop ALL`), NetworkPolicy: detectors get no egress (Helm), content only via gRPC | maturity-gate tests; chart |
| T4 | 2 | D | Slow/crashing detector stalls traffic | Per-detector deadlines; failure modes per direction; detectors may start late (background Describe); Envoy `failOpen: false` | core tests; pluginrt test; phase4 (fail-closed 500 observed) |
| T5 | 3 | T | Policy bundle tampered or weakened | Bundle embedded in signed binaries; Rego unit tests in CI; operator renders CRDs; invalid reloads rejected (last good config kept) | opa tests; reload race test |
| T6 | 5 | S | Unsigned or re-signed model admitted | Kyverno ImageValidatingPolicy generated from ScanPolicy; cosign/OMS verification; `thureon admit` | phase3 kind e2e (unsigned/unscanned denied) |
| T7 | 5 | T | Pickle payload in model file | Pickle opcode scanner (never loads), ModelScan/picklescan wrappers, Falco runtime rules | unit tests; phase2 e2e; falco -V |
| T8 | 6 | E | Operator RBAC abused | RBAC generated from markers (least privilege per reconciler), generated policies owned by CRs | chart |
| T9 | 1 | S | Agent impersonation | SPIFFE identities (SPIRE), mTLS/XFCC; **`--identity-header` only when the gateway overwrites it** (Envoy Gateway JWT `claimToHeaders`) | extproc tests; documented |
| T10 | 7 | I | Findings leak the content they describe | Evidence excerpts truncated; sensitive-data evidence never echoed | core test `TestSensitiveEvidenceIsNeverEchoed` |
| T11 | all | R | No record of who allowed what | Every verdict carries request id, profile and Rego decision id; approvals record approver; trust lifecycle history | approvals/trust tests |
| T12 | build | T | Supply-chain attack on Thureon | Maturity gate, SHA-pinned actions, Dependabot, gosec, cosign keyless signing + SLSA provenance + SBOMs on release, Scorecard | CI |
| T13 | 1 | D | Token flooding / runaway agents | Per-route token budgets (guard), request rate limits (Envoy Gateway) | guard test |
| T14 | 1 | T | Detector false positives cause denial of service to legitimate users | Thresholds per profile; role-aware inspection; documented known FPs (ADR-0006); flag actions for noisy detections | phase4 e2e |
| T15 | 1 | E | Self-approval or approval replay of risky tool calls | Approvals single-use, exact-arguments hash, expiry, agent cannot approve itself | approvals test |
| T16 | 5 | S | Offline key-only attestations are not admitted by Kyverno 1.20 | Use keyless signing (Rekor) or a self-hosted Rekor (ADR-0005) | phase3 notes |
| T17 | build | T | Detector plugin upgrade silently degrades detection or over-blocks | Thureon Bench scorecards and Rego regression gate in CI (ADR-0009) | `make bench-gate`, bench Rego tests |
| T19 | 1 | E | Pickle payload uses a callable outside the denylist (e.g. under a safe-listed package) | Denylist checked before safe prefixes; code-executing stdlib modules denied; unknown imports reported; scanner corpus with published bypasses | scanner Bench suite, pickle tests |
| T20 | 1 | T | A known-vulnerable or malicious AI package or MCP server runs in an agent or assistant | OSV threat-intel cache matched against MCP launch commands and AI dependency manifests (TH-POS-012/013); daily sync; opt-in PR gate (ADR-0011) | `TestIntelExitCriterion`, intel core and Rego tests |
| T21 | build | T | Poisoned or unavailable advisory feed hides or invents findings | Records fetched over HTTPS from OSV (OpenSSF); size-capped responses; atomic cache writes; a sync failure leaves the previous cache in place; severities come from GHSA, malicious only from `MAL-*` ids | intel adapter tests |
| T18 | build | I | Benchmark datasets or scorecards leak attack payloads or personal data | Scorecards hold sample ids only; public datasets imported locally from pinned revisions, not committed; seed suite is synthetic | bench store tests; ADR-0009 |

## Residual risks and open items

- Obfuscated injection: mitigated by the normalization pre-pass (ADR-0010).
  Leetspeak recall rose from 0.47 to 0.81 (ML) and from 0.17 to 0.83
  (Coraza); base64, zero-width and homoglyph recall is now 0.97–1.0.
  Translation and multi-turn splitting remain open.
- Approvals are stored per guard replica (in memory).
- Streamed responses are inspected after reassembly (no partial streaming).
- Detector model quality (owned by plugin projects; measured by red teaming).
- Host/kernel compromise (Falco gives detection signals only).
