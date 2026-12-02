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
| T100 | 1 | T | Compressed (`Content-Encoding`) body hides a payload from detectors while the upstream decompresses it | Envoy `decompressor` (gzip, brotli) before ext_proc; guard decodes gzip/deflate with size, ratio and stacking limits; any undecodable body blocked (415/413/400); `Accept-Encoding` stripped upstream; redacted bodies forwarded identity-encoded | `TestCompressedInjectionIsInspected`, `TestCompressedResponseIsInspected`, `TestDecodeLimits`, `FuzzDecode`, proxy and Scan API tests; phase4 e2e (gzip injection blocked, zstd refused, gzip response redacted) |
| T101 | 1 | I | Data exfiltration through a rendered markdown image or link URL (injected instructions make the model emit it) | Built-in `TH-EXF-001` detector on responses; images fire, links reported; allowlist from the profile only (Scan API drops caller values); URL never echoed in evidence | `TestDetectExfil`, `TestScanAPIRenderAllowlistComesFromProfile`, `FuzzDetectExfil`; phase4 e2e |
| T128 | 1 | E | Model suggests installing a known-malicious or typosquatted package (in a reply or a shell tool call) | Built-in `TH-CODE-002` (OpenSSF `MAL-*` records from the local intel cache) and `TH-CODE-003` (one edit from an AI watchlist name); no registry lookups on the request path; a broken cache keeps the last good index | `TestPackageGuard`, `TestParseInstalls`; phase4 e2e (typosquat blocked) |

## Planned threats (expansion phases, ADR-0012)

Rows become live (moved to the table above with their verifying test) when the phase ships. Live so far: T100, T101 (Phase 10 additions). Numbered from T100 so they never collide with live rows.

| ID | Boundary | STRIDE | Threat | Planned mitigation | Phase |
|---|---|---|---|---|---|
| T102 | 2 | E | Hostile file exploits an extractor (XXE, decoder CVE) | Out-of-process sandboxed extractors, no egress, digest pins, fuzzing (SEC-02/03) | 15 |
| T103 | 1 | I | SSRF through image or file URLs in content | No fetch by default; single fetcher with IP-range and redirect checks (SEC-05) | 15 |
| T104 | 1 | D | Resource exhaustion via file bombs, huge images or audio | Per-profile budgets; over budget follows the failure mode (SEC-04) | 15 |
| T105 | 1 | T | Adversarial image evades OCR | OCR + VLM ensemble in Rego; residual | 15 |
| T106 | 1 | I | Cross-tenant leak through RAG retrieval | Permission-aware retrieval; chunks without `source_id` dropped; tenant from identity | 16 |
| T107 | 4 | T | RAG corpus poisoning | Ingestion scanning, near-duplicate and similarity signals, quarantine | 16 |
| T108 | 7 | I | Thureon leaks canary values | Canaries stored only as hashes (SEC-09) | 16 |
| T109 | 1 | T | Injection split across chunks | Whole-document scan before chunking | 16 |
| T110 | 3 | E | Credential broker compromise exposes all credentials | Isolated Deployment, KMS keys, mint audit, rate limits, ≤15 min TTL | 17 |
| T111 | 1 | E | Task-grant escalation or self-grant | Grants only from authorized principals or approvals; no self-grant | 17 |
| T112 | 6 | D | Kill switch abused against legitimate agents | RBAC, audit, optional two-person rule | 17 |
| T113 | 1 | D | Attacker triggers response playbooks to disrupt service | Thresholds, scope and rate limits; approval for broad or destructive actions (SEC-11) | 18 |
| T114 | 7 | I | Session store holds sensitive content | Features and hashes only; TTL; encryption (SEC-08) | 18 |
| T115 | 1 | T | Behavioral baseline poisoned by slow drift | Frozen windows; reviewed updates | 18 |
| T116 | build | T | Browser extension supply-chain compromise | MV3, minimal permissions, no remote code, signed reproducible builds | 19 |
| T117 | 1 | I | TLS interception misused or over-broad | Catalog AI domains only, short cert TTL, CA key in KMS, privacy notice | 19 |
| T118 | 1 | T | User removes local coding-agent hook | Posture detection, MDM enforcement, network guard as second layer | 19 |
| T119 | 7 | I | Employee privacy exposure from workforce monitoring | Metadata only by default; content logging off | 19 |
| T120 | 7 | T | Audit log tampered | Hash chain, signed checkpoints, WORM storage, optional Rekor anchor | 20 |
| T121 | 7 | R | Reports overstate compliance | No 'compliant' status; explicit gaps; disclaimer | 20 |
| T122 | 3 | I | Token vault compromise reveals PII mapping | Per-tenant HKDF keys, KMS envelope, TTL, crypto-shred | 21 |
| T123 | 1 | I | Pseudonymization tokens leak equality patterns | Keyed HMAC; optional per-session salt | 21 |
| T124 | 1 | T | Residency bypass through failover route | Failover routes checked by the same Rego; fail closed | 21 |
| T125 | 6 | E | Hub compromise pushes policy to the fleet | Signed bundles verified on each spoke; pinned signers; hub read-only by default | 22 |
| T126 | 7 | I | Cross-tenant exposure in fleet or console | Tenant from identity only; isolation e2e | 22 |
| T127 | 6 | E | Privilege escalation through the console | Rego authZ; approvals for policy changes; optional two-person rule | 22 |

## Residual risks and open items

- Obfuscated injection: mitigated by the normalization pre-pass (ADR-0010).
  Leetspeak recall rose from 0.47 to 0.81 (ML) and from 0.17 to 0.83
  (Coraza); base64, zero-width and homoglyph recall is now 0.97–1.0.
  Translation and multi-turn splitting remain open.
- Approvals are stored per guard replica (in memory).
- Streamed responses are inspected after reassembly (no partial streaming).
- Detector model quality (owned by plugin projects; measured by red teaming).
- Host/kernel compromise (Falco gives detection signals only).
