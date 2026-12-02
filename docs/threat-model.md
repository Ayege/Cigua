# Threat model

Status: **updated after Phases 1–8 (2026-12-01)**. Method: STRIDE per trust
boundary. Each mitigation names where it is implemented and how it is tested.

## What Cigua protects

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
7. Cigua ↔ SIEM / bus (findings leave the platform)

## Threats and mitigations

| ID | Boundary | STRIDE | Threat | Mitigation (where) | Verified by |
|---|---|---|---|---|---|
| T1 | 1 | T | Prompt injection / jailbreak evading detectors | Multiple detectors; opt-in translation pass (ADR-0032); windowed scanning of long inputs; multilingual model; role-aware inspection (`adapters/inbound/guard`); red-team regression from blocked prompts (`--retain-blocked-prompts`) | phase4/6 e2e; normalization pre-pass (ADR-0010), Bench mutation scores; **residual: translation / multi-turn splitting** |
| T2 | 1, 4 | E | Indirect injection / goal hijack via tool results | TOOL_RESULT inspection for chat, Responses, Anthropic, MCP; CG-PI-003 + CG-AG-001; AgentPolicy; tool calls/results fail closed | phase5 e2e (hijack in MCP result blocked) |
| T3 | 2 | I | Malicious plugin exfiltrates content | Tier C bar, digest pinning (maturity gate), sandboxed scanners (`--network none --read-only --cap-drop ALL`), NetworkPolicy: detectors get no egress (Helm), content only via gRPC | maturity-gate tests; chart |
| T4 | 2 | D | Slow/crashing detector stalls traffic | Per-detector deadlines; failure modes per direction; detectors may start late (background Describe); Envoy `failOpen: false` | core tests; pluginrt test; phase4 (fail-closed 500 observed) |
| T5 | 3 | T | Policy bundle tampered or weakened | Bundle embedded in signed binaries; Rego unit tests in CI; operator renders CRDs; invalid reloads rejected (last good config kept) | opa tests; reload race test |
| T6 | 5 | S | Unsigned or re-signed model admitted | Kyverno ImageValidatingPolicy generated from ScanPolicy; cosign/OMS verification; `cigua admit` | phase3 kind e2e (unsigned/unscanned denied) |
| T7 | 5 | T | Pickle payload in model file | Pickle opcode scanner (never loads), ModelScan/picklescan wrappers, Falco runtime rules | unit tests; phase2 e2e; falco -V |
| T8 | 6 | E | Operator RBAC abused | RBAC generated from markers (least privilege per reconciler), generated policies owned by CRs | chart |
| T9 | 1 | S | Agent impersonation | SPIFFE identities (SPIRE), mTLS/XFCC; **`--identity-header` only when the gateway overwrites it** (Envoy Gateway JWT `claimToHeaders`) | extproc tests; documented |
| T10 | 7 | I | Findings leak the content they describe | Evidence excerpts truncated; sensitive-data evidence never echoed | core test `TestSensitiveEvidenceIsNeverEchoed` |
| T11 | all | R | No record of who allowed what | Every verdict carries request id, profile and Rego decision id; approvals record approver; trust lifecycle history | approvals/trust tests |
| T12 | build | T | Supply-chain attack on Cigua | Maturity gate, SHA-pinned actions, Dependabot, gosec, cosign keyless signing + SLSA provenance + SBOMs on release, Scorecard | CI |
| T13 | 1 | D | Token flooding / runaway agents | Per-route token budgets (guard), request rate limits (Envoy Gateway) | guard test |
| T14 | 1 | T | Detector false positives cause denial of service to legitimate users | Thresholds per profile; role-aware inspection; documented known FPs (ADR-0006); flag actions for noisy detections | phase4 e2e |
| T15 | 1 | E | Self-approval or approval replay of risky tool calls | Approvals single-use, exact-arguments hash, expiry, agent cannot approve itself; only approver keys (`CIGUA_APPROVER_KEYS`) decide, and the approver recorded is the key's name, not a caller-written header | approvals test; `TestOnlyApproverKeysDecideApprovals` |
| T16 | 5 | S | Offline key-only attestations are not admitted by Kyverno 1.20 | Use keyless signing (Rekor) or a self-hosted Rekor (ADR-0005) | phase3 notes |
| T17 | build | T | Detector plugin upgrade silently degrades detection or over-blocks | Cigua Bench scorecards and Rego regression gate in CI (ADR-0009) | `make bench-gate`, bench Rego tests |
| T19 | 1 | E | Pickle payload uses a callable outside the denylist (e.g. under a safe-listed package) | Denylist checked before safe prefixes; code-executing stdlib modules denied; unknown imports reported; scanner corpus with published bypasses | scanner Bench suite, pickle tests |
| T20 | 1 | T | A known-vulnerable or malicious AI package or MCP server runs in an agent or assistant | OSV threat-intel cache matched against MCP launch commands and AI dependency manifests (CG-POS-012/013); daily sync; opt-in PR gate (ADR-0011) | `TestIntelExitCriterion`, intel core and Rego tests |
| T21 | build | T | Poisoned or unavailable advisory feed hides or invents findings | Records fetched over HTTPS from OSV (OpenSSF); size-capped responses; atomic cache writes; a sync failure leaves the previous cache in place; severities come from GHSA, malicious only from `MAL-*` ids | intel adapter tests |
| T18 | build | I | Benchmark datasets or scorecards leak attack payloads or personal data | Scorecards hold sample ids only; public datasets imported locally from pinned revisions, not committed; seed suite is synthetic | bench store tests; ADR-0009 |
| T100 | 1 | T | Compressed (`Content-Encoding`) body hides a payload from detectors while the upstream decompresses it | Envoy `decompressor` (gzip, brotli) before ext_proc; guard decodes gzip/deflate with size, ratio and stacking limits; any undecodable body blocked (415/413/400); `Accept-Encoding` stripped upstream; redacted bodies forwarded identity-encoded | `TestCompressedInjectionIsInspected`, `TestCompressedResponseIsInspected`, `TestDecodeLimits`, `FuzzDecode`, proxy and Scan API tests; phase4 e2e (gzip injection blocked, zstd refused, gzip response redacted) |
| T101 | 1 | I | Data exfiltration through a rendered markdown image or link URL (injected instructions make the model emit it) | Built-in `CG-EXF-001` detector on responses; images fire, links reported; allowlist from the profile only (Scan API drops caller values); URL never echoed in evidence | `TestDetectExfil`, `TestScanAPIRenderAllowlistComesFromProfile`, `FuzzDetectExfil`; phase4 e2e |
| T128 | 1 | E | Model suggests installing a known-malicious or typosquatted package (in a reply or a shell tool call) | Built-in `CG-CODE-002` (OpenSSF `MAL-*` records from the local intel cache) and `CG-CODE-003` (one edit from an AI watchlist name); no registry lookups on the request path; a broken cache keeps the last good index | `TestPackageGuard`, `TestParseInstalls`; phase4 e2e (typosquat blocked) |
| T145 | 7 | S | Console accessed without authentication or with a forged identity | Local: loopback only and a one-time token swapped for an HttpOnly, Secure, SameSite=Strict cookie; cluster: only a gateway-overwritten identity header; the chart refuses to render without one (ADR-0025) | `TestLocalTokenFlowAndPages`, `TestDecideNeedsCSRFOriginAndApprover`, chart render |
| T146 | 7 | T | Cross-site request makes an approver approve a tool call | Per-user HMAC CSRF token on every POST, Origin check, SameSite=Strict cookie, approver-group check, single-use exact-argument approvals (T15) | `TestDecideNeedsCSRFOriginAndApprover` |
| T147 | 7 | I | Injected markup in CRD or finding content runs in the console (stored XSS) or the token redirect leaks to another site | `html/template` escaping, CSP `default-src 'none'` with no inline script, redirect only to known pages | XSS escaping test, redirect test, gosec G710 |
| T148 | 1 | I | Windowed streaming releases text before a detection that only a later window or the whole reply shows | Opt-in per profile, buffered by default; complete events only; hold-back window (an attack shorter than a window is never partly released); 512-byte look-back; tool calls and redactions held until the end; final whole-reply pass ends the stream with an error event and records the verdict (ADR-0031) | `TestStreamWindowedHoldBack`, `TestStreamWindowedBlocksMidStream`, `TestStreamWindowedHoldsToolCalls`, `TestLocalGuardWindowedStream`, `hack/e2e/streaming.sh`; **residual: released text is not recalled** |
| T149 | 1 | T | A mistranslation in the opt-in translation pass hides a non-English injection from the classifiers | Opt-in (`CIGUA_TRANSLATE=1`); translation replaces the original only for single-language, non-English text up to one window, with no English sentence; DLP, toxicity and topics still see the original; measured on the multilingual, deepset-pi and seed suites with no recall loss (ADR-0032) | `bench/datasets/multilingual-pi.yaml`; **residual: deepset-pi-114 is lost after translation** |
| T129 | 1 | T | Padding a body past a detector's message limit or deadline disables detection under a fail-open failure mode | Content over 64 KiB is inspected in overlapping windows (`core/app/window.go`); a detector failure on such content blocks it whatever the failure mode (`runtime.rego` `oversize_failure`); normalization has no size cut-off (ADR-0015) | `TestWindowedDetectionFindsPayloadAnywhere`, `TestOversizedContentFailsClosedWhenADetectorFails`, Rego `test_oversize_failure_blocks_even_when_open` |
| T130 | 1 | T | Payload in a field, role, block type or API the guard does not parse; or a body the guard and the upstream read differently (JSON escapes on an unknown path, duplicate keys, batch arrays, escaped `jsonrpc` key, trailing bytes) | Inspect by default: every string of the decoded document is inspected; unknown JSON APIs inspected whole; protocol detected from the decoded document; malformed or duplicate-key JSON refused (400/502) (ADR-0015, `adapters/inbound/guard/protocol.go`) | `TestRequestBypasses`, `TestResponseBypasses`, `FuzzCanary` (a marker in any string reaches a detector or the body is refused) |
| T131 | 1, 4 | E | Tool call or tool result hidden in a stream: SSE or NDJSON tool-call deltas, legacy `function_call`, provider-specific call shapes, MCP results over streamable HTTP, MCP result fields other than `content[].text` | Streams reassembled per call and per JSON path; calls found by shape for OpenAI, Anthropic, Open Responses, Gemini, Bedrock and Ollama; JSON-RPC messages inside a stream inspected as MCP; whole MCP result inspected as TOOL_RESULT | `TestResponseBypasses`, `TestStreamedToolCallArgumentsAreReassembled`, `TestResponseToolCallsAreAuthorized` (ext_proc) |
| T132 | 1 | S, E | Scan API reachable without credentials; caller names any agent identity; tool calls from an identity no policy covers | API locked without keys unless on loopback; keys can be bound to agent identities; `-require-agent-policy` on by default once a policy exists; denials reported as `CG-AG-002/004/005` (ADR-0015) | `TestLockedAPIRefusesCallsButAnswersHealth`, `TestKeyBoundToAgents`, `TestRequireAgentPolicyBlocksUnknownIdentity`, `TestToolCallDenialIsAFinding` |
| T133 | 5 | T | Malicious model or agent file evades the scanners by its name, container or wrapping (renamed pickle, gzip, tar or zip member, safe-listed package prefix, config under an unknown filename, hidden Unicode or base64 instructions) | Scanners select by content and structure, unwrap compression and archives, use an exact safe list with unknown imports at high severity, and decode hidden text before matching (`plugins/pickle-scanner`, `plugins/agent-config-scanner`) | `plugins/pickle-scanner/test_scanner.py`, `rules_test.go` evasion cases; Bench scanner gate |
| T102 | 2 | E | Hostile file exploits an extractor (XXE, decoder CVE) | Extractors parse hostile bytes only in child processes with a timeout and memory/CPU limits; Tika bound to localhost with only `rmeta`/`version`, OCR and external parsers excluded; OOXML parts that declare a DTD refused; images non-root, read-only, all capabilities dropped, pinned by digest or checksum (`plugins/*-extractor`); residual: no-egress not yet checked on kind; no egress for extractor pods (`cigua-plugins` NetworkPolicy), verified on kind by `phase15-multimodal.sh` with `P15_CLUSTER=1`; licenses of bundled native libraries recorded in the ADR-0014 amendment | hostile-input tests in each extractor plugin; `cigua plugin verify --kind extractor` robustness checks |
| T104 | 1 | D | Resource exhaustion via file bombs, huge images or audio | Budgets per part (bytes before any plugin sees them, pages, frames, seconds, text) from `SecurityProfile.spec.multimodal`; at most 32 parts per message; frames and pages over 40 MP and archives over 256 MiB or 5,000 members refused; audio length checked before decoding; over budget the part is unresolved (flag, or block in tool results) | `TestUnresolvedParts`, `TestTooManyParts`, `test_hostile_office_files_fail_cleanly[zip-bomb]`, `test_budget_is_checked_before_decoding` |
| T110 | 3 | E, I | Compromise of the credential broker exposes every upstream credential | Separate Deployment and service account with no detectors; mTLS with a SPIFFE caller allowlist (guard only); NetworkPolicy; Role limited to named Secrets; TTL of 15 minutes or less, audience-bound, per-agent rate limit; every issuance and denial audited before the credential is returned; values never logged; AWS credentials are used only inside the guard to sign the forwarded request, never sent to the agent | broker tests; `TestAWSCredentialsSignTheForwardedRequest`, `TestSigV4AWSTestSuite`; phase17 e2e (Envoy -> guard -> broker -> Secret; agent pod mounts no secret) |
| T111 | 1 | E | Task-grant escalation or self-grant | Policy grants only from whoever may edit the AgentPolicy (RBAC); runtime grants only from approver keys, never the agent's own identity; ttl from first use, maxCalls, session binding, runtime grants capped at 8 h; `requireGrant` denies calls no grant covers; every grant audited | `TestGrantLedger`, `TestRuntimeGrants`, Rego `test_grant_required_and_missing_blocks` |
| T112 | 6 | D | Kill switch abused against legitimate agents | Only approver keys quarantine or release; an identity cannot quarantine itself; every change audited first and refused when the audit log is unavailable; CRD quarantines lifted only by deleting the resource (RBAC); optional `until` | `TestQuarantineKillSwitch`, `TestQuarantines` |
| T120 | 7 | T | Audit records rewritten or deleted to hide who allowed what | Append-only SHA-256 hash chain; signed checkpoints; S3 Object Lock in compliance mode (no overwrite or delete within retention, conditional writes); every checkpoint anchored in Rekor with an offline-verifiable receipt; per-pod chains; residual: a file-only log can still be truncated after its last checkpoint | `TestWORMOnS3ObjectLockWithAnchors`, `TestS3SignatureIsRequired`, `TestRekorAnchorAndVerify`, `TestRekorRejectsBadProofsAndTimestamps`, phase20 e2e |
| T121 | 7 | R | Reports overstate compliance | Only evidence / gap / not-applicable; gaps named; tier-scoped controls without a register are gaps; disclaimer in every report, OSCAL document and system card; tests reject "compliant" in output (ADR-0021) | `TestNoConformityClaim`, `TestNoConformityVocabulary`, `TestComplianceWithoutRegisterIsAGap`, phase20 e2e |
| T140 | 1, 4 | E | Injected instruction in untrusted content drives a privileged or egress tool call that every detector misses | Information-flow control (ADR-0016): untrusted segments' values kept as hashes per agent session; a privileged or egress call whose name or arguments come from untrusted content needs approval (`strict`: block, `CG-AG-001`), decided in Rego before any detector result; plan conformance (17.6) | `TestFlowControlHoldsWhenDetectionMisses` (real policy, no detectors), `TestProvenanceTracker`, Rego `test_flow_*` |
| T141 | 1 | I | Untrusted data exfiltrated through an egress tool to a destination outside the allowlist | Flow data rule: after untrusted content, egress to a destination outside `flow.egressDestinations` needs approval; containment egress allowlist renders a NetworkPolicy and Tetragon connect policy (17.7) | `TestFlowControlHoldsWhenDetectionMisses`, Rego `test_flow_egress_off_allowlist_after_untrusted`, containment golden tests |
| T142 | all | R | Users trust a protection that is not there (detector below target, unresolved media, detection-only routes) | Verdicts carry `control` and measured recall/FPR; `cigua coverage` shows deterministic / covered / below-target / not-covered per id (external suites decide, stale scorecards count as below target); posture `CG-POS-020`/`CG-POS-021`; `cigua ci --require-coverage` (ADR-0018) | `TestComputeCoverage`, `cmd/cigua` coverage runs |
| T143 | build | T | Abandoned or broken upstream plugin silently degrades protection | Plugin `tier` and `owner` enforced by the maturity gate, at most 2 supported detector plugins per category; a plugin failing 5 calls in a row is degraded (not called, failure mode applies, probed every 30 s) (ADR-0019) | `TestLifecycleProblems`, `TestPluginHealth`, `TestRun` (maturity gate) |
| T134 | 1, 4 | S, E | MCP client passes on a token issued for another resource (token passthrough), or an MCP server is used as a confused deputy | Guard as OAuth 2.1 enforcement point: bearer JWT on the request headers, issuer keys from inline JWKS, audience bound to the MCP server (RFC 8707), scopes, RFC 9728 metadata, `none`/HMAC refused, client token stripped before the server; misuse reported as `CG-AG-008` | `TestMCPTokenVerification`, `TestPassedThroughTokenIsReported`, `TestMCPAuthorizationAtHeaders` |
| T150 | 7 | I | The findings store becomes a store of sensitive content | Evidence redacted at the source (SEC-09); decisions hold no content and only a sha256 digest of tool arguments; 30-day retention; privacy delete by query (ADR-0028/0029) | `TestActivityTimeline` (argument values never stored or returned), `TestReopenGetDeleteRetention`, query e2e |
| T151 | 7 | I | Query API used to map defenses (which ids are below target, which agents are watched) | Separate read-only query keys (`CIGUA_QUERY_KEYS`); approver keys may search; application keys, which agents hold, cannot; search locked without keys beyond loopback; store NetworkPolicy | `TestQueryKeyScopes`, query e2e |
| T153 | 7 | D | Query parser or broad queries exhaust the store | Fuzzed parser; bounds of 32 terms, 4096 characters, 64 values per filter, limit 1000, 1M records read per query (`ErrTooBroad`); indexed filters answered from postings | `FuzzQuery`, `TestParseErrorsAndOptions`, `TestScaleOneMillion` |
| T157 | 7 | E | A compromised worker (it parses scanner output and fetches artifacts) is used to reach the guard, the store, the broker or arbitrary hosts | Worker NetworkPolicy: ingress only on 8080 from the namespace and the event broker; egress only DNS, HTTPS, the namespace and the configured sink; non-root, read-only root filesystem, all capabilities dropped | `helm template` renders the `cigua-worker` NetworkPolicy (CI chart step); residual: HTTPS egress is open to any host, because registry mirrors and artifact sources vary; restrict with an egress gateway |

## Planned threats (expansion phases, ADR-0012)

Rows become live (moved to the table above with their verifying test) when the phase ships. Live so far: T100, T101, T102, T104, T110–T112, T120, T121, T140–T143 (Phase 10 additions). Numbered from T100 so they never collide with live rows.

| ID | Boundary | STRIDE | Threat | Planned mitigation | Phase |
|---|---|---|---|---|---|
| T103 | 1 | I | SSRF through image or file URLs in content | No fetch by default; single fetcher with IP-range and redirect checks (SEC-05) | 15 |
| T105 | 1 | T | Adversarial image evades OCR | OCR + VLM ensemble in Rego; residual | 15 |
| T106 | 1 | I | Cross-tenant leak through RAG retrieval | Permission-aware retrieval; chunks without `source_id` dropped; tenant from identity | 16 |
| T107 | 4 | T | RAG corpus poisoning | Ingestion scanning, near-duplicate and similarity signals, quarantine | 16 |
| T108 | 7 | I | Cigua leaks canary values | Canaries stored only as hashes (SEC-09) | 16 |
| T109 | 1 | T | Injection split across chunks | Whole-document scan before chunking | 16 |
| T113 | 1 | D | Attacker triggers response playbooks to disrupt service | Thresholds, scope and rate limits; approval for broad or destructive actions (SEC-11) | 18 |
| T114 | 7 | I | Session store holds sensitive content | Features and hashes only; TTL; encryption (SEC-08) | 18 |
| T115 | 1 | T | Behavioral baseline poisoned by slow drift | Frozen windows; reviewed updates | 18 |
| T116 | build | T | Browser extension supply-chain compromise | MV3, minimal permissions, no remote code, signed reproducible builds | 19 |
| T117 | 1 | I | TLS interception misused or over-broad | Catalog AI domains only, short cert TTL, CA key in KMS, privacy notice | 19 |
| T118 | 1 | T | User removes local coding-agent hook | Posture detection, MDM enforcement, network guard as second layer | 19 |
| T119 | 7 | I | Employee privacy exposure from workforce monitoring | Metadata only by default; content logging off | 19 |
| T122 | 3 | I | Token vault compromise reveals PII mapping | Per-tenant HKDF keys, KMS envelope, TTL, crypto-shred | 21 |
| T123 | 1 | I | Pseudonymization tokens leak equality patterns | Keyed HMAC; optional per-session salt | 21 |
| T124 | 1 | T | Residency bypass through failover route | Failover routes checked by the same Rego; fail closed | 21 |
| T125 | 6 | E | Hub compromise pushes policy to the fleet | Signed bundles verified on each spoke; pinned signers; hub read-only by default | 22 |
| T126 | 7 | I | Cross-tenant exposure in fleet or console | Tenant from identity only; isolation e2e | 22 |
| T127 | 6 | E | Privilege escalation through the console | Rego authZ; approvals for policy changes; optional two-person rule | 22 |
| T144 | build | T | Cigua fine-tuned model poisoned through training data or field labels | Openly licensed data with data cards, reproducible CI training, signed modelcars, Bench gate, labels never weaken BLOCK without review (ADR-0017) | cigua-models |

## Residual risks and open items

- Obfuscated injection: mitigated by the normalization pre-pass (ADR-0010).
  Leetspeak recall rose from 0.47 to 0.81 (ML) and from 0.17 to 0.83
  (Coraza); base64, zero-width and homoglyph recall is now 0.97–1.0.
  ROT13 and reversed text are decoded when the text reads as encoded
  (ADR-0010 amendment). Non-English prompts: opt-in translation pass
  (ADR-0032, T149). Multi-turn splitting remains open.
- Streamed responses are buffered by default. Windowed streaming (ADR-0031, T148) is opt-in, and text it has released cannot be recalled.
- Detector model quality: measured and published per release (ADR-0017); gaps shown in verdicts and coverage reports (ADR-0018); deterministic flow control limits the damage of misses (ADR-0016).
- Host/kernel compromise (Falco gives detection signals only).
