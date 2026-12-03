# Threat model

Status: **refreshed for v1.0 hardening (Phase 14, 2026-12-03)**; first written
after Phases 1–8 (2026-12-01). Method: STRIDE per trust boundary. Each mitigation names where it is implemented and how it is tested.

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
| T15 | 1 | E | Self-approval or approval replay of risky tool calls | Approvals single-use, exact-arguments hash, expiry, agent cannot approve itself; only approver keys (`CIGUA_APPROVER_KEYS`) decide, and the approver recorded is the key's name, not a caller-written header | approvals test; `TestApprovalTransitions`, `TestApprovalExpiry`; `TestOnlyApproverKeysDecideApprovals` |
| T16 | 5 | S | Offline key-only attestations are not admitted by Kyverno 1.20 | Use keyless signing (Rekor) or a self-hosted Rekor (ADR-0005) | phase3 notes |
| T17 | build | T | Detector plugin upgrade silently degrades detection or over-blocks | Cigua Bench scorecards and Rego regression gate in CI (ADR-0009) | `make bench-gate`, bench Rego tests |
| T19 | 1 | E | Pickle payload uses a callable outside the denylist (e.g. under a safe-listed package) | Denylist checked before safe prefixes; code-executing stdlib modules denied; unknown imports reported; scanner corpus with published bypasses | scanner Bench suite, pickle tests |
| T20 | 1 | T | A known-vulnerable or malicious AI package or MCP server runs in an agent or assistant | OSV threat-intel cache matched against MCP launch commands and AI dependency manifests (CG-POS-012/013); daily sync; opt-in PR gate (ADR-0011) | `TestIntelExitCriterion`, intel core and Rego tests |
| T21 | build | T | Poisoned or unavailable advisory feed hides or invents findings | Records fetched over HTTPS from OSV (OpenSSF); size-capped responses; atomic cache writes; a sync failure leaves the previous cache in place; severities come from GHSA, malicious only from `MAL-*` ids | intel adapter tests |
| T18 | build | I | Benchmark datasets or scorecards leak attack payloads or personal data | Scorecards hold sample ids only; public datasets imported locally from pinned revisions, not committed; seed suite is synthetic | bench store tests; ADR-0009 |
| T100 | 1 | T | Compressed (`Content-Encoding`) body hides a payload from detectors while the upstream decompresses it | Envoy `decompressor` (gzip, brotli) before ext_proc; guard decodes gzip/deflate with size, ratio and stacking limits; any undecodable body blocked (415/413/400); `Accept-Encoding` stripped upstream; redacted bodies forwarded identity-encoded | `TestCompressedInjectionIsInspected`, `TestCompressedResponseIsInspected`, `TestDecodeLimits`, `FuzzDecode`, proxy and Scan API tests; phase4 e2e (gzip injection blocked, zstd refused, gzip response redacted) |
| T101 | 1 | I | Data exfiltration through a rendered markdown image or link URL (injected instructions make the model emit it) | Built-in `CG-EXF-001` detector on responses; images fire, links reported; allowlist from the profile only (Scan API drops caller values); URL never echoed in evidence | `TestDetectExfil`, `TestScanAPIRenderAllowlistComesFromProfile`, `FuzzDetectExfil`; phase4 e2e |
| T128 | 1 | E | Model suggests installing a known-malicious or typosquatted package (in a reply or a shell tool call) | Built-in `CG-CODE-002` (OpenSSF `MAL-*` records from the local intel cache) and `CG-CODE-003` (one edit from an AI watchlist name); no registry lookups on the request path; a broken cache keeps the last good index | `TestPackageGuard`, `TestParseInstalls`; phase4 e2e (typosquat blocked) |
| T145 | 7 | S | Console accessed without authentication or with a forged identity | Local: loopback only and a one-time token swapped for an HttpOnly, Secure, SameSite=Strict cookie; cluster: only a gateway-overwritten identity header, the chart refuses to render without one, and a NetworkPolicy admits only `console.allowFrom` (the gateway) so no pod can forge the header (ADR-0025, ADR-0033) | `TestLocalTokenFlowAndPages`, `TestDecideNeedsCSRFOriginAndApprover`, chart render |
| T146 | 7 | T | Cross-site request makes an approver approve a tool call | Per-user HMAC CSRF token on every POST, Origin check, SameSite=Strict cookie, approver-group check, single-use exact-argument approvals (T15) | `TestDecideNeedsCSRFOriginAndApprover` |
| T147 | 7 | I | Injected markup in CRD, finding, decision, audit or report content runs in the console (stored XSS) or the token redirect leaks to another site | `html/template` escaping on every page, CSP `default-src 'none'` with no inline script or style, redirect only to known pages | every page rendered with hostile content in `TestLocalTokenFlowAndPages` (escaping, no `style=` or `<script`), redirect test, gosec G710 |
| T148 | 1 | I | Windowed streaming releases text before a detection that only a later window or the whole reply shows | Opt-in per profile, buffered by default; complete events only; hold-back window (an attack shorter than a window is never partly released); 512-byte look-back; tool calls and redactions held until the end; final whole-reply pass ends the stream with an error event and records the verdict (ADR-0031) | `TestStreamWindowedHoldBack`, `TestStreamWindowedBlocksMidStream`, `TestStreamWindowedHoldsToolCalls`, `TestLocalGuardWindowedStream`, `hack/e2e/streaming.sh`; **residual: released text is not recalled** |
| T149 | 1 | T | A mistranslation in the opt-in translation pass hides a non-English injection from the classifiers | Opt-in (`CIGUA_TRANSLATE=1`); translation replaces the original only for single-language, non-English text up to one window, with no English sentence; DLP, toxicity and topics still see the original; by default (`CIGUA_TRANSLATE_WHEN=flagged`) only text the original reading flags is translated, so translation can clear a detection but never adds one; measured on the multilingual, deepset-pi and seed suites with no recall loss (ADR-0032) | `bench/datasets/multilingual-pi.yaml`; **residual: deepset-pi-114 is lost after translation** |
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
| T154 | 7 | S/I | A console API token leaks or is used beyond its read-only JSON | Tokens are read-only, accepted only on `/api/v1/` (coverage, routes, supply chain, threat intel, tool-call counts, plugins, benchmarks, attack library), never on pages, record search or POST; responses carry aggregates, configuration, trust decisions and public advisories, never record content; lists capped at 500; 16+ characters, constant-time compare; supplied from a Secret (`console.apiTokensSecret`) (ADR-0033) | `TestAPITokensReadCoverageOnly`, `TestAPIEndpointsForBackstage` |
| T155 | 7 | S | A crafted link makes the console display false text (for example "approved") | No message is read from the URL; the post-decision message is an HMAC-signed, per-user, HttpOnly cookie that lasts 60 seconds (ADR-0033) | `TestDecideNeedsCSRFOriginAndApprover` (crafted `?flash=`, another user's cookie) |
| T167 | 7 | I/T | A console download leaks sensitive fields, or a CSV runs a formula when opened (asset, tool or advisory text from the cluster) | Downloads use the pages' sign-in (API tokens refused) and the page builders' filtered rows, capped at 10,000; tool-call arguments, probe prompts and credentials are never in a table; CSV cells starting with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` (console and Backstage export); download links keep only known filter parameters | `TestDownloadsAreSafe`, `TestTableDownloadsMatchTheFilteredPage` |
| T156 | 7 | I | Anyone who can open the console reads findings, the decision log, the audit log, alert rules and suppressions | The console's query key is read-only and stays server-side; records hold no content (SEC-09); downloads are capped at 10,000 records; the console reaches the store only through its NetworkPolicy (ADR-0033) | `TestSearchPagesAndExport`; **residual: no per-page authorization; restrict who the gateway admits** |
| T158 | 7 | T | A suppression is used to hide an attack from alerting | Only approver keys create or remove suppressions; the approver comes from the key; reason required; expiry at most 30 days; at least one filter, no time bounds; records with action `block` are never suppressed; each change audited (refused when the audit log is down) and in the decision log; suppressions never change enforcement or search (ADR-0030) | `TestSuppressionsNeverHideBlocks`, `TestSuppressionValidation`, `TestSuppressionRoutes` |
| T159 | 7 | I | Alert channel secrets (Slack and PagerDuty URLs, routing keys) leak, or alerts carry sensitive content | Secrets are named by environment variable and supplied from a Secret, never in the ConfigMap; a named but unset secret stops the store; alerts carry counts, the query and a link, never record content (SEC-09) | `TestLoadAlerts`, `TestAlertChannelsWireFormats` |
| T160 | 7 | D | Alert floods or a slow channel stall evaluation | One firing per rule per cooldown; counts capped at 10,000 records per evaluation; per-channel timeouts and bounded retries; a failing channel does not stop the others | `TestAlertFiresOnceThenAfterCooldown`, `TestAlertRuleValidationAndFailingChannel` |
| T161 | 7 | S/T | The console's global search or record pages are used as an open redirect, or to inject into store queries | Search redirects only to fixed console paths with the text in an escaped query parameter; record ids must match `^[A-Za-z0-9._:-]{1,128}$` before they reach a query; the trust store and intel cache are read only, from paths set by the operator; RBAC on the new kinds (GatewayPolicies, ScanPolicies, CiguaPlugins, SkillTrusts) stays `get` and `list` (ADR-0033 item 11) | `TestSearchTarget`, `TestDetailPagesNotFound` |
| T162 | 1 | T | Poisoning through feedback: an attacker files false reports so that a regression suite, and the models trained around it, learn to pass their attack or to flag benign traffic | A named person other than the reporter reviews every case before it counts (`cigua feedback review`); a rejection needs a reason; accepted cases become tests only, never training rows (`cigua-models` removes every regression suite by exact hash); no step learns from live traffic or from guard verdicts (ADR-0035) | `TestFeedbackLifecycle`; residual: a reviewer who accepts a bad case; the gate shows the effect on every other suite |
| T163 | 1 | I | Personal data or secrets in feedback cases (they hold reproductions of prompts) | Masked before storage (e-mail, phone, card-like numbers, IP, IBAN, private keys, API keys, tokens, labeled passwords); the reviewer sees the masked text and must check it before accepting; the file is mode 0600, written atomically, and ignored by git (ADR-0035) | `TestMaskPersonal`, `TestStoreRoundTrip`, `TestFeedbackMaskingDetector`, `TestFeedbackRoutes`, `hack/e2e/lifecycle.sh`; on the worker API only approver keys receive case content; with a masking endpoint (`--mask-endpoint`, `-feedback-mask-endpoint`) the ml-detectors Presidio pass also masks names and places, and a failing pass refuses the case; residual: without that endpoint names and addresses are not masked |
| T164 | 7 | S/T | Forged `bench_regression` or `shadow_disagreement` events raise false alerts, or real ones are dropped | They reach the store through the same authenticated event path as every decision (in-namespace sink, worker NetworkPolicy); they never change enforcement; the bench CronJob has no service-account token and egresses only to DNS, the namespace and `bench.egressTo` (ADR-0035) | `TestCheckBench`, `TestShadowDetectors`, `helm template` with `bench.enabled` |
| T165 | 3 | D | A slow or broken shadow detector loads the guard | Shadow evaluation runs after the verdict, off the request path, with the profile's detector deadline; errors only increment `cigua_shadow_evaluations_total{outcome="error"}`; the guard waits for running shadows only at shutdown (ADR-0035) | `TestShadowDetectors`, `TestShadowSurvivesRequestCancel`; `TestShadowSampling`; `shadowPercent` limits the share of inspections a shadow sees, and streaming window passes skip shadows; residual: at 100% each shadow doubles the calls to its plugin |
| T114 | 3 | I | The session store holds sensitive content | Features and hashes only: per turn a 16-byte SHA-256 prefix of the text, the highest score, direction and time; no text; in memory, bounded (50,000 sessions, 16 turns each), expiring 30 min after the last turn (ADR-0036) | `TestSessionPartialAndKeyless`, `TestMemoryReturnsACopy`, review of `domain.SessionTurn` |
| T166 | 1 | D | Session signals turned against users: an attacker locks out a victim's session or identity (probing), or floods sessions to evict others' state | The key includes the caller's identity, so forging a session id locks out only the attacker's own identity; probing counts only blocks by other detections, so the lockout lifts after the block window; session ids should be unguessable; eviction only weakens assessment (a fresh session), never blocks; opt-in per profile | `TestSessionProbing`, `TestSessionProbingAcrossSessions`, `TestMemoryExpiryAndEviction`, `hack/e2e/phase18-session.sh` |
| T168 | 3 | I/D | Cloud guardrail adapters send inspected content to AWS, Azure, Google or OpenAI, and an outage or exhausted quota at the provider disables the check | Tier D plugin, separate image, refuses to start until `CIGUA_CLOUD_GUARDRAILS` names its backends and each is configured; egress warning at start; all backends failing returns an error, so the profile's failure mode applies (closed for tool calls); keys read from a mounted Secret (`*_FILE`); results map onto catalog ids, so Bench and coverage show how good they are (ADR-0037) | `TestFromEnvIsOptIn`, `TestServerFanOut`, `cigua plugin verify` |
| T169 | 3 | T/D | A malformed or hostile Bedrock event stream makes the guard forward content it did not read, or exhausts memory | Every frame's lengths and both CRCs are checked; frames over 16 MiB plus headers are refused; any frame that does not check out refuses the whole reply with 502 (SEC-01); exception frames are inspected too, since their text reaches the client (ADR-0037) | `TestEventStreamFailsClosed`, `FuzzEventStream` |
| T170 | 7 | I | Ticketing and chat channels (Jira, GitHub, ServiceNow, Teams, Opsgenie) copy security data to outside systems | Alerts carry counts, the rule, the query, the dedup key and a link, never content (same as ADR-0030); credentials come from a Secret by variable name; the store's NetworkPolicy allows egress only when alert rules are set (ADR-0037) | `TestTicketingChannels`, `TestAlertChannelsWireFormats` |
| T171 | 6 | T/D | A CRD version change or rollback leaves stored objects unreadable, or lets an object written at the old version skip validation | v1beta1 and v1alpha1 have the same schema, so conversion is strategy None and both versions are validated by the same OpenAPI schema; the chart's CRDs are generated, and a test refuses a CRD whose two schemas differ; v1alpha1 stays served until a release documents its removal, so a rollback keeps working (ADR-0038) | `TestChartCRDs`, `TestLoadAcceptsDeprecatedVersion`, `hack/e2e/upgrade.sh` (compat workflow, Kubernetes 1.35–1.37) |
| T172 | 2 | D/E | A slow, failing or crashed detector makes tool calls fail open, or requests pile up behind it until the guard stops answering | Per-detector deadline; the route's failure mode applies to any detector error (closed for tool calls, open for chat); a detector failing five times in a row is degraded and skipped, then probed every 30 s (ADR-0019) | `TestChaosDetectorFailureModesHold` (real gRPC detector: slow, erroring, killed, restarted; 40 concurrent calls bounded), `TestOversizedContentFailsClosedWhenADetectorFails` |
| T173 | all | I | A regulated deployment needs validated cryptography and runs binaries using a non-validated module | `make build-fips` links the Go Cryptographic Module v1.0.0 (CMVP-certified) with `fips140=on`; the suite passes in that mode in CI; residual: strict `fips140=only` is not supported (OSCAL UUIDv5 uses SHA-1, a non-security use; B37) (ADR-0038) | `make build-fips test-fips` (ci.yml `contracts` job) |
| T174 | 7 | T/E | An agent id or record field shaped by an attacker ends up in a command the console shows, and a responder pastes it into a shell (command injection, a hidden flag, or text that reads differently than it runs) | `shellArg`: a value is used only if it is printable ASCII (no control characters, bidirectional overrides or look-alike letters) and does not start with `-`; outside `[A-Za-z0-9._:/@%+=,-]` it is single-quoted with `'` escaped; otherwise the placeholder (`ID`) stays. Commands are text only: the console runs nothing (`TestShellArg`) |
| T157 | 7 | E | A compromised worker (it parses scanner output and fetches artifacts) is used to reach the guard, the store, the broker or arbitrary hosts | Worker NetworkPolicy: ingress only on 8080 from the namespace and the event broker; egress only DNS, HTTPS, the namespace and the configured sink; non-root, read-only root filesystem, all capabilities dropped | `helm template` renders the `cigua-worker` NetworkPolicy (CI chart step); residual: HTTPS egress is open to any host, because registry mirrors and artifact sources vary; restrict with an egress gateway |

## Planned threats (expansion phases, ADR-0012)

Rows become live (moved to the table above with their verifying test) when the phase ships. Live so far: T100, T101, T102, T104, T110–T112, T114, T120, T121, T140–T143 (Phase 10 additions). Numbered from T100 so they never collide with live rows.

| ID | Boundary | STRIDE | Threat | Planned mitigation | Phase |
|---|---|---|---|---|---|
| T103 | 1 | I | SSRF through image or file URLs in content | No fetch by default; single fetcher with IP-range and redirect checks (SEC-05) | 15 |
| T105 | 1 | T | Adversarial image evades OCR | OCR + VLM ensemble in Rego; residual | 15 |
| T106 | 1 | I | Cross-tenant leak through RAG retrieval | Permission-aware retrieval; chunks without `source_id` dropped; tenant from identity | 16 |
| T107 | 4 | T | RAG corpus poisoning | Ingestion scanning, near-duplicate and similarity signals, quarantine | 16 |
| T108 | 7 | I | Cigua leaks canary values | Canaries stored only as hashes (SEC-09) | 16 |
| T109 | 1 | T | Injection split across chunks | Whole-document scan before chunking | 16 |
| T113 | 1 | D | Attacker triggers response playbooks to disrupt service | Thresholds, scope and rate limits; approval for broad or destructive actions (SEC-11) | 18 |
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
- Phase 14 refresh (2026-12-03): no third-party audit yet; OSS-Fuzz,
  Scorecard and CLOMonitor wait for a public repository. Session state is per
  replica (B24): without session affinity a multi-turn attack spread over
  replicas is assessed in parts.

## Hardening from the pre-production review of Phase 11 (2026-12-03)

- add the tool-policy bypass by path (JSON-RPC body on a provider path, on
  /mcp/a2a, or in a batch with a message/ method) and its mitigation: body-
  first format detection plus strict JSON-RPC envelope (refused: extra
  members, case variants, wrong version, tools/call without name, trailing
  data/BOM).
- add role confusion inside tool results and tool-call arguments (nested
  role:system) and its mitigation: trust is never raised below a tool result
  or a role'd object.
- add metric cardinality exhaustion via client-chosen model names; mitigation
  MaxModelLabels = 256, sanitized label, model from path only on provider
  routes. Residual: a client can fill the 256 slots, after which new unpriced
  models are counted as "other" (priced models keep their label).
- streamed replies: (1) claims are per event, so tool-call padding cannot hide
  later text; (2) duplicate keys in any stream event (AWS event stream, chunk
  inner document, SSE, NDJSON) are refused like a JSON reply; (3) chunk
  envelope read by exact key, case variants of "bytes" refused; (4) the event-
  stream decoder is chosen by route and bytes, not Content-Type; a Bedrock
  stream reply that is neither event stream nor JSON is refused; (5) error-
  frame header text is inspected; (6) at most 131072 events per response; (7)
  a windowed stream is bounded by DecodeLimits.MaxBytes.
- add or update the red-team entry: a campaign that cannot reach its target
  (expired key, wrong deployment, throttling) must not produce a passing gate;
  mitigated by errored-probe counting, the Rego gate reasons and the exit-2
  pre-flight checks.
- plan registry flood is mitigated by never evicting live plans, a per-agent
  cap (default 1000) and refusal when full; kill switch re-quarantine is an
  upsert; expiry delete is compare-and-swap so a renewed quarantine is not
  lifted.
- T15 (approvals) can cite TestApprovalsAreLimitedToTheKeysAgents (cross-agent
  listing and deciding) and TestApprovalIsUsedOnceUnderConcurrentCalls (single
  use under concurrency); the approval audit keeps 'audited first, refused
  when the audit log is unavailable' and adds the approval.<decision>.refused
  follow-up record (TestDecideApprovalStatusAndAudit).
- partial backend failure, skipped Model Armor filters, Bedrock partial
  coverage and throttling are now reported as detector failures (failure mode
  applies) rather than clean results. Residual: when a detection is returned,
  an uncovered backend failure in the same call is only logged.
- channel URLs are secrets and are kept out of errors, logs and validation
  messages; redirects are not followed (no alert body or headers to a redirect
  target); plain http is limited to loopback and in-cluster
  webhook/cloudevents receivers.
- the reconciler no longer overwrites or deletes Argo objects it does not
  control, and a foreign Workflow with the campaign's name can no longer set a
  campaign's status.
- record the mitigations for G-1, G-2 and G-4, and the residual risk that if
  the Claude Agent SDK refuses the withheld replacement, the original tool
  output stays in the transcript (the run is stopped).
- installer and CI templates (supply chain: pinned installer hash, signature
  pinned to release.yml at the tag) and SIEM collector (sender authentication
  by shared header, in clear unless receiver TLS is configured; disk queue).
