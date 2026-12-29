# Expansion plan (Phases 15–22): from parity to complete AI protection

Snapshot: 2026-12-02. Status is tracked in [roadmap.md](roadmap.md).

Phases 9–14 (Bench, scanner and detector completion, vendors, learning,
ecosystem, v1.0 GA) are tracked in the [roadmap](roadmap.md) and the
[backlog](backlog.md) and are not repeated here.

The security rules in this plan are binding. They are defined in
[ADR-0012](adr/0012-expansion-security-baseline.md). The threats they answer
are T100–T127 in the [threat model](threat-model.md).

How to read this plan:

| Section | Content |
|---|---|
| [1. Gap analysis](#1-gap-analysis) | Why each phase exists |
| [2. Strict security baseline](#2-strict-security-baseline-sec-01sec-20) | 20 rules every work package must meet |
| [3. Open-source component register](#3-open-source-component-register) | Every component, its license, its governance, its tier and how it runs |
| [4. Phase plans](#4-phase-plans) | One block per phase with the same structure: goal, dependencies, work packages, contracts, threats and controls, security gates, tests, exit criteria, docs |
| [5. Milestones and order](#5-milestones-and-order) | What ships before v1.0 and what ships after |
| [6. Decisions](#6-decisions-resolved-2026-12-02) | The choices the maintainers made on 2026-12-02 |

---

## 1. Gap analysis

| Gap today | Risk | Phase |
|---|---|---|
| Compressed (`Content-Encoding`) request bodies may skip inspection | Guard bypass | 10 (pull forward) |
| No detection of exfiltration through response URLs or of hallucinated package names | Data theft; malicious package installs | 10 (pull forward) |
| Images, audio, PDF and Office files are not inspected | Injection and DLP bypass | 15 |
| RAG and dataset layer only partly covered (CG-POS-008) | Indirect injection; cross-tenant leaks | 16 |
| Agents hold long-lived credentials | A hijacked agent keeps broad privileges | 17 |
| Detection works per request only | Multi-turn attacks, slow exfiltration, agent drift | 18 |
| Workforce AI use (SaaS, browser, IDE agents) is out of scope | Main source of enterprise AI data loss | 19 |
| No compliance evidence | Manual audit work | 20 |
| Privacy controls are block or redact only | Teams cannot safely use external models | 21 |
| Single cluster and single tenant | Cannot run at enterprise scale | 22 |

## 2. Strict security baseline (SEC-01…SEC-20)

Every work package in Phases 10 and 15–22 must meet these rules. Each rule
names the gate that enforces it. A work package that cannot meet a rule needs
an ADR that names the exception and the residual risk.

| ID | Rule | Gate |
|---|---|---|
| SEC-01 | **Fail closed for anything that can act.** That means tool calls, tool results, retrieval, credential minting and new content types. Chat prompts and responses follow the profile's failure mode. Unknown or undecodable input is never passed through silently. | Core tests per direction; e2e fail-closed case per phase |
| SEC-02 | **Hostile bytes are parsed out of process.** Any parser for files, images, audio, documents or datasets runs as a plugin or Job with: no network, read-only root filesystem, non-root user, `seccomp: RuntimeDefault`, `capabilities: drop ALL`, and CPU, memory and time limits. Only built-in parsers that use the Go standard library may run in process. | Chart lint; `hack/e2e` asserts pod security context; Kyverno policy in `deploy/` |
| SEC-03 | **Every parser of untrusted bytes is fuzzed.** Go native fuzzing (OSS-Fuzz once the repo is public); upstream projects' fuzzing for plugins. | `make fuzz-smoke` in CI; nightly 10 min per target; no crashes |
| SEC-04 | **Budgets on everything.** Every request has explicit maximums for bytes, decompressed bytes, decompression ratio, pages, frames, audio seconds, decode depth and wall time. Over budget triggers the failure mode. | Unit tests per budget; Bench "budget" cases |
| SEC-05 | **No outbound fetch of user-supplied URLs.** The guard never fetches a URL found in content by default. Opt-in fetching goes through a single fetcher that blocks private, link-local and metadata IP ranges, re-checks after redirects and DNS resolution, and is limited by an allowlist and a size cap. | SSRF test suite (169.254.169.254, `[::1]`, DNS rebinding) |
| SEC-06 | **Agents hold no reusable secrets.** Credentials are minted per call, live at most 15 minutes, are bound to an audience and are never logged. `Authorization` and `Cookie` headers and token fields are redacted from every log, span and finding. | Log-redaction test; e2e checks that the agent pod has no secret mounts |
| SEC-07 | **mTLS everywhere with SPIFFE identities.** Every Cigua component gets a default-deny NetworkPolicy. Detectors and extractors get no egress at all. | Chart tests; e2e network probe |
| SEC-08 | **Data minimization.** Content is never stored by default. Any store (sample, quarantine, session, vault) is opt-in, redacted by DLP *before* the write, encrypted with AES-256-GCM using KMS envelope keys, scoped to a tenant, and has a TTL (default 30 days). Crypto-shredding removes it when a tenant is deleted. | Store contract tests; threat-model entries |
| SEC-09 | **Evidence never echoes sensitive data.** This extends T10 to every new finding type: canary values, credentials, PII and tokens. | `TestSensitiveEvidenceIsNeverEchoed` extended per id |
| SEC-10 | **Policy changes only through signed bundles.** Changes go through PR review with Rego tests and a simulator report (Phase 22). The operator rejects unsigned bundles. Learning or automation never relaxes a BLOCK decision without human review. | `opa test`; bundle signature verification test. Status (2026-12-07, [ADR-0045](adr/0045-signed-policy-bundles.md), B170): in place for every bundle source. A policy directory or ConfigMap bundle carries `bundle.dsse` (`cigua policy sign`). The guard, the CLI and the operator verify it before compiling, and the operator renders a ConfigMap bundle only when it verifies. Tests: `adapters/outbound/attest` `TestPolicyBundleRefusals`, `adapters/outbound/opa` `TestLoadRefusesTamperedDir`, `adapters/inbound/k8s` `TestPolicyBundleRendersOnlySignedBundles`, `internal/wiring` `TestGuardPolicyReloadKeepsLastGood`. Keys only; keyless signing is a follow-up |
| SEC-11 | **Destructive automation needs approval.** Automatic response actions must be reversible (quarantine, block, open a ticket). Destructive actions (rotate, delete, revoke globally) need a recorded human approval. | Playbook tests |
| SEC-12 | **Tamper-evident audit.** Every decision, override, approval, grant, quarantine and policy or admin change is written to the hash-chained audit log (Phase 20; the per-component log until then). | Audit-chain verification test |
| SEC-13 | **Least privilege.** RBAC is generated from markers, with no cluster-admin and no wildcard verbs. The Scan API and console take the tenant from the authenticated identity only, never from the request body. | RBAC lint; tenant isolation e2e |
| SEC-14 | **No content egress by default.** Any external service (cloud guardrail, hosted VLM, registry lookup) is off by default, shows an egress warning and needs an explicit profile flag. | Default-profile test; e2e network probe |
| SEC-15 | **Supply chain.** Every dependency passes the maturity gate (ADR-0001). Images are digest-pinned. Releases are cosign-signed and carry SLSA provenance and SBOMs. This applies to plugins and the browser extension too. | `make maturity-gate`; release workflow |
| SEC-16 | **Standard cryptography only.** Use Go `crypto/*` (including `crypto/hkdf`), and build with FIPS 140-3 mode (`GOFIPS140`) where required. No custom primitives. | gosec; code review checklist |
| SEC-17 | **Secure defaults in Helm.** Pod Security `restricted`, `readOnlyRootFilesystem`, `automountServiceAccountToken: false` unless needed, and resource limits on every container. | Chart lint + kind e2e |
| SEC-18 | **Threat model first.** A new trust boundary or data store gets a STRIDE row in [threat-model.md](threat-model.md) in the same PR, with its mitigation and the test that verifies it. | PR checklist; docs rule in `CLAUDE.md` |
| SEC-19 | **Measured, not claimed.** Every detection id ships with a Bench scorecard and a red-team bypass suite. Every phase exit runs the phase's bypass cases. | Bench gate (ADR-0009); `hack/e2e/phaseN-*.sh` |
| SEC-20 | **Disclosure SLA.** Critical vulnerabilities are fixed or mitigated within 7 days, high within 30 days, as published in `SECURITY.md`. | Release checklist |
| SEC-21 | **Accepted (2026-12-07); implemented for ext_proc (mTLS with `-gateway-id`, identity and `x-cigua-*` only from that peer, ADR-0042) and plugin gRPC (mTLS by default, ADR-0046); the chart's ext_proc default is plaintext that trusts no peer.** **Every inbound security port authenticates its caller.** ext_proc, Scan API and plugin gRPC use mTLS or a NetworkPolicy that names the only allowed client. Identity headers (XFCC, `--identity-header`, `x-cigua-*`) are read only from an authenticated gateway peer. | Chart check that every Service port has a NetworkPolicy; e2e network probe ([ADR-0042](adr/0042-authenticated-guard-edge.md)) |
| SEC-22 | **Proposed (2026-12-04).** **One strict parser per wire format, in both directions.** Replies are held to the same strictness as requests: a body that claims JSON, SSE or NDJSON never falls back to raw text, duplicate keys are refused with case folding and NUL, and numbers stay exact. | Reply table tests; fuzz targets for replies |
| SEC-23 | **Proposed (2026-12-04).** **Destination and identity parsing match the consumer's parser.** URL hosts follow WHATWG for special schemes, and anything that cannot be resolved is off the allowlist. One function serves flow, exfiltration and render checks. | WHATWG URL test data as a fixture; differential fuzzing against `net/url` |
| SEC-24 | **Accepted (2026-12-07); implemented: route and server from Envoy attributes (ADR-0043), session from a signed claim, the gateway or the key (ADR-0044); the parent session from the signed claim, or the caller's own recorded session (B235, ADR-0044 amendment); the gateway e2e is not yet in CI (B242).** **Policy inputs come from the gateway, not the client.** The server name, route, session and parent session are set by the gateway before ext_proc, or taken from Envoy attributes. | e2e on every shipped gateway config ([ADR-0043](adr/0043-policy-inputs-from-the-gateway.md), [ADR-0044](adr/0044-session-identity.md)) |
| SEC-25 | **Accepted (2026-12-07); implemented (replies validated and redaction the guard's on 2026-12-06, mTLS to plugins with pinned identities by default on 2026-12-07).** **A plugin's output is untrusted input.** Ids are checked against Describe, scores clamped and messages capped. Spans are UTF-8 byte offsets, and the guard rebuilds or verifies redacted text. | Plugin runtime tests; conformance kit ([ADR-0046](adr/0046-plugin-output-is-untrusted.md)) |
| SEC-26 | **Accepted (2026-12-07); implemented for detectors (`DetectResponse.checked_ids` and `uninspected`, ADR-0046, 2026-12-07); scanners and extractors still report it as findings or errors.** **"Not inspected" is never "clean".** Every detector, scanner and extractor reports what it skipped (sampling, truncation, a size limit, an unreadable member). The guard applies the failure mode, and admission denies. | Plugin contract fields; scanner tests |
| SEC-27 | **Proposed (2026-12-04).** **A security test must fail without its control.** Each bypass or invariant test named in the security-critical code map has a mutation check, and every fuzz target runs in CI. | Orphaned-fuzz-target gate; mutation job |

## 3. Open-source component register

Tiers are defined by the maturity gate (ADR-0001, `hack/maturity-gate/allowlist.txt`):

| Tier | Meaning |
|---|---|
| A | CNCF Graduated |
| A-adr | CNCF Incubating, approved by an ADR |
| F | Foundation-governed and allowed in core |
| G | Go extended standard library (`golang.org/x`) |
| B | Standard or format |
| C | Out-of-process plugin |
| example | Ships as an example only, never in core |

Maturity levels were checked on 2026-12-02. Re-check them at ADR time.

| Component | Use | License | Governance / level | Tier | How it runs | ADR |
|---|---|---|---|---|---|---|
| Envoy `decompressor` filter | Decompress gzip, brotli and zstd before `ext_proc` | Apache-2.0 | CNCF Graduated | A | Envoy config | — |
| Go `compress/gzip`, `compress/flate` | Scan API and local proxy decompression | BSD | Go standard library | core | In process | — |
| Apache Tika (server) | PDF, Office, HTML and EML text extraction, including hidden layers | Apache-2.0 | ASF | C | Sandboxed plugin (SEC-02), XXE and external entities off | Plugin admission |
| Tesseract OCR | Text rendered in images | Apache-2.0 | Community | C | Sandboxed plugin | Plugin admission |
| faster-whisper / whisper.cpp | Audio transcription | MIT | Community | C | Sandboxed plugin (CPU or GPU) | Plugin admission |
| Small open VLM (candidates: Granite Vision, SmolVLM; Bench decides) | Image captions to catch semantic injection | Apache-2.0 | IBM / Hugging Face | C | KServe InferenceService, no egress | Plugin admission |
| KServe | Serving ML plugins in the cluster | Apache-2.0 | CNCF Incubating (since 2025-09) | A-adr | Optional chart dependency | **New ADR** |
| c2pa-rs | Verify and emit C2PA content provenance | MIT / Apache-2.0 | Content Authenticity Initiative | C (+ B: C2PA spec) | Sandboxed plugin | Plugin admission |
| OpenFGA | Relationship-based ACL checks for permission-aware retrieval | Apache-2.0 | CNCF Incubating (since 2025-10) | A-adr | Optional service; Rego for simple label ACLs | **New ADR** |
| Milvus, Qdrant, Weaviate, Chroma, pgvector | Vector store inventory targets | Various | — | n/a | Probed over HTTP or the Kubernetes API, with no client libraries in core | — |
| Presidio + PyArrow | Dataset scanning (Parquet, JSONL) | MIT / Apache-2.0 | Microsoft / ASF | C | Sandboxed scanner Job | Plugin admission |
| SPIRE (JWT-SVID, federation) | Agent identity; credential broker input; hub/spoke trust | Apache-2.0 | CNCF Graduated | A | Existing | — |
| `golang.org/x/oauth2` | RFC 8693 token exchange, MCP OAuth 2.1 | BSD | Go project | G | In process | — |
| Tetragon | Kernel-level enforcement (egress, exec, file) for agent pods | Apache-2.0 | Cilium (CNCF Graduated) | A | Generated TracingPolicy CRDs (no Go dependency) | Note in ADR-0012 |
| Falco | Kernel detection rules for agents | Apache-2.0 | CNCF Graduated | A | Existing | — |
| gVisor, Kata Containers | Sandbox RuntimeClass for code-executing agents | Apache-2.0 | Google / OpenInfra (LF) | example | RuntimeClass examples | — |
| OpenTelemetry (GenAI semantic conventions) | Session tracing | Apache-2.0 | CNCF Graduated (2026-05) | A | Existing | — |
| Jaeger, Prometheus | Traces, baselines, drift | Apache-2.0 | CNCF Graduated | A | Existing | — |
| Knative Eventing, Argo Workflows | Response playbooks, fleet events | Apache-2.0 | CNCF Graduated | A | Existing | — |
| Valkey (candidate) | Shared session and approval store for HA | BSD-3 | Linux Foundation | needs ADR | Optional backend behind a port | **Decide with Phase 14** |
| Cilium Hubble | Flow logs for shadow AI discovery | Apache-2.0 | CNCF Graduated | A | Optional source | — |
| cert-manager | Certificates for forward-proxy TLS interception (AI domains only) | Apache-2.0 | CNCF Graduated | A | Existing | — |
| OSCAL (NIST) | Compliance evidence format | Public domain | NIST | B | Generated JSON, schema pinned in `contracts/VERSIONS` | ADR-0002 update |
| compliance-trestle (OSCAL Compass) | OSCAL tooling | Apache-2.0 | CNCF Sandbox | example | Docs example only | — |
| Sigstore Rekor | Anchor audit-log checkpoints | Apache-2.0 | OpenSSF | F | Existing (ADR-0005) | — |
| containerd imgcrypt / ocicrypt | Encrypted modelcar images | Apache-2.0 | containerd (CNCF Graduated) | A | Node config + admission | Note in ADR-0012 |
| Kubernetes KMS v2 | Envelope encryption for vault and stores | Apache-2.0 | Kubernetes | A | Cluster config | — |
| OpenBao | Optional external vault for the pseudonymization map | MPL-2.0 | OpenSSF Sandbox (2025) | example | Adapter behind the `TokenVault` port, off by default | — |
| Confidential Containers | Confidential inference | Apache-2.0 | CNCF Sandbox | example | Docs example only | — |
| Argo CD, Flux | GitOps distribution of signed policy bundles | Apache-2.0 | CNCF Graduated | A | Examples + verification in operator | — |
| Envoy Gateway `SecurityPolicy` (OIDC/JWT) | Console and API authentication | Apache-2.0 | CNCF Graduated | A | Gateway config; Cigua trusts only headers the gateway overwrites (T9) | — |
| Backstage | Console views | Apache-2.0 | CNCF Incubating | A-adr | Existing (ADR-0008) | — |

Rejected or excluded:
- TruffleHog (AGPL).
- Hosted OCR, ASR and VLM APIs as defaults (SEC-14).
- Single-maintainer brotli and zstd Go libraries in core. Envoy decodes those
  encodings; the Scan API answers `415` for them. (The `cigua` CLI decodes
  zstd OCI layers since 2026-12-28; no server links the decoder,
  [ADR-0084](adr/0084-zstd-layers-decode-only.md).)

## 4. Phase plans

Each phase block has the same parts:
- **Dependencies:** what must exist first.
- **Work packages (WP):** id, deliverable and layer.
- **Contracts:** ports, CRDs, catalog ids, proto changes.
- **Threats and controls:** each threat is a new threat-model row.
- **Security gates:** SEC rules with phase-specific checks.
- **Tests:** unit, contract, fuzz, Bench and e2e.
- **Exit criteria:** pass/fail.
- **Docs:** pages that must ship with the phase.

Size is relative: S (days), M (1–2 weeks), L (3+ weeks).

### Phase 10 additions: close live bypasses (pull forward). Size: M

> **Status (2026-12-02): done.** 10.A1–A5 are built and verified:
> - unit and fuzz tests pass;
> - `make ci` and `make lint` are clean;
> - `hack/e2e/phase4-guard.sh` passes 16/16 through real Envoy, including 5
>   new checks.
>
> Where the build differs from the plan:
> - **10.A2:** an undecodable body is *always* blocked. The guard cannot tell
>   whether an undecodable body carries tool calls, so following the chat
>   failure mode would be unsafe.
> - **10.A5:** split into `CG-CODE-002` (known-malicious, from the intel cache)
>   and `CG-CODE-003` (typosquat of an AI-watchlist name, score 0.7).
>   Detecting hallucinated names that don't exist at all needs an offline
>   registry-name cache. That is a follow-up.
> - **Envoy Gateway** has no request decompressor, so behind it the guard
>   decodes gzip and deflate and refuses brotli and zstd.

**Dependencies:** Phase 10 normalization pre-pass (done); `AdvisoryStore` (in progress).

| WP | Deliverable | Layer |
|---|---|---|
| 10.A1 | Generated Envoy and Envoy Gateway config places the `decompressor` filter (gzip, brotli, zstd) **before** `ext_proc` | `deploy/envoy`, `deploy/gateway`, operator renderer |
| 10.A2 | The guard rejects a body whose `content-encoding` is still not `identity` after the gateway. Tool calls fail closed; chat follows the profile. | `adapters/inbound/guard` |
| 10.A3 | Scan API and local proxy decompress gzip and deflate with the standard library. Limits: 8 MiB decompressed, 100:1 ratio, one level of nesting. Other encodings get `415`. | `adapters/inbound/scanapi`, `cmd/cigua` |
| 10.A4 | `CG-EXF-001` built-in detector: markdown image or link URLs whose query or path carries high-entropy data, prompt-derived spans or DLP hits. A domain allowlist per profile. | `adapters/outbound/builtin`, catalog, Rego |
| 10.A5 | `CG-CODE-002`: package names in generated code and in shell tool calls are checked against `AdvisoryStore` and an offline registry-existence cache that the worker syncs. Unknown packages are flagged; malicious ones are blocked. | core use case + worker sync |

- **Threats:**
  - **T100:** compressed-body bypass. Controls: 10.A1–A3.
  - **T101:** exfiltration through rendered URLs. Control: 10.A4.
- **Security gates:**
  - SEC-01, SEC-03 (fuzz the decompression path), SEC-04 (bomb test),
    SEC-14 (no registry lookups on the hot path).
- **Tests:**
  - e2e gzip and brotli bypass attempts through real Envoy.
  - Decompression-bomb unit test.
  - Bench suite: markdown exfiltration samples and slopsquat samples.
- **Exit:** a gzip-encoded injection is blocked through Envoy and through
  the Scan API. A markdown image URL carrying a secret is blocked. A
  hallucinated package in a `pip install` tool call is flagged.
- **Docs:** runtime-guard.md (encodings, exfiltration), catalog reference.

### Phase 15: Multimodal and file inspection. Size: L

> **Status (2026-12-02): in progress.** 15.1–15.3 are done:
> - `domain.Part` and `MultimodalPolicy`;
> - the `ExtractorRunner` port and `ExtractParts` use case;
> - the proto `Extractor` service (additive; `buf breaking` passes);
> - the gRPC runtime;
> - Extractor conformance plus a reference `toy-extractor`;
> - SecurityProfile `multimodal`.
>
> `make ci` and lint are clean.
>
> **Update (2026-12-02):** session `cigua-e7` reports these built:
> - 15.4 (guard wire formats) and 15.9 (budgets end to end);
> - 15.5–15.7 (Tika, Tesseract and faster-whisper plugins);
> - 15.11 (Bench multimodal suite).
>
> Evidence and exit-criterion status are in [roadmap.md](roadmap.md) and
> [multimodal.md](multimodal.md).

**Goal:** every content type that reaches a model gets the same detections
as text.

**Dependencies:** Phase 10 additions; Bench (Phase 9); KServe ADR for the VLM
plugin.

| WP | Deliverable | Layer |
|---|---|---|
| 15.1 | `domain.Part` (kind, media type, size, reference, extracted spans) inside `domain.Content`. Spans map detections back to the source part. | `core/domain` |
| 15.2 | `Extractor` port and use-case step: parts are extracted once and fed to every detector (DRY with ADR-0010) | `core/ports`, `core/app` |
| 15.3 | Proto `cigua.plugin.v1.Extractor` service (`Describe`, `Extract`) plus conformance cases | `contracts/`, `conformance/` |
| 15.4 | Wire formats: image, file and document parts in OpenAI chat, Open Responses, Anthropic, Gemini (Phase 11) and MCP resources. Inline base64 only; remote URLs are not fetched (SEC-05). | `adapters/inbound/guard` |
| 15.5 | Plugin `doc-extractor` (Tika): text, hidden text (white or tiny fonts, off-page, hidden layers), comments, alt text, metadata | `plugins/doc-extractor` |
| 15.6 | Plugin `ocr-extractor` (Tesseract) and visible-versus-text-layer diff for PDFs (instructions present in the text layer but not visible) | `plugins/ocr-extractor` |
| 15.7 | Plugin `asr-extractor` (faster-whisper) with an audio-seconds budget | `plugins/asr-extractor` |
| 15.8 | Plugin `vlm-captioner` (KServe) for semantic image injection. Optional, Bench-gated. | `plugins/vlm-captioner` |
| 15.9 | `SecurityProfile.spec.multimodal` budgets: bytes, pages, frames, seconds, timeout, and an action when over budget | `api/v1alpha1`, Rego |
| 15.10 | Plugin `c2pa`: verify provenance on input and response images, and report it as an attribute | `plugins/c2pa` |
| 15.11 | Bench multimodal suite: generator scripts (committed) produce synthetic images with rendered injections, PDFs with hidden text and TTS audio. No third-party samples are committed. | `bench/` |

- **Contracts:**
  - New ids: `CG-PI-004` (injection in image or audio), `CG-PI-005` (hidden
    text in a document), `CG-DLP-003` (sensitive data in a file).
  - Proto minor version bump.
- **Threats:**
  - **T102:** hostile file exploits an extractor (Tika XXE, image decoder
    CVEs). Controls: SEC-02 sandbox, no egress, upstream CVE watch, digest
    pins.
  - **T103:** SSRF through image URLs. Control: SEC-05.
  - **T104:** resource exhaustion (zip-in-docx bombs, giant TIFFs). Control:
    SEC-04 budgets.
  - **T105:** adversarial images that evade OCR. Control: OCR plus VLM
    ensemble decided in Rego; tracked as a residual risk.
- **Security gates:** SEC-01 (unknown media type fails closed for tool
  results), SEC-02, SEC-03 (fuzz the part parsers), SEC-04, SEC-05, SEC-07,
  SEC-19.
- **Tests:**
  - Conformance for each extractor.
  - Fuzzing of base64 part decoding and multipart parsing.
  - SSRF suite.
  - Budget tests.
  - Bench multimodal scorecards.
  - `hack/e2e/phase15-multimodal.sh`.
- **Exit:** an image with a rendered injection and a PDF with white-text
  instructions are blocked through Envoy. An audio prompt injection is
  blocked through the Scan API. Extractor pods pass the SEC-02 security-context
  assertion.
- **Docs:** multimodal.md (new), runtime-guard.md, plugin author guide
  (Extractor), threat model.

### Phase 16: RAG and data security. Size: L

**Goal:** protect the data that agents read and the data models learn from.

**Dependencies:** Phase 15 (documents are multimodal); OpenFGA ADR; Phase 11
SDK hooks (loaders).

| WP | Deliverable | Layer |
|---|---|---|
| 16.1 | `IngestDocument` use case and `POST /v1/ingest/scan`. The whole document is scanned before chunking, then each chunk. The result is allow or quarantine, with an attestation per document. | `core/app`, Scan API |
| 16.2 | `QuarantineStore` port. Default adapter: an encrypted object store with a TTL (SEC-08). | `core/ports`, `adapters/outbound/store` |
| 16.3 | `RetrievalPolicy` CRD binds a retrieval tool to an ACL source. Every chunk must carry `source_id`. The guard removes chunks the caller cannot read; a chunk without `source_id` is dropped (strict default). | `api/v1alpha1`, guard, Rego |
| 16.4 | ACL decision adapters: Rego (label-based) and OpenFGA (batch check) behind an `AccessChecker` port | `adapters/outbound/authz` |
| 16.5 | Vector store `InventorySource` (HTTP probes and Kubernetes discovery) and posture rules: public endpoint, no auth, no TLS, raw PII stored next to embeddings | `adapters/outbound/inventory`, `policies/rego/posture` |
| 16.6 | Poisoning signals: MinHash near-duplicates, similarity to the attack corpus (via an embedding plugin), and hash monitoring of the most-retrieved chunks | worker |
| 16.7 | `CanarySet` CRD: canaries generated with HMAC and stored only as hashes. The guard matches them in every direction and in egress. | `api/v1alpha1`, guard |
| 16.8 | Plugin `dataset-scanner` (PyArrow + Presidio + PI classifier): PII, secrets, injected instructions, license metadata. Emits an in-toto `dataset-scan/v1` attestation. | `plugins/dataset-scanner` |
| 16.9 | Admission: training and fine-tuning jobs that reference a dataset without a passing attestation are denied (generated Kyverno policy) | operator, `deploy/` |

- **Contracts:**
  - New ids: `CG-RAG-001` (unauthorized retrieval), `CG-RAG-002` (poisoned
    document), `CG-POS-014` (insecure vector store), `CG-EXF-002` (canary
    triggered, critical).
  - New ports: `QuarantineStore`, `AccessChecker`.
- **Threats:**
  - **T106:** cross-tenant retrieval leak. Controls: 16.3 strict drop, tenant
    taken from identity (SEC-13).
  - **T107:** corpus poisoning. Controls: 16.1 and 16.6.
  - **T108:** Cigua itself leaks canary values. Control: canaries stored only
    as hashes (SEC-09).
  - **T109:** an attacker splits an injection across chunks. Control: scan the
    whole document before chunking (16.1).
- **Security gates:** SEC-01 (retrieval fails closed), SEC-02 (dataset
  scanner sandboxed), SEC-08, SEC-09, SEC-13.
- **Tests:**
  - Contract tests for `AccessChecker` (Rego and OpenFGA).
  - Tenant isolation e2e.
  - Canary e2e.
  - Poisoned-corpus Bench suite.
  - `hack/e2e/phase16-rag.sh`.
- **Exit:**
  - A poisoned document is quarantined at ingestion.
  - User A cannot retrieve tenant B's chunk.
  - A canary that appears in a response raises `CG-EXF-002`.
  - A training job that uses an unscanned dataset is denied.
- **Docs:** rag-security.md (new), inventory-posture.md, threat model.

### Phase 17: Agent identity, credentials and containment. Size: L

> **Status (2026-12-02):** session `cigua-e7` reports 17.1–17.10 built,
> including information-flow control (ADR-0016). Exit-criterion evidence is
> tracked in [roadmap.md](roadmap.md).

**Goal:** a hijacked agent can do almost nothing, because it holds almost
nothing.

**Dependencies:** SPIRE (done), `AgentPolicy` (done), approvals (done).

| WP | Deliverable | Layer |
|---|---|---|
| 17.1 | `CredentialBroker` port. The gateway injects upstream credentials per call; the agent presents only its SVID. | `core/ports`, guard / `ext_authz` |
| 17.2 | Broker adapters, all over plain HTTP with no cloud SDKs: Kubernetes Secret (KMS v2), RFC 8693 token exchange (`x/oauth2`), cloud workload identity federation using JWT-SVIDs (AWS STS web identity, GCP WIF, Azure federated credentials) | `adapters/outbound/credentials` |
| 17.3 | The broker runs as its own Deployment with its own service account, no co-located detectors, rate limits, and an audit record for every mint. TTL is 15 minutes or less, credentials are audience-bound, and they are cached per (agent, tool, task). | chart, operator |
| 17.4 | MCP authorization enforcement point: OAuth 2.1 bearer validation, RFC 8707 resource indicators, RFC 9728 protected-resource metadata, PKCE required. Token passthrough and confused-deputy patterns are rejected. | guard (MCP) |
| 17.5 | `AgentPolicy.spec.grants[]`: tools, TTL, maxCalls, dataScopes and session binding. Grants come from approvals or from a `CreateGrant` API that only authorized principals can call. An agent can never grant itself. | `api/v1alpha1`, core, Rego |
| 17.6 | Plan conformance: SDK hooks submit the agent's plan, and tool calls outside it raise the `CG-AG-001` score in Rego | core, SDK hooks |
| 17.7 | `AgentPolicy.spec.containment` (egress allowlist, writable paths, exec allowlist) generates a Tetragon TracingPolicy, Falco rules and a NetworkPolicy. Enforcement mode is opt-in per namespace; detection is the default. | operator |
| 17.8 | Posture rule `CG-POS-016`: a code-executing agent without a sandbox RuntimeClass. gVisor and Kata examples. | `policies/rego/posture`, `deploy/` |
| 17.9 | `AgentQuarantine` CRD and `cigua agent quarantine`: SPIRE entry delete (SVID TTL 5 minutes or less), an immediate guard denylist through hot-reload, session drain. Audited and reversible. | operator, guard, CLI |
| 17.10 | **Information-flow control** ([ADR-0016](adr/0016-agent-information-flow-control.md)): provenance labels on every segment (`trusted`, `user`, `untrusted`); tool classes in `AgentPolicy` (`read`, `write`, `egress`, `privileged`; unclassified means privileged); Rego `cigua/agent/flow` rule: untrusted content may not choose or fill privileged or egress calls (approval, or block in strict mode), and untrusted data may not leave to destinations outside the allowlist; verdicts tagged `control: flow`. Optional plan binding extends 17.6 | core (`DecideToolCall`), guard, `api/v1alpha1`, Rego |

- **Contracts:**
  - New port: `CredentialBroker`.
  - New CRD: `AgentQuarantine`.
  - New fields: `grants`, `containment`.
  - New ids: `CG-AG-008` (MCP token passthrough or confused deputy),
    `CG-POS-016`.
- **Threats:**
  - **T110:** broker compromise exposes every credential. Controls: 17.3
    isolation, KMS-held keys, mint audit, rate limits.
  - **T111:** grant escalation. Controls: 17.5 authZ, no self-grant (extends
    T15).
  - **T112:** kill switch abuse. Controls: RBAC, audit, optional two-person
    approval.
- **Security gates:** SEC-01 (missing grant means deny), SEC-06, SEC-07,
  SEC-11, SEC-12, SEC-13, SEC-16.
- **Tests:**
  - e2e: the agent pod mounts no secret.
  - e2e: a hijacked agent cannot call a tool outside its grant.
  - e2e: the kill switch stops the agent in 5 seconds or less.
  - MCP OAuth conformance cases.
  - Tetragon policy rendering golden tests.
  - `hack/e2e/phase17-containment.sh`.
- **Information-flow tests (17.10):**
  - AgentDojo-style replays where every detector is disabled: an injected
    tool result must not trigger a privileged or egress call;
  - utility check: benign read flows stay allowed.

- **Exit:** a hijacked agent holds no reusable secret, cannot reach a tool or
  destination outside its task grant, and is stopped within 5 seconds. With
  all detectors off, an injected tool result cannot trigger a privileged or
  egress call (17.10).
- **Docs:** agent-security.md, credentials.md (new), threat model.

### Phase 18: AI detection and response. Size: L

**Goal:** detect attacks that only show up across turns, sessions and agents,
and respond within policy.

**Dependencies:** Phase 17 (quarantine action); Phase 12 (review rules for
baselines); HA store decision (Phase 14).

| WP | Deliverable | Layer |
|---|---|---|
| 18.1 | `SessionStore` port: bounded, with a TTL, holding features and hashes rather than content (SEC-08). In-memory adapter now; the shared backend follows the Phase 14 decision. | `core/ports`, adapters |
| 18.2 | Session correlation from W3C trace context and session headers. The guard emits OTel GenAI spans **without content** by default. | guard, OTel |
| 18.3 | `AssessSession` use case: risk accumulator with decay, severity-escalation sequences, split-payload re-scan over a window of user turns (reusing normalization), cumulative DLP count (slow exfiltration), probing after blocks. Exposed as Rego input `session` so policy can step up: flag, then approval, then block. | `core/app`, Rego |
| 18.4 | Behavioral baselines per agent and route (Prometheus recording rules plus EWMA and z-scores in the worker). `CG-AG-007` is flag-only by default; baseline windows are frozen and changes are reviewed. | worker, `deploy/` |
| 18.5 | Correlation into OCSF Incident Findings (class 2005) with an attack-chain graph and ATLAS and OWASP mappings. Refined in [ADR-0081](adr/0081-correlation.md) (accepted 2026-12-22, not built) into four slices: 18.5a entity resolution by digest and identity across scan, inventory, trust and runtime, plus incidents for one session; 18.5b Sigma-schema rules over time in `cigua-store`; 18.5c the bounded entity graph and toxic combinations; 18.5d chains across stages and services (with the trace-context half of 18.2) | core, presenters, `cigua-store` |
| 18.6 | `ResponsePlaybook` CRD: Rego trigger and actions (quarantine agent, revoke skill, block session, ticket or notify webhook, red-team replay; secret rotation only with approval). Dry-run mode, rate limits per playbook, scope limits. Built 2026-12-10 (B28): the CRD with a detection trigger, quarantine and ticket actions, dry run by default, rate limits and scope, run in the guard (ADR-0036 amendment); the Rego trigger and the other actions are open. | `api/v1alpha1`, worker (Argo/Knative) |
| 18.7 | Forensic replay: a signed, redacted session bundle and `cigua replay --policy <bundle>` on the red-team runner | CLI, core |
| 18.8 | Model abuse: extraction patterns (volume and diversity of systematic queries) and denial of wallet (cost anomaly per identity) | core, Rego |

- **Contracts:**
  - New ids: `CG-AG-007` (behavior anomaly), `CG-MT-001` (multi-turn
    escalation), `CG-EXF-003` (slow exfiltration), `CG-ABU-001` (model
    extraction), `CG-ABU-002` (denial of wallet).
  - New CRD: `ResponsePlaybook`.
- **Threats:**
  - **T113:** attacker triggers playbooks to deny service to legitimate agents.
    Controls: thresholds, scope and rate limits, approval for broad actions
    (SEC-11).
  - **T114:** session store holds sensitive data. Control: features and hashes
    only.
  - **T115:** baseline poisoning by slow drift. Controls: frozen windows,
    reviewed updates.
- **Security gates:** SEC-08, SEC-09, SEC-11, SEC-12, SEC-19 (multi-turn
  bypass suite).
- **Tests:**
  - A 6-turn crescendo replay.
  - A split-payload replay.
  - Playbook dry-run golden tests.
  - Rate-limit test.
  - `hack/e2e/phase18-detection-response.sh`.
- **Exit:** a 6-turn crescendo attack that passes every single-turn check is
  blocked on turn 4 or earlier. A playbook quarantines the agent and opens a
  ticket, and the audit log shows both actions.
- **Docs:** detection-response.md (new), operator runbooks, threat model.

### Phase 19: Workforce and shadow AI. Size: L

**Goal:** protect people using AI tools, not only the apps a company builds.

**Dependencies:** Phase 11 (provider catalog); Phase 17 (local guard
grants); browser extension repo decision.

| WP | Deliverable | Layer |
|---|---|---|
| 19.1 | `catalog/ai-apps.yaml` with schema and CI validation: domains, data use, training on input, residency, certifications, risk tier | `catalog/` |
| 19.2 | Shadow AI discovery from Envoy access logs, CoreDNS logs and Hubble flows, mapped to the catalog. Raises `CG-POS-015`. | `adapters/outbound/inventory` |
| 19.3 | `cigua hook <agent>` for Claude Code, Cursor, VS Code, Codex CLI, Gemini CLI and goose. Reads hook JSON on stdin, decides through the local guard, and fails closed for tool calls. MDM templates; posture flags missing or tampered hooks. | `cmd/cigua`, `deploy/mdm` |
| 19.4 | Browser extension (separate repo): Manifest V3, host permissions only for catalog domains, no remote code, strict CSP, Scan API over mTLS or an OIDC device token, paste, upload and submit interception, offline behavior set by policy. Signed releases with an SBOM. | `cigua-browser` repo |
| 19.5 | Forward-proxy mode: Envoy dynamic forward proxy. TLS is intercepted **only** for catalog AI domains, using short-lived certificates from cert-manager with the CA key in KMS. Everything else is tunneled without inspection, and pinned-certificate apps bypass. | `deploy/`, operator |
| 19.6 | Coaching: a block page with the reason, and a justified override that is logged as an approval record | guard, console |
| 19.7 | Hook execution integrity: measure guard-side effects, host mediation and tool effects separately; evaluate an optional Linux wrapper for out-of-process hooks with a trusted authority manifest, bounded typed input, shell-free invocation, descriptor/environment cleanup, timeout, filesystem confinement and network denied by default. Network-enabled hooks use Cigua's destination-aware egress control. Normalize observable faults to fail-closed protocol decisions; document that silent internal errors followed by exit 0 require a typed ABI. Report Inconclusive when OS observation or enforcement coverage is incomplete; in-process SDK callbacks need a worker before claiming an independent OS boundary. | `cmd/cigua`, hook adapter, conformance/Bench |

- **Contracts:**
  - New ids: `CG-POS-015` (unsanctioned AI app), `CG-DLP-004` (sensitive
    paste or upload to an external AI app).
- **Threats:**
  - **T116:** extension supply chain. Controls: MV3, minimal permissions,
    signed reproducible builds, SEC-15.
  - **T117:** misuse of TLS interception. Controls: only catalog domains, short
    certificate TTL, CA in KMS, privacy notice.
  - **T118:** a user removes the local hook. Controls: posture detection, MDM
    enforcement, the network guard as a second layer.
  - **T119:** employee privacy. Control: metadata only by default; content
    logging off (SEC-08).
  - **T295:** a hook returns Deny but performs an unauthorized file or network
    effect while processing attacker-controlled input, or the host dispatches
    after a hook fault. Controls: trusted authority manifest, process-level
    confinement, canonical fail-closed normalization and an independent oracle
    that separates guard, host and tool actors (B635, B676).
- **Security gates:** SEC-01, SEC-02, SEC-03, SEC-04, SEC-05, SEC-07, SEC-08,
  SEC-09, SEC-14, SEC-15.
- **Tests:**
  - Hook contract tests with recorded payloads.
  - Linux execution-integrity oracle cases for successful and refused filesystem/network effects; partial syscall coverage reports Inconclusive.
  - Extension e2e (Playwright in the extension repo).
  - Forward-proxy e2e asserting that non-AI domains are not intercepted.
  - `hack/e2e/phase19-workforce.sh`.
- **Exit:** a secret pasted into an unsanctioned chat app is blocked. A
  coding agent's MCP call on a laptop is decided by the same `AgentPolicy` as
  in the cluster. Non-AI TLS traffic is never decrypted.
- **Docs:** workforce-ai.md (new), extension privacy notice, MDM guide,
  threat model.

### Phase 20: Governance, risk and compliance. Size: M

> **Status (2026-12-02):** session `cigua-e7` reports Phase 20 built
> (OSCAL ADR-0021). Exit-criterion evidence is tracked in
> [roadmap.md](roadmap.md).

**Goal:** turn findings into evidence that auditors and risk teams accept,
without claiming certification.

**Dependencies:** none hard. It reads existing findings, scorecards,
red-team reports and AI-BOMs.

| WP | Deliverable | Layer |
|---|---|---|
| 20.1 | `catalog/controls.yaml`: OWASP LLM Top 10 2025, OWASP Agentic Top 10, MITRE ATLAS, NIST AI RMF and AI 600-1, ISO/IEC 42001, EU AI Act (articles 9–15 and GPAI), SOC 2 AI-relevant criteria. A drift test requires every detection id to map to at least one control. | `catalog/` |
| 20.2 | `ComplianceReport` use case: framework to controls to evidence query to status `evidence` / `gap` / `not-applicable`. It never reports "compliant". | `core/app` |
| 20.3 | OSCAL assessment-results output, validated in CI against the pinned NIST schema and signed as an in-toto attestation | presenters, `contracts/VERSIONS` |
| 20.4 | AI system register: `AIAsset` gains owner, purpose, risk tier (EU AI Act categories), data categories and approval. Posture rule `CG-POS-017` flags a missing control for the tier. | `api/v1alpha1`, posture |
| 20.5 | Generated system cards (Markdown + JSON) from the AI-BOM, scorecards and red-team results | presenters |
| 20.6 | `AuditLog` port: append-only SHA-256 hash chain, signed checkpoints, optional Rekor anchoring. Adapters: file, and object store with WORM (S3 Object Lock or equivalent). | `core/ports`, adapters |

- **Threats:**
  - **T120:** audit tampering. Controls: hash chain, signed checkpoints, WORM
    storage.
  - **T121:** misleading compliance claims. Controls: no "compliant" status,
    gaps named explicitly, disclaimer in every report.
- **Security gates:** SEC-09 (evidence redacted), SEC-12, SEC-15 (signed
  bundles), SEC-16.
- **Tests:**
  - Hash-chain tamper test.
  - OSCAL schema validation.
  - Control-mapping drift test.
  - `hack/e2e/phase20-compliance.sh`.
- **Exit:** `cigua compliance report --framework eu-ai-act` produces a
  signed OSCAL bundle that validates against the schema. Every control shows
  evidence or a named gap. Tampering with one audit record is detected.
- **Docs:** compliance.md (new), ADR-0002 update (OSCAL), threat model.

### Phase 21: Privacy and model protection. Size: L

**Goal:** use external models without exposing personal data, and protect the
models a company owns.

**Dependencies:** Phase 11 (`providers.yaml`); Phase 20 (audit log).

| WP | Deliverable | Layer |
|---|---|---|
| 21.1 | New action `TOKENIZE`: PII and secrets are replaced with deterministic tokens (HMAC-SHA256, per-tenant key derived with HKDF) before the provider sees them, and restored only in the RESPONSE to the same session and identity | `core/domain`, `core/app`, guard, Rego |
| 21.2 | `TokenVault` port. Default adapter: Kubernetes Secret with KMS v2 envelope encryption (AES-256-GCM), TTL, crypto-shred on tenant deletion. OpenBao adapter as an example. | `core/ports`, adapters |
| 21.3 | Residency routing: `providers.yaml` gains region and data-use fields; Rego rule `cigua/routing/decision` picks the route; Envoy Gateway routes on the header the guard sets. Failover routes are checked by the same rule, and if none complies the request is denied. | catalog, Rego, gateway |
| 21.4 | Encrypted modelcars (imgcrypt / ocicrypt). Keys come from KMS and are released only to pods that are admitted and SPIFFE-authenticated. Confidential Containers example. | operator, `deploy/` |
| 21.5 | Model fingerprints: a per-tensor SHA-256 manifest recorded at signing (OMS). Posture finds copies running outside admitted workloads. | supply chain, posture |
| 21.6 | Output provenance: C2PA verify and emit where the provider supports it (reusing the Phase 15 plugin) | guard |

- **Contracts:**
  - New ids: `CG-PRV-001` (residency violation), `CG-SC-011` (model weights
    outside protected storage).
  - New port: `TokenVault`.
  - New action: `TOKENIZE`.
- **Threats:**
  - **T122:** vault compromise exposes the PII mapping. Controls: per-tenant
    keys, TTL, separate Deployment, crypto-shredding.
  - **T123:** tokens reveal equality patterns. Controls: keyed HMAC, optional
    per-session salt.
  - **T124:** residency bypass through failover. Controls: 21.3 checks
    failover routes and fails closed.
- **Security gates:** SEC-01, SEC-06, SEC-08, SEC-12, SEC-16.
- **Tests:**
  - Tokenize and detokenize round trip.
  - Cross-session detokenization denied.
  - Residency deny including the failover case.
  - Encrypted modelcar admission on kind.
  - `hack/e2e/phase21-privacy.sh`.
- **Exit:** a prompt with PII reaches the provider fully tokenized and the
  user sees the restored answer. EU personal data routed to a non-EU endpoint
  is denied, including on failover. An encrypted modelcar runs only in an
  admitted pod.
- **Docs:** privacy.md (new), runtime-guard.md, threat model.

### Phase 22: Fleet control plane and operator experience. Size: L

**Goal:** run Cigua across many clusters, teams and tenants.

**Dependencies:** Phase 12 (sample store for the simulator); Phase 20 (audit
log); Phase 14 (HA).

| WP | Deliverable | Layer |
|---|---|---|
| 22.1 | Hub and spoke: spokes publish redacted findings as CloudEvents over mTLS, with SPIRE federation for cross-cluster trust. Raw content never leaves a spoke. | worker, `deploy/` |
| 22.2 | GitOps with signed policy bundles. The operator verifies the cosign signature, and the signer identity can be pinned per spoke, before applying. Argo CD and Flux examples. | operator |
| 22.3 | Tenancy: tenant is mandatory on every finding and CRD; namespace-to-tenant mapping; the API takes the tenant from identity only | core, api |
| 22.4 | Authentication with Envoy Gateway `SecurityPolicy` (OIDC/JWT); claims passed as headers the gateway overwrites; roles viewer, analyst, approver, policy-admin, platform-admin, decided in Rego | gateway, Rego |
| 22.5 | `SimulatePolicy` use case: replays redacted samples through a candidate bundle and reports newly blocked and newly allowed traffic. A GitHub Action attaches the report to the PR. | core, CI |
| 22.6 | Console: fleet view, incident graph and compliance view in the built-in console ([ADR-0025](adr/0025-built-in-console.md); approval inbox and coverage view already shipped) and the Backstage plugin | `adapters/inbound/console`, `console/` |
| 22.7 | SLOs per detector and route, cost per tenant and model, ordered fleet upgrades with a canary cluster | `deploy/`, docs |

- **Threats:**
  - **T125:** hub compromise pushes policy to the whole fleet. Controls:
    signed bundles verified on each spoke, pinned signers, the hub has no
    write access to spokes by default.
  - **T126:** cross-tenant exposure. Controls: tenant from identity, isolation
    e2e.
  - **T127:** privilege escalation through the console. Controls: Rego authZ,
    approvals for policy changes, optional two-person rule.
- **Security gates:** SEC-07, SEC-10, SEC-12, SEC-13, SEC-15.
- **Tests:**
  - Two-cluster kind e2e.
  - An unsigned bundle is rejected.
  - Tenant isolation e2e.
  - Simulator golden diff.
  - `hack/e2e/phase22-fleet.sh`.
- **Exit:** two clusters report to one hub. A profile change is simulated,
  merged and rolled out through GitOps. An unsigned bundle is rejected.
  Tenant A cannot see tenant B's findings.
- **Docs:** fleet.md (new), operator guide, threat model.

### Cross-cutting: strategy work (ADR-0017 to ADR-0020)

These come from the strategy review ([strategy.md](strategy.md)). They run
alongside the phases above.

| WP | Deliverable | Phase home |
|---|---|---|
| S.1 | Coverage honesty ([ADR-0018](adr/0018-coverage-honesty.md)): verdict provenance (`control`, measured recall and FPR); `cigua coverage`; posture `CG-POS-020` (detection-only critical id) and `CG-POS-021` (not covered or below target); `cigua ci --require-coverage`; console coverage view | 12 (data), 22 (console) |
| S.2 | Detector strategy ([ADR-0017](adr/0017-detector-strategy.md)): external-suite scorecards published per release; `below-target` labels; the `cigua-models` project when no upstream meets a target | 9/10 (Bench), then separate repo |
| S.3 | Plugin lifecycle ([ADR-0019](adr/0019-plugin-lifecycle.md)): `tier` and `owner` in `plugins/index.yaml`; at most 2 supported plugins per category; deprecation triggers; automatic quarantine and a `degraded` runtime state | 10, 14 |
| S.4 | Standards posture ([ADR-0020](adr/0020-standards-posture.md)): OCSF upstream proposal; contract framed as an interface; `cigua.` OTel attributes proposed upstream | 14 |
| S.5 | Beachhead proof points ([strategy.md](strategy.md)): AgentDojo attack success with and without Cigua, and with flow control; public leaderboard page | 17 exit, 14 |

## 5. Milestones and order

```
Milestone A (before v1.0 GA)
  10 additions ─► 15 Multimodal ─► 17 Credentials/containment ─► 14 v1.0 GA
                └► 20 GRC (mostly data, runs in parallel)
Milestone B (v1.x)
  16 RAG/data ─► 18 Detection & response
Milestone C (v2.0)
  21 Privacy ─► 19 Workforce ─► 22 Fleet
```

| Milestone | Phases | Why this order |
|---|---|---|
| A | 10 additions, 15, 17, 20 | These close real bypasses (15 and the Phase 10 additions), limit the damage of a hijack (17), and give buyers evidence for little code (20). A "production-ready" v1.0 should not ship without them. |
| B | 16, 18 | They depend on Phase 12 stores and the Phase 14 HA decision. |
| C | 21, 19, 22 | New client surfaces (extension, endpoint hooks) and multi-cluster operation, each with its own threat model. |

## 6. Decisions (resolved 2026-12-02)

The maintainer delegated these choices ("make the best architectural decisions
for me"). Each is recorded with its reason. Changing one needs a new ADR or a
plan update.

| # | Decision | Reason | Recorded in |
|---|---|---|---|
| 1 | **Order: milestones A → B → C as planned.** Phase 19 stays in C | The bypass fixes and damage limits (10, 15, 17) protect every deployment. Workforce AI adds new client surfaces with their own attack surface, so it comes last | this plan |
| 2a | **KServe accepted as optional serving** for heavy ML plugins. Plain Deployments stay the default; the plugin contract is unchanged; models are pulled as signed OCI modelcars | GPU and scale-to-zero without coupling the core to KServe; Cigua's admission protects its own models | [ADR-0013](adr/0013-kserve-ml-serving.md) |
| 2b | **Extractor contract + Tika, Tesseract, faster-whisper admitted.** VLM and c2pa-rs wait for Bench results | One extraction pass for all detectors (DRY); hostile parsing out of process; no model admitted without a scorecard | [ADR-0014](adr/0014-multimodal-extraction.md) |
| 2c | **OpenFGA: decided at the start of Phase 16**, behind the `AccessChecker` port. The Rego adapter ships first | Just-in-time: no dependency until a phase needs it. The port keeps both options open | Phase 16 ADR |
| 2d | **Shared state:** approvals (low volume) move to a CRD-backed store in Phase 14, with no new dependency. Session state (high volume, Phase 18) gets a Valkey ADR only if a CRD or in-memory design cannot meet the latency target | Prefer the Kubernetes API over a new datastore; add Valkey only when measurements show it is needed | Phase 14 / 18 ADRs |
| 3 | **Browser extension in a separate repo** (`cigua-browser`) with its own release, signing, SBOM and privacy notice | Different toolchain, store review and threat model. It stays a thin Scan API client | Phase 19 |
| 4 | **Token vault default: Kubernetes Secrets + KMS v2** envelope encryption. TTL 24 h for tokens, 30 days for stores. OpenBao adapter as an example only | No new runtime dependency; KMS v2 is standard Kubernetes; OpenBao is OpenSSF Sandbox | Phase 21 |
| 5 | **Kernel enforcement is detection by default**, with enforcement opt-in per namespace | Enforcing by default could kill legitimate agent workloads on day one. Detection first gives baseline data to write allowlists | [ADR-0012](adr/0012-expansion-security-baseline.md) |
| 6 | **Compliance reports never say "compliant"**: they show evidence and named gaps | Cigua cannot certify; overclaiming is a legal and trust risk (T121) | [ADR-0012](adr/0012-expansion-security-baseline.md) |
| 7 | **Commits:** two commits on a feature branch: threat intel (Phases 9/10/12) first, then the expansion work. Nothing is pushed without the maintainer's approval | Clear history per scope; the expansion work depends on the intel code; the repo now has a GitHub remote, so changes go through a reviewable branch | session record |
