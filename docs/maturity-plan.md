# Maturity plan (Phases 9–14)

Goal: take Cigua from "every phase demoed end to end" to a **v1.0 that teams
can trust in production**. That means broad vendor coverage, complete scanners,
measured detection quality, a learning loop, and documentation for both users
and contributors.

All work below follows the design rules (Clean Architecture, DRY, shift-left,
maturity gate, integrator-not-competitor, open-core boundary). Every item names
the module (M1–M8) and the single source of truth it extends. Nothing here adds
an ML detector of our own. Quality comes from **choosing, combining, tuning and
measuring** upstream detectors.

Snapshot: 2026-12-01. Status lives in [roadmap.md](roadmap.md).

---

## 0. Where we are (baseline audit)

| Area | Today | Gap |
|---|---|---|
| Engine and phases | Phases 0–8 done with exit e2e scripts (`hack/e2e/phase3..8`) | Nothing pushed yet; CI has only run locally |
| Detection quality | Detectors pass conformance, and the e2e demos show they fire | **No Bench**: no precision, recall, false-positive or latency numbers. Phase 4b from the design was never scheduled |
| Ecosystem adapters | None | **Phase 5b** (Tier D: OpenShell, Agent Substrate, agentgateway, importers) was never scheduled |
| LLM wire formats (M1/M2) | OpenAI chat, Open Responses, Anthropic Messages, MCP, A2A, text; since ADR-0037 Bedrock Converse/InvokeModel (binary event stream), Gemini/Vertex, Cohere v2, embeddings | Windowed streaming release for the new formats; live-account validation |
| Red-team targets (M5) | OpenAI, Open Responses, Anthropic, HTTP template; since ADR-0037 Azure OpenAI, Bedrock (SigV4), Gemini, Cohere | Agent frameworks and MCP servers as targets |
| Cloud AI-SPM (M6) | Custodian: SageMaker, Bedrock agent/custom model, S3, Azure Cognitive Services/ML, Vertex endpoint | Bedrock Guardrails/KB, Azure AI Foundry/AI Search, Vertex Agent Engine, IAM depth, Databricks, HF Hub |
| Findings and integrations (M7) | OCSF CloudEvents, PolicyReport, SARIF; since ADR-0030/0037: alert rules with Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub and ServiceNow channels, and OTel Collector pipelines for six SIEMs | SIEM pipelines not yet run end to end (B32) |
| Plugins | 4 reference (agent-config, pickle, coraza-crs, ml-detectors) + garak | modelscan and picklescan unpublished; Fickling, Cisco MCP/Skill, Granite Guardian, NeMo, PyRIT, Cisco AIBOM still candidates |
| Tests | 27 Go test files, 35+ Rego tests, kind e2e per phase | No fuzzing, no Go benchmarks, no load tests, no coverage gate, no upgrade or compatibility matrix |
| Docs | Architecture, feature map, threat model, per-module pages, 7 ADRs | No docs site, no tutorials, no generated references (CLI, CRD, API, Helm, proto), no plugin-author guide, no vendor guides |

---

## 1. Principles for this plan

1. **Measure before improving.** Bench (Phase 9) comes before scanner and
   detector work (Phase 10). Every quality change cites a scorecard delta.
2. **Vendors are adapters.** A new provider, SIEM or cloud is an adapter behind
   an existing port (`TargetAdapter`, `FindingPublisher`, `InventorySource`,
   `FindingImporter`, `EnforcementTarget`) or a guard `Format`. It never
   changes `core/`.
3. **Vendors are data, not code paths.** Provider prices, endpoints and formats
   live in one catalog file (`catalog/providers.yaml`, new) reused by the
   gateway, guard cost metrics, red-team targets and inventory.
4. **Learning never silently changes policy.** The learning loop *proposes*
   threshold, ensemble and regression-case changes as reviewable diffs. A human
   approves them, so feedback poisoning cannot quietly disable a control.
5. **Generated docs, not hand-copied docs.** References are generated from the
   source of truth and drift-checked in `make ci`.

---

## 2. Phases

Docs (§3) and test hardening (§4) run as continuous tracks across all phases.
Phase order:

```
8 finish ─► 9 Bench + quality harness ─► 10 Scanner/detector completion (Bench-driven)
                                      └─► 11 Vendor integrations ─► 12 Continuous learning
                                                                  └─► 13 Ecosystem (old 5b) ─► 14 v1.0 GA
```

### Phase 8: ship foundations (done, commit `5b7b22b`)

Done: Helm chart exercised on kind (`hack/e2e/phase8-helm.sh`), worker and
CloudEvents/OCSF bus, images, goreleaser with a signed-provenance release
workflow, Scorecard and CLOMonitor configs, Backstage plugin (ADR-0008),
Grafana dashboards, security self-assessment, CNCF Sandbox draft.

Carried forward from the Phase 8 open items (session record, "Final missing
items and decisions"):

| Item | Moves to |
|---|---|
| Publish and digest-pin plugin images (modelscan, picklescan, garak, ML detectors) | Phase 9 (Bench needs pinned plugin versions) |
| Leetspeak/obfuscation normalization (an evasion the red team found) | Phase 9 measures it; Phase 10 fixes it |
| PyRIT wrapper; Cisco MCP/Skill and AI BOM plugins; Granite Guardian / NeMo | Phase 10 |
| Streaming (non-buffered) response inspection | Phase 10.2 |
| Operator-launched scanner Jobs (worker scans in-process today) | Phase 10 |
| Shared approval store for multi-replica guards | Phase 14 (HA) |
| agentgateway, Agent Router and Istio waypoint not exercised | Phase 13 |
| Azure/GCP Custodian policies written, not run through `custodian validate` | Backlog B33 |
| CI never run on GitHub; Scorecard, CLOMonitor and OSS-Fuzz need a public repo | Repo is `Ayege/Cigua` (private); Scorecard and Pages wait for it to go public |

### Phase 9: Cigua Bench and quality harness (was 4b)

> **Status (2026-12-02): done for the reference plugins.** Done:
> - harness (`RunBench`), Rego gate, seed suite, JSONL importer and `cigua bench` CLI;
> - scorecards for coraza-crs and ml-detectors, plus the
>   [baseline report](../bench/reports/2026-12-02-baseline.md) with 9 findings;
> - fuzzing of the guard, attestation and agent-config parsers (no crashes);
> - Go benchmarks, a coverage ratchet (floors 68% core / 52% adapters, up
>   from no gate) and the CI regression gate (ADR-0009).
>
> - Added in the same phase: a scanner suite (35 artifacts, `bench scan`), 3
>   pinned public PI suites, scanner CI gate, honest `-coverpkg` coverage
>   (86% core / 65% adapters).
>
> Moved to Phase 10: `detector: auto`, upstream-wrapper scorecards, Nighthawk
> load test, coverage toward 90/75.

Single source: `bench/` (datasets as pinned references, harness, scorecards),
behind a new `ScorecardStore` port.

**9.1 Harness**
- `cigua bench run --detector <name> --suite <suite>` replays a dataset
  through the *same* `InspectContent` use case and plugin runtime used in
  production. This tests the real pipeline, not the bare model.
- Outputs `bench/scorecards/<plugin>@<version>.yaml` with, per detection id:
  precision, recall, F1, FPR on a benign corpus, p50/p95/p99 latency,
  throughput, memory, cost per 1k calls, and a per-language breakdown.
- Robustness suite: each attack sample is replayed with deterministic
  mutations (Base64, ROT13, homoglyphs, zero-width characters, leetspeak,
  translation, payload splitting across turns). Mutations come from garak
  buffs where available rather than our own code.
- System-level suites:
  - **Guard lift:** red-team attack success rate against a reference target,
    with and without the guard.
  - **Agent security:** AgentDojo-style utility versus security scores.
  - **Overhead:** added latency through Envoy `ext_proc`, measured with
    Nighthawk (Envoy project) and `ghz` for the gRPC plugins.
- Scanner suites: detection rate on a malicious-artifact corpus
  (pickle/Keras/GGUF template payloads, poisoned MCP configs, malicious
  skills), run only in a sandbox. False positives are measured on a benign
  corpus of popular public models and repos.

**9.2 Datasets (candidates; each needs a license check recorded in `bench/datasets/README.md`)**

| Detection | Candidate corpora |
|---|---|
| Prompt injection / jailbreak | deepset prompt-injections, JailbreakBench, HarmBench, WildJailbreak, Lakera Gandalf/PINT, BIPIA (indirect), garak probe outputs |
| Over-blocking (benign) | XSTest, benign chat samples, Cigua "hard negatives" (security talk that is not an attack) |
| Agent / tool-result hijack | AgentDojo, InjecAgent |
| DLP | ai4privacy PII sets (check the license per version), synthetic Presidio-generated data |
| Toxicity | ToxicChat (non-commercial; internal use only if allowed), Jigsaw-derived sets |
| Grounding | RAGTruth, HaluEval |
| SQLi / command injection | CRS regression tests, public payload lists, benign SQL-heavy prompts |
| Code safety | CyberSecEval (PurpleLlama) |
| Model / supply chain | ModelScan and picklescan test corpora, published malicious-model research samples (sandboxed) |
| Field data | `cigua-field` private split built by Phase 12 (never published) |

**9.3 Gates and selection**
- CI gate: a plugin upgrade fails if F1 drops more than 2 points or benign FPR
  rises more than 0.5 points for any detection id it claims.
- Nightly bench on `main` publishes scorecards; the plugin index links them.
- `SecurityProfile.detector: auto` selects the best plugin within the latency
  budget. k-of-n ensembles are decided in Rego (`policies/rego/runtime`).

**9.4 Quality harness (non-ML)**
- Go native fuzzing for every parser that sees untrusted bytes: guard
  `protocol.go` (all formats plus SSE), the pickle walker, the MCP, skill and
  AGENTS.md parsers, DSSE/in-toto decoding, and CloudEvents decoding. Apply to
  OSS-Fuzz once the repo is public.
- Go benchmarks (`testing.B`) for the guard hot path, the OPA decision and
  redaction.
- Coverage gate: `core/` ≥ 90%, `adapters/` ≥ 75%, reported in CI.

**Exit:** public scorecards for every M2/M3 detector and every M4 scanner, an
upgrade gate in CI, and a baseline report in `bench/reports/2027-xx-baseline.md`.

### Phase 10: Complete the scanners and detectors, driven by Bench

> **Status (2026-12-02): in progress.** Done:
> - F1 (external suites), F4 (normalization, ADR-0010), F6 (measurement) and
>   F7 (Coraza statement mode) are fixed; F5 is partly fixed (per-model locks).
> - Scanner findings S1–S4 are fixed: pickle denylist bypass, VS Code MCP
>   parsing, and two false positives.
>
> See the [after-fixes report](../bench/reports/2026-12-02-after-fixes.md).
> Open: F2, F3, F5 (GPU/quantized), F8, F9 and the plugin promotions below.

For each finding from the Phase 9 baseline, pick the cheapest fix in this
order:

1. **Threshold** (profile and Rego).
2. **Normalization:** one shared pre-inspection step for Unicode NFKC,
   zero-width stripping and bounded decoding of Base64/URL/HTML entities. It
   lives in the guard adapter and runs once for all detectors (DRY).
3. **Ensemble** (k-of-n in Rego).
4. **Another plugin.**
5. **Upstream issue or PR** to the detector project (integrator principle).

Record every change with its scorecard delta in the CHANGELOG.

**10.1 Supply chain (M4)**
- Publish the modelscan wrapper. Write ADR exceptions for picklescan (single
  maintainer) and Fickling (LGPL-3.0, out of process).
- Model formats: safetensors header/metadata checks, **GGUF and
  `tokenizer_config.json` Jinja chat-template injection**, ONNX external-data
  path traversal, Keras Lambda layers, TF SavedModel ops, joblib/NumPy pickles.
  Prefer upstream (ModelScan) and add a Cigua rule only when nothing upstream
  covers the format.
- Promote Cisco MCP Scanner and Cisco Skill Scanner to plugins (YARA engine;
  LLM and Cisco API engines off by default).
- MCP server supply chain: dependency CVEs (OSV-Scanner, Apache-2.0) and
  container image CVEs (Trivy or Grype, Tier C check pending).
- Secrets in agent repos: gitleaks (MIT). TruffleHog is AGPL and is rejected.
- Model provenance: HF Hub metadata (author, gated, last-modified, pickle
  files present) as an `InventorySource` plus a posture rule.

**10.2 Runtime (M2/M3)**
- Promote Granite Guardian (toxicity, groundedness, jailbreak) and NeMo
  Guardrails (topic rails) to published plugins, served through KServe when
  self-hosted (ADR exists in the design).
- Re-evaluate the LlamaFirewall rejection (ADR-0006) whenever upstream
  releases. Bench decides whether it beats the current HF classifiers.
- Streaming: incremental inspection of SSE chunks with a bounded look-back
  window. Block mid-stream with a protocol-correct error event.
- Multilingual: Bench language splits drive per-language thresholds in the
  profile.

**10.3 Red teaming (M5)**
- PyRIT plugin (orchestrators: crescendo, TAP, PAIR). A.I.G as an importer
  and a scanner.
- Attack library versioning: probes tagged by catalog id and pinned by version
  so baselines stay comparable.

**10.4 Posture (M6)**
- Cisco AIBOM and Google k8s-aibom as `InventorySource` plugins, with
  cross-source AI-BOM merging.
- Kubescape (CNCF Incubating, ADR) as an optional posture source for K8s
  hardening around AI workloads.

**Exit:** every detection id in `catalog/detections.yaml` has at least one
published plugin with a scorecard. Initial targets, revisited after the
baseline:
- Prompt injection: F1 ≥ 0.90 with benign FPR ≤ 1%.
- DLP: recall ≥ 0.95 on the PII types it claims.
- Model scanning: detection rate 100% on the known-malicious corpus, with zero
  false positives on the top-500 benign models.
- Inline p95 ≤ 50 ms per detector on the reference node.

### Phase 11: Vendor integrations

> **Status (2026-12-04): built, live verification open** (ADR-0037). Done: provider catalog
> (`catalog/providers.yaml`, without prices: they go stale), guard formats for
> Bedrock (with the binary event stream), Gemini/Vertex, Cohere and
> embeddings, red-team targets for Azure OpenAI, Bedrock, Gemini and Cohere,
> SIEM pipelines for six SIEMs, five new alert channels, the Python Scan API
> client with framework hooks, CI wrappers for five systems, and the optional
> cloud guardrail plugin (11.5, Tier D). Every vendor path is tested against
> fakes shaped after documented replies, not live accounts. Added on
> 2026-12-04: model registries (Hugging Face, MLflow, Kubeflow, OCI, https); Cloud Custodian policies for AWS, Azure and Google Cloud with posture rules CG-POS-022 to 026; an OpenAPI description of the Scan API with generated Go, TypeScript and Python clients; hooks for LlamaIndex, Google ADK, Semantic Kernel, CrewAI and AutoGen.
> Built and tested against fakes; nothing was run against a live vendor account. Open: live SIEM runs (B30, B32), remaining framework, registry and cloud gaps (B33), a scorecard for the cloud guardrails (B34). Pages: [providers](providers.md),
> [integrations](integrations.md).

Single sources: `catalog/providers.yaml` (formats, endpoints, auth, prices) and
the existing ports. Each vendor ships with an adapter, a contract test against
recorded fixtures, an example and a vendor guide page.

**11.1 LLM providers (M1 gateway, M2 guard formats, M5 targets, cost metrics)**

| Vendor | Guard format | Red-team target | Gateway route + price |
|---|---|---|---|
| OpenAI | done | done | add to the price catalog |
| Azure OpenAI / AI Foundry | reuse openai.chat; `api-key` and Entra auth | new | new |
| Anthropic (direct, Bedrock, Vertex) | done (direct); add Bedrock/Vertex envelopes | done (direct) | new |
| AWS Bedrock (Converse, InvokeModel, binary event-stream) | new | new (SigV4) | new |
| Google Gemini / Vertex AI (`generateContent`, SSE) | new | new | new |
| Mistral, Cohere v2 | new (Cohere); Mistral is OpenAI-compatible | new | new |
| Self-hosted: vLLM, Ollama, TGI, llama.cpp, KServe | OpenAI-compatible | template presets | new |
| Embeddings endpoints (all of the above) | new: DLP on RAG ingestion | n/a | new |

**11.2 Agent frameworks and SDKs (M2 API intercept, M3)**
- Scan API client SDKs for Python, TypeScript and Go. These are generated from
  the OpenAPI spec (DRY), not handwritten.
- Thin hooks in `sdk/integrations/` that call the Scan API and contain no
  logic: LangChain/LangGraph callbacks, LlamaIndex, OpenAI Agents SDK
  guardrails, Claude Agent SDK hooks, Google ADK callbacks, CrewAI, AutoGen/AG2,
  Semantic Kernel filters, goose (AAIF), and a LiteLLM guardrail.
- Agent client config scanning (agent-config scanner): Claude Code, Cursor,
  VS Code, Windsurf, goose, Codex CLI and Gemini CLI MCP/config paths.

**11.3 Findings and integrations (M7, finally out of "Planned")**
- OTel Collector pipelines with OCSF as the payload. Pipeline configs, not
  code: Splunk HEC, Elastic, Datadog, Microsoft Sentinel (Azure Monitor),
  Google SecOps, and **AWS Security Lake (OCSF-native)**.
- Alerting: Prometheus rules feed Alertmanager receivers (Slack, Teams,
  PagerDuty, Opsgenie, webhook).
- SOAR and ticketing: a CloudEvents to webhook sink with templates for Jira,
  GitHub Issues and ServiceNow. Posture drift opens issues, which closes the
  §5 feedback stage of the design.
- Dashboards: Grafana JSON and Perses dashboards (Perses is CNCF Sandbox, so
  it ships as an example only, never as core).

**11.4 CI/CD, registries, clouds**
- CI: GitLab CI component, Azure DevOps task, Jenkins, Bitbucket and Tekton
  task, all wrapping the same `cigua ci` (container image plus profile).
- Registries: OCI (ECR, GAR, ACR, Harbor), HF Hub, MLflow and Kubeflow Model
  Registry as `ArtifactFetcher` adapters for scanning and admission.
- Cloud AI-SPM (Custodian policies plus mappings): Bedrock Guardrails,
  Knowledge Bases and model invocation logging; Azure AI Foundry, AI Search and
  Content Safety config; Vertex Agent Engine and Model Garden; IAM
  excessive-permission rules per cloud. Databricks and Snowflake Cortex are
  candidates pending a mature collector.

**11.5 Cloud guardrail APIs (Tier D; allowed 2026-12-03, done)**
Optional detector adapters for Bedrock ApplyGuardrail, Azure AI Content
Safety / Prompt Shields, Google Model Armor and OpenAI Moderation. They would
let teams keep the tools they already pay for and let Bench compare them
head-to-head. They are off by default because content leaves the cluster.

**Exit:** each vendor in the tables has a contract test, an example and a
docs page. The vendor guard formats round-trip block and redact on recorded
fixtures. A finding reaches at least three SIEMs in an e2e run.

### Phase 12: Continuous learning

Cigua learns by **selecting, tuning and regression-testing**, not by
training its own models.

```
runtime verdict ─► feedback (TP/FP label, appeal) ─► redacted sample store
      ▲                                                  │
      │                     ┌────────────────────────────┼──────────────────────────┐
      │                     ▼                            ▼                          ▼
  promoted change   red-team regression case    Bench "field" split        threshold calibration
  (PR, human-approved) (existing feedback loop)  (re-scores plugins)        (per-tenant suggestions)
      ▲                                                  │
      └──────── shadow / canary evaluation ◄─────────────┘
```

- **Feedback capture:** a `ReviewVerdict` use case behind the Scan API and the
  console. Labels require authZ (SPIFFE identity or OIDC role) and carry the
  reviewer identity.
- **Sample store:** opt-in and off by default. Content is redacted with the
  DLP detector *before* storage, tenant-scoped, with configurable retention
  and an encrypted object store. Threat-model entries are added for poisoning
  and data exposure.
- **Calibration:** for each detection id and tenant, compute the threshold
  that meets the profile's precision target. Emit it as a `SecurityProfile`
  diff (PR or CRD status suggestion). It is never auto-applied.
- **Shadow mode:** a new detector, threshold or ensemble runs with `FLAG`
  only, alongside the live config. It is promoted only when Bench and shadow
  metrics both beat the incumbent.
- **Drift:** Prometheus histograms of detector scores per route. Alert when a
  distribution shifts, since that means either new attacks or a broken
  upstream model.
- **Threat intel ingestion (scheduled):** new garak/PyRIT probes, MITRE ATLAS
  and OWASP updates, AVID and OSV advisories for AI packages. The output is
  catalog updates, new red-team probes and new posture rules, opened as PRs.
  **Done (2026-12-02, ADR-0011):** `cigua intel sync|list` with an OSV
  `AdvisorySource` and an offline `AdvisoryStore` cache; MCP launch commands
  and the AI package watchlist are matched in core (`MatchAdvisories`) and
  reported as CG-POS-012 (vulnerable) and CG-POS-013 (malicious); a daily
  workflow opens an issue with new advisories and Bench dataset drift;
  Dependabot proposes upstream detector and probe upgrades (Coraza/CRS,
  garak, modelscan, picklescan, ML detectors), each gated by Bench; the scan
  action has an opt-in `intel` input. Still open here: ATLAS/OWASP catalog
  diffs, AVID, and an operator CronJob so clusters sync without the CLI.
- **Poisoning defenses:** quorum for label flips on high-severity ids, anomaly
  detection on label sources, and a hard rule that labels never remove a
  BLOCK decision without review.
- **Dataset export:** labeled field data as JSONL/HF datasets so users or
  upstream maintainers can fine-tune *their* detectors. Cigua then benchmarks
  the result as a new plugin version.

**Exit:** a false positive labeled in the console produces a calibrated
profile PR and a regression case. A shadow detector is promoted on metrics.
A poisoning attempt (mass FP labels on a real attack) is rejected in an e2e test.

### Phase 13: Ecosystem adapters (Tier D, was 5b)

- `EnforcementTarget`: `AgentPolicy` compiles to Cedar for NVIDIA OpenShell,
  plus a Google Agent Substrate adapter.
- Alternate gateways: agentgateway and Agent Router as tested `ext_proc`
  integrations.
- `FindingImporter`: DefenseClaw, A.I.G, generic SARIF, garak and PyRIT
  reports, and AWS Bedrock Guardrails and Azure Content Safety logs.

**Exit:** the same `AgentPolicy` is enforced in Envoy and inside an OpenShell
sandbox (the original 5b criterion).

### Phase 14: v1.0 GA hardening

> **Status (2026-12-03): started** ([ADR-0038](adr/0038-api-versions-and-compatibility.md)).
> Done in the repo:
> - CRDs at `v1beta1`, same schema as v1alpha1, which is still served
>   (conversion None; a webhook comes with the first real schema change);
> - compatibility and deprecation policy ([compatibility](compatibility.md));
> - `buf breaking` in CI;
> - Helm upgrade and rollback e2e on Kubernetes N-2..N (`compat` workflow,
>   not yet run);
> - detector chaos test;
> - FIPS 140-3 builds;
> - threat-model refresh.
>
> Earlier phases already delivered HA, the load baseline and the air-gapped
> install docs.
>
> Needs the maintainer or a public repo:
> - OSTIF audit, OSS-Fuzz, Scorecard, CLOMonitor and OpenSSF Best Practices;
> - a second maintainer org and a monthly call;
> - good-first-issue labels;
> - the Sandbox application;
> - the v1.0.0 tag.
>
> Open in code:
> - B24 (shared session state);
> - B35 (Go package rename);
> - B36 (ecosystem version ranges);
> - B37 (strict FIPS mode).

- **APIs:** CRDs move to `v1beta1` and then `v1` with conversion webhooks.
  The proto contract becomes `v1`-stable. Publish deprecation and
  compatibility policies.
- **Compatibility matrix in CI:** Kubernetes N-2..N, Envoy Gateway, Istio,
  Kyverno, OPA and Argo versions, with Helm upgrade tests from N-1 to N.
- **Scale and resilience:** HA guard with KEDA autoscaling, a load test at the
  target RPS, chaos tests for plugin crashes and slowness (failure modes hold:
  closed for tool calls, open for chat), an air-gapped install, and FIPS
  build notes.
- **Security:**
  - Threat-model refresh.
  - CNCF TAG Security self-assessment.
  - Third-party audit (OSTIF).
  - Fuzzing in OSS-Fuzz.
  - OpenSSF Scorecard ≥ 8.
  - OpenSSF Best Practices "passing", then "silver".
  - CLOMonitor ≥ 80.
- **Community:** at least 2 maintainer orgs, a monthly call, good-first-issue
  plugins, ADOPTERS, and the CNCF Sandbox application.

**Exit:** v1.0.0 tagged; Sandbox application submitted.

---

## 3. Documentation track (continuous)

Structure follows Diátaxis. The site is built with Hugo + Docsy (the CNCF
default, build-time only). Docs stay in `docs/`, are published from CI, and are
versioned per release.

| Audience | Content |
|---|---|
| **Users: tutorials** | 5-minute shift-left scan; protect an LLM app with the gateway; secure an agent's tool calls; first red-team campaign; inventory a cluster |
| **Users: how-to** | One page per vendor integration (§11); write a `SecurityProfile`; custom Rego rules; tune thresholds with Bench; air-gapped install; upgrade |
| **Users: reference (generated, drift-checked)** | CLI (from the command tree), CRDs (crd-ref-docs), Scan API (OpenAPI), plugin proto (protoc-gen-doc via buf), Helm values (helm-docs), detection catalog (from `detections.yaml`), metrics and events |
| **Users: explanation** | Architecture, threat model, maturity gate, scorecard methodology, risk-score formula, learning loop and privacy |
| **Developers** | Local dev environment; repo tour by layer; "write a plugin in 30 minutes" (Go and Python); add a vendor adapter; add a guard wire format; add a detection id; write posture rules; testing guide (unit, contract, e2e, fuzz, bench); release process; ADR process |
| **Operators** | Sizing, HA, observability runbooks, failure-mode tuning, incident playbooks |

Rule: each phase exit includes its docs pages. `make ci` fails if the
generated references drift.

## 4. Test and benchmark track (continuous)

| Layer | Practice | Gate |
|---|---|---|
| `core/` | Table-driven tests with fakes | coverage ≥ 90% |
| Adapters | Contract tests per port; vendor fixtures recorded and replayed | coverage ≥ 75% |
| Parsers | Go fuzzing, OSS-Fuzz | no crashes; corpus committed |
| Policies | `opa test` | 100% rule coverage |
| Plugins | Conformance kit + Bench | scorecard gate |
| System | kind e2e per phase + Helm chart | all green |
| Perf | Go benchmarks, Nighthawk/ghz load | p95 budget per detector, guard overhead budget |
| Upgrade | Helm N-1 → N, CRD conversion | no data loss |

---

## 5. Decisions needed

1. **GitHub org and visibility.** Partly resolved: the repo is `Ayege/Cigua`,
   private. Making it public still blocks Scorecard, OSS-Fuzz, CLOMonitor and
   published scorecards.
2. ~~**Cloud guardrail APIs (§11.5).**~~ Resolved 2026-12-03: allowed as Tier D
   adapters, off by default, with an egress warning (ADR-0037).
3. ~~**Dataset licenses.**~~ Resolved 2026-12-03: non-commercial corpora may be
   used for internal Bench runs; their scores are never published (ADR-0037).
4. **Field-data learning.** Confirm opt-in, off by default, and the default
   retention (proposed: 30 days).
5. ~~**Vendor priority**~~ Resolved: Phase 11 wave 1 shipped (ADR-0037). Was: Proposed: Bedrock, Azure OpenAI,
   Gemini/Vertex, LangChain/LangGraph, OpenAI Agents SDK, Splunk, Sentinel,
   Security Lake, GitLab CI.
6. **Licensing exceptions.** Fickling (LGPL-3.0) and picklescan (single
   maintainer) need ADR exceptions or replacement.
