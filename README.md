<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img src="docs/assets/logo.svg" alt="Cigua" width="420">
</picture>

### Open-source security for AI applications and agents

**Enforcement that holds when detection misses · Detection measured in public · No silent gaps**<br>
Gateway guard · Agent security · AI supply chain · Red teaming · AI posture · Compliance evidence: one engine and one policy, from the developer laptop to production traffic.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status](https://img.shields.io/badge/status-pre--1.0-orange)](docs/roadmap.md)
[![OCSF](https://img.shields.io/badge/findings-OCSF%201.8-6E56CF)](docs/adr/0002-standards.md)
[![CycloneDX](https://img.shields.io/badge/AI--BOM-CycloneDX%201.7-2E7D32)](docs/inventory-posture.md)
[![OSCAL](https://img.shields.io/badge/evidence-OSCAL%201.1-8A2BE2)](docs/compliance.md)
[![CNCF stack](https://img.shields.io/badge/core-CNCF%20graduated-0086FF)](docs/adr/0001-maturity-gate.md)

[**Get started**](docs/guides/01-getting-started.md) · [FAQ](docs/faq.md) · [Why](#why-cigua) · [How it protects an agent](#how-cigua-protects-an-agent) · [See it](#see-it-in-action) · [Quick start](#quick-start) · [Architecture](#architecture) · [Status](#status) · [Docs](#documentation) · [Security](SECURITY.md)

<br>

<img src="docs/assets/guard.gif" alt="Cigua runtime guard blocking prompt injection, redacting PII and allowing clean traffic" width="900">

<sub>Real output: the runtime guard with OWASP Coraza + CRS, Presidio and Hugging Face detectors. Recorded with <code>vhs</code> from <a href="hack/demo">hack/demo</a>.</sub>

</div>

---

## Why Cigua

AI applications and agents open attack surfaces that classic security tools
don't see:
- prompt injection, including injection hidden in images and documents;
- data leaking through model responses;
- agents hijacked by the content they read;
- poisoned MCP servers and Agent Skills;
- malicious model files;
- unmanaged LLM usage.

Most AI guardrails respond with classifiers alone. Classifiers miss attacks,
and a dashboard over them can give false confidence. Cigua is built on
three commitments instead:

| | |
|---|---|
| **Enforcement that holds when detection misses** | The controls that matter most are rules, not guesses. **Information-flow control** stops content from tool results, documents and web pages from driving privileged or data-sending tool calls. Further rules: `AgentPolicy` allowlists, task-scoped grants, a credential broker so agents never hold secrets, kernel-level containment, a kill switch, and admission of signed, scanned models. With every detector switched off, an injected tool result still cannot fill a privileged or data-sending call with a value it supplied, in the same agent session, on the proxy and the SDK paths; [ADR-0016](docs/adr/0016-agent-information-flow-control.md) lists what this does not cover. |
| **Detection measured in public** | Every detector is a swappable, conformance-tested plugin, scored by [Cigua Bench](docs/bench.md) on seed and external suites. Scorecards are published, including the bad numbers ([ADR-0017](docs/adr/0017-detector-strategy.md)). |
| **No silent gaps** | `cigua coverage` and the console show, per detection, whether a deterministic control or a measured detector covers it, or nothing does. Nothing shows green without evidence ([ADR-0018](docs/adr/0018-coverage-honesty.md)). |

Also:

| | |
|---|---|
| **Covers the whole AI lifecycle** | Shift-left scans in the IDE and CI, signed and attested artifacts at admission, inline inspection at runtime, continuous red teaming, posture management and compliance evidence in production. |
| **Same policy everywhere** | One `SecurityProfile` and one Rego bundle drive the CLI, the CI gate, Kubernetes admission and the runtime guard. |
| **No lock-in** | Apache-2.0. Strict about the trusted core: CNCF graduated projects such as Envoy, OPA, Kyverno, SPIFFE/SPIRE, Argo, OpenTelemetry and Falco. Open about detectors: any license-compatible project, sandboxed and admitted on Bench evidence. Standard outputs only: OCSF, SARIF, CycloneDX, OSCAL and OpenTelemetry. No new format ([ADR-0020](docs/adr/0020-standards-posture.md)). |

## How Cigua protects an agent

```mermaid
flowchart LR
  A["Agent<br/>(SPIFFE identity)"] --> GW["Envoy Gateway"]
  GW -->|ext_proc| G
  subgraph G["cigua-guard"]
    direction TB
    D["Decode · normalize · extract<br/>(gzip, obfuscation, images, PDFs, audio)"]
    DET["Detectors<br/>(plugins, measured by Bench)"]
    FLOW["Deterministic controls<br/>AgentPolicy · information flow · grants · plan"]
    APP["Human approval<br/>(single use, exact arguments)"]
    D --> DET --> FLOW --> APP
  end
  G --> BR["Credential broker<br/>short-lived, audience-bound"]
  BR --> UP["LLM / MCP / A2A upstream"]
  K["Kernel containment<br/>Tetragon · Falco · NetworkPolicy"] -. egress .- A
  G --> OUT["OCSF findings · coverage · audit log"]
```

- Every string in every message is inspected. Anything the guard cannot read
  is refused: compressed, oversized or unknown content, and media without an
  extractor ([ADR-0015](docs/adr/0015-inspect-by-default.md),
  [multimodal](docs/multimodal.md)).
- Untrusted content cannot choose or fill a privileged or data-sending tool
  call. Such calls need a human approval, or are blocked in strict mode.
- Agents hold no reusable secrets. The broker injects per-call credentials
  ([credentials](docs/credentials.md)).
- One command quarantines an agent everywhere
  (`cigua agent quarantine`).

## Capabilities

| Module | What you get | Status |
|---|---|---|
| **AI Gateway** | Envoy Gateway integration, authN, provider routing and failover (OpenAI, Azure OpenAI, Anthropic, Bedrock, Gemini/Vertex, Cohere, Mistral, self-hosted: [providers](docs/providers.md)), rate limits, per-route token budgets, token and cost metrics, MCP OAuth 2.1 enforcement point | ✅ |
| **Runtime Guard** | Prompt injection and jailbreaks, PII and secret redaction, malicious URLs, toxicity, command and SQL injection, grounding, topic guardrails, system-prompt leakage, exfiltration through rendered URLs, malicious, typosquatted and hallucinated package installs. Three modes: network (Envoy `ext_proc`), API (Scan API), local proxy. Streamed replies can be inspected in windows so tokens reach the user as they are checked. k-of-n detector ensembles per detection. ROT13 and reversed text are decoded when the text reads as encoded. Opt-in session assessment catches attacks that only show across turns: crescendo escalation, probing after blocks, slow exfiltration. Traffic the guard cannot read one way is refused, not guessed: ambiguous JSON-RPC envelopes, duplicate keys in a stream event, bad Bedrock event-stream frames, streams over the size and event limits | ✅ |
| **Cloud guardrails (optional)** | A Tier D plugin that calls Bedrock Guardrails, Azure AI Content Safety, Google Model Armor and OpenAI Moderation behind the same detector contract. Off by default, because it sends content out of the cluster; a failed backend is an error, not a clean result | ◐ tested against fakes, not live accounts |
| **Multimodal** | Images (OCR), audio (speech-to-text) and documents (PDF and Office, including hidden text) turned into text once, by sandboxed extractor plugins, so every detector covers them. Remote URLs are never fetched | ◐ mostly done |
| **Agent Security** | SPIFFE identities, `AgentPolicy` allowlists and argument constraints, information-flow control, task-scoped grants, plan conformance, human approvals (single use even under concurrent identical calls, at most 100 undecided per agent, API keys see only the agents they are bound to), credential broker, containment rendering (Tetragon, Falco, NetworkPolicy), kill switch, goal-hijack and memory-poisoning detection, MCP and A2A inspection | ◐ mostly done |
| **AI Supply Chain** | Pickle/model, MCP config, MCP tool-poisoning, Agent Skill and AGENTS.md scanning; model signing (OpenSSF layout); in-toto attestations; generated Kyverno admission policies; skill trust lifecycle | ✅ |
| **Red Teaming** | Attack library (multi-turn, encoded, multilingual, agentic, multi-agent), per-run canaries, custom targets plus Azure OpenAI, Bedrock, Gemini and Cohere, 0–100 risk score, PR gate on regression that also fails when probes could not reach the target, nightly Argo campaigns, garak integration | ✅ |
| **AI-SPM** | Discovery across Kubernetes, source trees, live traffic (OTel/eBPF) and cloud AI services on AWS, Azure and Google Cloud (Cloud Custodian); model registries as scan sources; posture rules, including known-vulnerable and malicious AI packages and MCP servers from an OSV feed; AI-BOM; PolicyReports; Falco runtime rules | ✅ |
| **Governance & compliance** | Control mapping (OWASP, MITRE ATLAS, NIST AI RMF, ISO 42001, EU AI Act, SOC 2), signed OSCAL evidence reports, AI system register with risk tiers, system cards, tamper-evident audit log. Evidence and named gaps, never a conformity claim | ✅ |
| **Search & activity** | Query language over every finding and decision, saved views, facets, OCSF/SARIF/CSV export, per-agent activity timeline, alert rules (Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub Issues, ServiceNow, webhook, CloudEvents) with delivery tracked per channel, retried with backoff and restored after a restart, and expiring suppressions | ✅ |
| **Console & integrations** | Built-in web console (`cigua ui`, Helm): a needs-attention overview with a setup checklist, global search, approvals (two-step for privileged tools, reason required to deny), alerts and suppressions, findings search with record pages, activity timelines, tool calls, kill switch, agents, routes with per-route coverage, inventory and asset pages, supply chain, threat intel, red teaming and the attack library, coverage, benchmarks, plugins, compliance evidence, filterable audit log, data sources; for every change other than an approval, the audited CLI command with its values filled in ([UX specification](docs/console-ux-spec.md)). Backstage plugin with the same tabs; SIEM pipelines for Splunk, Elastic, Datadog, Sentinel, SecOps and Security Lake ([integrations](docs/integrations.md)); OCSF CloudEvents, Prometheus metrics and alerts, Grafana, SARIF, PolicyReports | ✅ |
| **Developer surface** | CLI, pre-commit hooks, GitHub Actions (scan, red-team gate), GitLab, Azure DevOps, Jenkins, Bitbucket and Tekton wrappers with an installer that verifies the release checksum and its signature, Python Scan API client with LangChain, OpenAI Agents SDK, LiteLLM and Claude Agent SDK hooks (a redact verdict is never read as allow; `fail_open` covers outages only), local guard for AI coding assistants, Cigua MCP server | ✅ |

Full parity checklist with the engine behind each feature:
[docs/feature-map.md](docs/feature-map.md).

## See it in action

Every image below is real output from this repository, recorded against the
actual binaries and detector plugins.

### Web console: approvals, findings, coverage, evidence

`cigua ui` (or `console.enabled=true` in Helm) shows:
- which detections meet their measured target and which are gaps;
- what the guard decided, and why, for each agent;
- who is quarantined;
- which tools agents call, and how each gateway route is protected;
- what enters the supply chain, and which packages match a known advisory;
- what the compliance evidence and the audit log say.

Every list filters (search, selects, chips) and every table downloads as
CSV or JSON with the rows the filters match.

Approvers decide held tool calls there:
- a denial needs a reason, and it is recorded with the approver's name;
- a call to a tool its AgentPolicy classes `privileged` is approved in two
  steps, so the approver reads the exact arguments once more;
- the page can reload itself while nothing is waiting.

Approving and denying are the console's only actions. For every other
change (quarantine an agent, remove a suppression, report a false positive)
the page shows the audited CLI command with its values filled in and quoted
for the shell. A mistyped search field gets a "did you mean", and on a
narrow screen the navigation folds behind a Menu toggle. All of it works
without JavaScript.

The screenshots are the console
against `examples/guard/config`, the committed Bench scorecards, a
compliance report and an audit log written by the CLI, and approvals from a
stand-in Scan API.

<img src="docs/assets/console-overview.png" alt="Cigua console overview: needs attention, coverage, posture, red-team risk, gaps to close" width="900">

<details>
<summary>More console pages: approvals, alerts and suppressions, tool calls, routes, supply chain, threat intel, detectors and coverage, an agent policy, compliance evidence</summary>

<img src="docs/assets/console-approvals.png" alt="Approvals inbox with arguments, digests and recent decisions" width="900">
<img src="docs/assets/console-alerts.png" alt="Alert rules, firing first, and active suppressions" width="900">
<img src="docs/assets/console-tool-calls.png" alt="Tool calls by tool, server and agent, with blocked and held counts" width="900">
<img src="docs/assets/console-routes.png" alt="Gateway routes with per-route coverage and the settings that weaken them" width="900">
<img src="docs/assets/console-supply-chain.png" alt="Supply chain: admission policies, skill trust decisions, artifacts" width="900">
<img src="docs/assets/console-intel.png" alt="Threat intel: cached advisories, malicious packages first" width="900">
<img src="docs/assets/console-detectors.png" alt="Detectors and coverage with filters" width="900">
<img src="docs/assets/console-agents.png" alt="An agent policy with its quarantines and grants" width="900">
<img src="docs/assets/console-compliance.png" alt="Compliance evidence: controls with evidence and named gaps" width="900">

</details>

### Agent security: a goal hijack hidden in a tool result is blocked

An agent fetches a web page that contains hidden instructions. Cigua
inspects the **tool result** before the agent's model sees it, blocks the
hijack, lets the clean page through, and enforces the agent's `AgentPolicy`
on every tool call.

<img src="docs/assets/agents.gif" alt="Agent security demo: MCP tool calls and results through the Cigua guard" width="900">

### Shift-left: catch poisoned agent tooling before it ships

`cigua ci` scans MCP client configs, MCP tool manifests, Agent Skills,
AGENTS.md, system prompts and model files. It uploads SARIF to code scanning
and fails the build on the profile's gate.

<img src="docs/assets/scan.png" alt="cigua ci output on a vulnerable agent repository" width="900">

### Continuous red teaming with a risk score

Each run uses fresh canaries, and the attacks are judged by the same
detectors as the runtime guard. The score gates pull requests against the
main-branch baseline. The red team also reports real gaps; here it found
leetspeak-encoded injection, since closed by the normalization pre-pass.

<img src="docs/assets/redteam.png" alt="cigua redteam run output with risk score" width="820">

### AI inventory and posture

Discover models, MCP servers, skills, agents and endpoints, then evaluate
posture rules. In a cluster, the operator keeps `AIAsset` resources and
PolicyReports up to date.

<img src="docs/assets/posture.png" alt="cigua inventory and posture output" width="900">

## Quick start

For a guided walk-through of each task, see the [user guides](docs/guides/).
They are also published, with the rest of `docs/`, as a documentation site
([ADR-0034](docs/adr/0034-documentation-site.md)).

**Scan a repository (one minute):**

```sh
make build                                         # needs Go ≥ 1.21 (fetches the pinned toolchain)
./bin/cigua ci examples/vulnerable-agent-repo    # fails: pickle RCE, poisoned MCP, malicious skill
./bin/cigua ci examples/clean-agent-repo         # passes
./bin/cigua intel sync --path . && ./bin/cigua posture --path .   # vulnerable or malicious AI packages, MCP servers
```

**See what is covered, and open the console:**

```sh
./bin/cigua coverage                                  # per detection: deterministic, measured, below target, or a gap
./bin/cigua ui --config examples/guard/config         # prints a one-time http://127.0.0.1:8090/?token=… link
```

**Run the runtime guard locally with real detectors:**

```sh
hack/demo/start-stack.sh      # Coraza+CRS, Presidio + HF models, mock LLM/MCP, local guards
hack/demo/guard-demo.sh       # prompt injection, PII redaction, command injection, topics
hack/demo/agent-demo.sh       # MCP goal hijack, AgentPolicy, zero trust
```

**Install on Kubernetes:**

```sh
# plugins.tls is on: install cert-manager and csi-driver-spiffe first (docs/install.md#plugin-mtls),
# or add --set plugins.tls=false on a development cluster
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
kubectl apply -f deploy/gateway/envoy-gateway/gateway.yaml    # Envoy Gateway + ext_proc guard
# agent identity needs ext_proc mTLS (docs/install.md#guard-edge-mtls):
#   --set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=spiffe://<trust domain>/...
# optional console behind your gateway's OIDC (only the gateway may reach it):
#   --set console.enabled=true --set console.approverGroups=security-oncall
#   search and timelines: --set store.enabled=true --set console.queryKeySecret=NAME
# upgrading: apply the CRDs first, then helm upgrade (the chart refuses otherwise)
#   kubectl apply -f deploy/helm/cigua/crds
```

CRDs are `cigua.dev/v1beta1`; `v1alpha1` files still load, with a
deprecation warning ([compatibility and upgrades](docs/compatibility.md)).

**Protect a CI pipeline:**

```yaml
- uses: ayege/cigua/actions/scan@<sha>        # SARIF + gate
- uses: ayege/cigua/actions/redteam@<sha>     # risk-regression gate on preview envs
  with: {target: "${{ env.PREVIEW_URL }}/v1", baseline: baseline/redteam-report.json}
```

The red-team gate fails when probes could not reach the target (a wrong
key, throttling, a 5xx), instead of scoring them as resisted attacks; allow
some with `max-probe-errors`. Templates for GitLab, Azure DevOps, Jenkins,
Bitbucket and Tekton are in [`actions/`](actions/); they install the CLI
with `actions/install-cigua.sh`, which checks the archive against the signed
release checksums.

**Produce compliance evidence:**

```sh
./bin/cigua compliance report --framework eu-ai-act   # OSCAL assessment results: evidence or a named gap per control, signed
```

**Develop:**

```sh
make ci            # vet, arch-lint, maturity-gate, fuzz-gate, sdk-check, build, tests
make lint          # golangci-lint (depguard layer rules, gosec)
make policy-test   # Rego unit tests
make coverage      # coverage ratchet (core, adapters)
make fuzz          # fuzz parsers of untrusted input
make bench-gate    # Cigua Bench regression gate (Coraza + built-in scanners)
make docs-test     # run every user guide end to end and check its output
make docs-serve    # preview the documentation site at http://127.0.0.1:8000 (MkDocs, via uv)
make plugin-images  # build the modelscan and picklescan plugin images (Docker)
make proto         # regenerate gRPC stubs (buf)
make proto-breaking  # buf breaking against the base branch
make vuln          # govulncheck on the shipped binaries
make build-fips    # FIPS 140-3 build (make test-fips runs the tests against it)
```

## Architecture

```mermaid
flowchart LR
  subgraph dev["Shift-left"]
    CLI["cigua CLI<br/>pre-commit · CI action"]
    LG["Local guard<br/>AI coding assistants"]
    MCPS["Cigua MCP server"]
    UI["Web console<br/>cigua ui"]
  end

  subgraph core["Cigua engine (stdlib-only core)"]
    UC["Use cases<br/>inspect · extract · scan · admit<br/>decide tool call · red team · posture · compliance"]
    OPA["OPA / Rego bundle"]
  end

  subgraph k8s["Kubernetes"]
    GW["Envoy Gateway"] -->|ext_proc| GUARD["cigua-guard<br/>+ Scan API"]
    BR["cigua-broker"]
    OP["cigua-operator"]
    WK["cigua-worker"]
    CON["cigua-console"]
    KY["Kyverno<br/>(generated policies)"]
    SP["SPIRE"]
  end

  subgraph plugins["Plugins (out of process, sandboxed)"]
    D1["Detectors: Coraza + CRS · Presidio + HF"]
    D2["Extractors: Tika · Tesseract · faster-whisper"]
    D3["Scanners: garak · ModelScan · pickle · agent-config"]
  end

  OUT["SIEM / OTel · Prometheus · PolicyReports<br/>SARIF · CycloneDX AI-BOM · OSCAL"]

  CLI & LG & MCPS & UI --> UC
  GUARD & OP & WK --> UC
  UC --> OPA
  GUARD --> D1 & D2
  GUARD --> BR
  WK --> D3
  OP --> KY
  CON --> GUARD
  SP -. identity .-> GW
  GUARD & WK & OP --> OUT
```

- **Clean architecture.** The core imports only the Go standard library,
  enforced in CI. Envoy, Kubernetes, OPA and the plugins are adapters around
  it.
- **Strict trusted core, open detectors.** A CI maturity gate allows only
  CNCF graduated dependencies in the core (incubating only with an ADR).
  Detectors, extractors and scanners are untrusted plugins: sandboxed,
  digest-pinned, conformance-tested and measured, with support tiers and a
  deprecation policy ([ADR-0019](docs/adr/0019-plugin-lifecycle.md)).
- **Fail closed where it matters.** Tool calls, tool results and anything
  unreadable fail closed. Chat traffic follows the profile's failure mode.
- **A binding security baseline.** New features must meet 20 rules
  ([ADR-0012](docs/adr/0012-expansion-security-baseline.md)):
  - hostile bytes are parsed only in sandboxes;
  - every parser is fuzzed;
  - no content leaves the cluster by default;
  - credentials are short-lived;
  - policy is signed;
  - the audit log is tamper-evident.

Details: [architecture](docs/architecture.md) · [C4 model](docs/c4-model.md) ·
[ADRs](docs/adr/) · [threat model](docs/threat-model.md) ·
[strategy](docs/strategy.md).

## Standards and integrations

| Area | Supported |
|---|---|
| LLM APIs | OpenAI Chat Completions and embeddings, Open Responses, Azure OpenAI deployments, Anthropic Messages (also on Vertex), Bedrock Converse and InvokeModel (including the binary event stream), Gemini and Vertex `generateContent`, Cohere v2, SSE and NDJSON streams, any OpenAI-compatible endpoint ([providers](docs/providers.md)) |
| Agent frameworks | LangChain and LangGraph, OpenAI Agents SDK, LiteLLM, Claude Agent SDK, LlamaIndex, Google ADK, Semantic Kernel, CrewAI, AutoGen/AG2, goose (configuration), any Python tool function (hooks in the Python SDK) |
| CI systems | GitHub Actions, GitLab CI, Azure DevOps, Jenkins, Bitbucket Pipelines, Tekton |
| SIEM, ticketing and on-call | Splunk, Elastic, Datadog, Microsoft Sentinel, Google SecOps, Amazon Security Lake (OTel Collector pipelines); Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub Issues, ServiceNow ([integrations](docs/integrations.md)) |
| Agent protocols | Model Context Protocol (MCP, with OAuth 2.1), Agent2Agent (A2A), Agent Skills, AGENTS.md |
| Gateways | Envoy Gateway (validated), standalone Envoy; agentgateway, Agent Router and Istio ambient via `ext_proc` |
| Identity & policy | SPIFFE/SPIRE, JWT and OIDC (via gateway), OPA/Rego, Kyverno `ImageValidatingPolicy`, RFC 8693 token exchange |
| Supply chain | cosign/Sigstore, in-toto/DSSE, OpenSSF model signing, SLSA provenance |
| Findings & evidence | OCSF 1.8, CloudEvents 1.0, SARIF 2.1.0, Kubernetes PolicyReports, CycloneDX 1.7 ML-BOM, OSCAL 1.1 assessment results |
| Frameworks mapped | OWASP Top 10 for LLM Applications 2025 and 2026, OWASP Top 10 for Agentic Applications, MITRE ATLAS (2026.11), NIST AI RMF, ISO/IEC 42001, EU AI Act |
| Operations | Prometheus, Grafana, OpenTelemetry, Falco, Tetragon (rendered policies), Argo Workflows, KEDA, Knative Eventing, Backstage, Cloud Custodian |

## Enterprise readiness

- **Secure supply chain for Cigua itself:**
  - SHA-pinned CI actions;
  - gosec and dependency maturity gates;
  - cosign keyless-signed images, SLSA build provenance and SBOMs;
  - digest-pinned release values (`values-digests.yaml`, `requireDigest`);
  - govulncheck on every shipped binary in CI;
  - build tools pinned to versions, not `@latest`;
  - an installer that refuses an archive whose checksum or signature does
    not verify;
  - FIPS 140-3 builds (`make build-fips`);
  - OpenSSF Scorecard.

  See the [security self-assessment](docs/security-self-assessment.md).
- **Kubernetes-native operations:**
  - CRDs (`SecurityProfile`, `AgentPolicy`, `AgentQuarantine`, `ScanPolicy`,
    `RedTeamCampaign`, `AIAsset`, ...);
  - hot-reloaded guard configuration;
  - least-privilege RBAC generated from code;
  - NetworkPolicies that cut detector egress;
  - a console that reads everything and changes one thing: an approver's
    decision on a held tool call;
  - versioned APIs with a written
    [compatibility, deprecation and upgrade policy](docs/compatibility.md),
    and `buf breaking` on the plugin contract in CI.
- **Highly available:**
  - guard replicas share approvals, grants, grant counters and the kill
    switch through Kubernetes resources, with compare-and-swap so nothing is
    used twice ([ADR-0027](docs/adr/0027-shared-guard-state.md));
  - with `guard.flowStore.backend: jetstream`, they share information-flow
    state and plans through NATS JetStream key-value (NATS 2.14 or later;
    [ADR-0041](docs/adr/0041-shared-flow-state.md)). The default is memory,
    which needs one replica;
  - PodDisruptionBudgets, topology spread and optional autoscaling;
  - fail closed when no guard answers.

  See [operations](docs/operations.md) (SLOs, runbooks, key rotation,
  backups, air-gapped installs); open production gaps are in the
  [backlog](docs/backlog.md).
- **Observable and auditable:**
  - verdict, detection, latency, token and cost metrics; alert rules;
    Grafana;
  - OCSF findings to your SIEM;
  - a hash-chained audit log of approvals, grants and quarantines;
  - alert delivery recorded per rule and channel in the decision log.
- **Measured:** [Cigua Bench](docs/bench.md) publishes detector and scanner
  scorecards ([baseline](bench/reports/2026-12-02-baseline.md),
  [after fixes](bench/reports/2026-12-02-after-fixes.md)) and gates
  regressions in CI.
- **Tested end to end**, against real infrastructure:

| Suite | Proves |
|---|---|
| `go test ./cmd/cigua -run TestPhase2ExitCriterion` | A malicious pickle or poisoned MCP config fails CI |
| `hack/e2e/phase3-admission.sh` | Kyverno on kind denies unsigned, unscanned and failed-scan model images; the ScanPolicy CRD refuses an ambiguous keyless identity (`crd-rules.sh`) |
| `go test ./adapters/inbound/guard -run 'Bypasses'` · `make fuzz` | 54 inspection-bypass regressions stay closed; a marker in any string of any JSON body reaches a detector or the body is refused (`FuzzCanary`) |
| `hack/e2e/phase4-guard.sh` | All 8 runtime detection types through real Envoy and real detectors; no compressed-body bypass; exfiltration and typosquat blocking (16 checks) |
| `hack/e2e/phase5-agents.sh` | Goal hijack via MCP tool result blocked; approvals; zero trust |
| `go test ./internal/wiring -run TestFlowControlHoldsWhenDetectionMisses` | With no detectors at all, an injection in an MCP tool result still cannot drive an egress call (information-flow control) |
| `go test ./internal/wiring -run TestFlowControlHoldsOnTheScanAPI` | The same on the SDK path: a tool result sent to `POST /v1/scan` taints the session, and a key cannot record content for another agent |
| `hack/e2e/sdk-flow.sh` | Real guard with no detectors, driven by the Python SDK: a tool result or retrieved text taints the session and the call it drives is held by flow control, also when the value is reformatted or encoded; sub-agents inherit the parent's taint; approvals are per session and a denial stands; explained mode; a padded session fails closed (20 checks) |
| `go test ./internal/wiring -run 'TestProvenanceEveryEntryPath\|TestFlowExplainedModeEndToEnd'` · `make fuzz` (`FuzzFlowAssess`) | Tool output in every wire format (OpenAI, Anthropic, Responses, Gemini, Bedrock, Cohere documents, MCP) taints the session; user text and assistant history do not; in `explained` mode a value the user never gave is held; a flow store error or a full session fails closed for any input |
| `hack/e2e/phase17-containment.sh` | Real guard binary: flow control with no detectors, task grants, the kill switch stops an agent in well under 5 s, every change audited; Tetragon on kind accepts the rendered containment policies |
| `hack/e2e/phase6-redteam.sh` | Red-team PR gate fails on risk regression; nightly CronWorkflow |
| `hack/e2e/phase7-posture.sh` | AIAssets and PolicyReports on kind; AI-BOM; Falco rules |
| `hack/e2e/phase8-helm.sh` | Helm install; Envoy Gateway → guard → detectors in-cluster |
| `hack/e2e/state-shared.sh` | Two guard replicas on kind share state: an approval requested on one, decided on the other, is used once; a quarantine reaches the other replica in under a second; `maxCalls` holds across both |
| `hack/e2e/phase15-multimodal.sh` | Through real Envoy: an image with a rendered injection and a PDF with white-text instructions are blocked (`CG-PI-004`, `CG-PI-005`), benign media passes; a spoken injection is blocked through the Scan API |
| `hack/e2e/phase20-compliance.sh` | Signed, schema-valid OSCAL report for the EU AI Act; every control has evidence or a named gap; a tampered audit record is detected |
| `go test ./adapters/inbound/guard -run TestGuardSessionCrescendo` · `hack/e2e/phase18-session.sh` | A 6-turn crescendo that passes every single-turn check is blocked by turn 4; probing after blocks is stopped per session and per identity; slow exfiltration is blocked; the decision log holds no content (14 checks) |
| `hack/e2e/siem.sh` | One OCSF finding reaches the Splunk, Elastic and Datadog intake APIs through the OTel Collector pipelines (fakes; runs in CI, not yet run locally) |
| `hack/e2e/upgrade.sh` | Helm upgrade from the previous release to the working tree on kind: objects from before read at `v1beta1` and `v1alpha1`, the operator renders them, storage migration, rollback (`compat` workflow on Kubernetes 1.35–1.37; not yet run) |
| `go test ./internal/wiring -run TestChaos` | A real gRPC detector made slow, failing, killed and restarted: tool calls block, chat does not, every inspection ends within 2 s, detection resumes |
| `actions/tests/install_test.sh` · `actions/tests/templates_test.sh` | The installer installs nothing when the checksum or its signature does not verify; the CI templates check the installer against a pinned SHA-256 (no network) |
| `hack/chart-crd-guard-test.sh` | The chart refuses `helm upgrade` over CRDs that do not serve `v1beta1` and prints the fix |
| `hack/e2e/gateway-inputs.sh` | Standalone Envoy 1.40.2 and Envoy Gateway v1.10.0: a client's `x-cigua-route` and `x-cigua-peer` change no decision, the route and server come from Envoy's attributes, and a caller without the gateway's certificate cannot open ext_proc (ADR-0042, ADR-0043; run by hand, B242) |
| `hack/chart-extproc-tls-test.sh` | The guard's ext_proc is plaintext and trusts no peer by default; `guard.extprocTLS` serves mTLS with `-gateway-id`, and the chart refuses it without a gateway id (ADR-0042) |
| `hack/chart-policy-bundle-test.sh` | The chart refuses a policy bundle ConfigMap without a public key (unless `allowUnsigned`), mounts the bundle the operator verified, and rolls the guard and operator when the key changes (ADR-0045) |
| `hack/chart-plugin-tls-test.sh` | Plugins get their own service account and X.509-SVID, the guard pins each plugin's SPIFFE id, plugins accept only the guard and the Bench job, and the guard's egress is limited (ADR-0046) |
| `hack/chart-netpol-test.sh` | The guard's NetworkPolicy admits ext_proc only from the gateway's proxies, narrows the Scan API when asked, and the chart refuses an empty gateway list |
| `hack/chart-flow-store-test.sh` · `go test ./adapters/outbound/flowstore/jetstream` | `guard.flowStore.backend: jetstream` renders the flags, Secrets and NATS egress, and the chart refuses it without a URL or HMAC key; the JetStream store passes the flow-store contract against an embedded NATS server, two replicas' concurrent records union, and a lost, older or forged record fails closed (ADR-0041) |
| `go test ./adapters/inbound/console` | Console: sign-in, CSRF and approver checks; a denial needs a reason; a privileged call takes two steps; values in copied commands are quoted for the shell; downloads never carry arguments or credentials |
| `hack/eval/agentdojo` (`uv run python replay.py`, `make agentdojo-gate`, `uv run --group dev pytest`) | AgentDojo replay through a real guard with no detectors: a scripted, fully hijacked agent replays each task's ground truth through the Scan API path; on the dev split, flow control with auto-deny leaves 6 of 152 replayable attacks scored as successes (all from calls held but never run), against 142 of 152 with no guard; `--flow-match explained` lets no attacker privileged or egress call run; two replays write the same bytes; the gate fails on any regression against the committed baseline |
| `hack/e2e/lifecycle.sh` | Detector lifecycle with real binaries: a shadow disagreement is recorded with no prompt content, `shadowPercent` samples, `bench check` records a regression, feedback on the worker is masked, reviewed by an approver and exported as a failing suite (16 checks) |

## Status

Cigua is **pre-1.0**: it is not yet published or production-hardened.
Progress per phase, with evidence, is in the [roadmap](docs/roadmap.md).

**Done:**
- Phases 0–8: engine, shift-left, admission, runtime guard, agent security,
  red teaming, posture, console and shipping.
- Phase 9: Bench, done for the reference plugins.
- Phase 20: compliance evidence.
- Phase 10 bypass fixes.
- A black-box test on 2026-12-02 found about 70 inspection bypasses. All are
  closed and kept as regression tests
  ([ADR-0015](docs/adr/0015-inspect-by-default.md)).
- Shared guard state across replicas: approvals, grants and quarantines
  ([ADR-0027](docs/adr/0027-shared-guard-state.md)). Flow state and plans are
  shared through NATS JetStream when you opt in
  ([ADR-0041](docs/adr/0041-shared-flow-state.md), built 2026-12-07; off by
  default).
- Windowed inspection of streamed replies, opt-in per profile
  ([ADR-0031](docs/adr/0031-windowed-streaming-inspection.md)), tested end to
  end through Envoy.
- Bench threshold sweeps (`--sweep`, `--max-fpr`) and k-of-n ensembles
  (`minDetectors`).
- Opt-in translation pass for non-English prompts in ml-detectors
  ([ADR-0032](docs/adr/0032-translation-pass.md)).
- Alerting and suppressions over the store
  ([ADR-0030](docs/adr/0030-alerting-and-suppression.md)).
- Detector lifecycle ([ADR-0035](docs/adr/0035-detector-lifecycle.md)):
  - reviewed feedback becomes regression tests (`cigua feedback`);
  - nightly quality checks alert on a regression (`cigua bench check`);
  - candidate detectors run in shadow mode before they replace a live one,
    on a sampled share of traffic (`shadowPercent`);
  - feedback cases can live on the store-mode worker (`/v1/feedback`,
    `cigua feedback --api`), with names and places masked by Presidio when
    a masking endpoint is set;
  - a gated retraining cycle in `cigua-models` (`make cycle`).

- Session assessment across turns
  ([ADR-0036](docs/adr/0036-session-assessment.md), Phase 18 started):
  crescendo escalation (`CG-MT-001`), probing after blocks (`CG-MT-002`)
  and slow exfiltration (`CG-EXF-003`), opt-in per profile.

- Console pages that say what to do next
  ([ADR-0033](docs/adr/0033-console-pages-and-api-tokens.md) item 13, from
  the [UX specification](docs/console-ux-spec.md)): a reason to deny, two
  steps to approve a privileged tool call, prefilled CLI commands, search
  hints, a navigation that folds on small screens.
- A pre-production review of Phase 11 and the code around it. Its fixes
  include:
  - a tool call posted to a provider path no longer skips tool-call policy;
  - text inside a tool result can no longer pass as system instructions;
  - the red-team gate no longer passes when nothing was tested;
  - a single-use approval can no longer be used by concurrent identical
    calls;
  - the Python SDK no longer reads an unknown reply, or a redact verdict,
    as allow;
  - the installer and CI templates verify what they download.

  The full list is in the [changelog](CHANGELOG.md).

**Mostly done:**
- Phase 11, vendor integrations
  ([ADR-0037](docs/adr/0037-vendor-integrations.md)). Everything planned is
  built: provider formats and red-team targets; SIEM pipelines; ticketing
  and on-call channels; hooks for nine agent frameworks; CI wrappers; model
  registries (Hugging Face, MLflow, Kubeflow, OCI); Cloud Custodian policies
  for AWS, Azure and Google Cloud; an OpenAPI description of the Scan API
  with generated Go, TypeScript and Python clients; an optional cloud
  guardrail plugin. It is tested against fakes: nothing has run against a
  live vendor account, and the Sentinel, Security Lake and Azure/GCP
  Custodian files were checked statically only
  ([backlog](docs/backlog.md) B30, B32, B33).
- Phase 15, multimodal. Open: the VLM captioner, C2PA, and the end-to-end
  test through Envoy.
- Phase 17, agent credentials and containment, including information-flow
  control. Open: the end-to-end test on kind with SPIRE, Tetragon and the
  broker; an end-to-end test of flow state shared across guard replicas on
  a NATS cluster (B301; the store is built, [ADR-0041](docs/adr/0041-shared-flow-state.md)).
- The AgentDojo readiness plan: information-flow control works on the SDK
  path; approvals are bound to the session; flow state and plans sit behind
  ports and fail closed ([ADR-0040](docs/adr/0040-flow-state-behind-ports.md));
  a strict `flow.match: explained` mode; a typed Rego contract; a
  model-free AgentDojo replay. Open: the live model runs, which wait on
  pre-registered models and a second review of the tool classes.

**Started:**
- Follow-up of the hardening review of 2026-12-04
  ([session record](docs/sessions/2026-12-04-hardening-review.md)). The review
  mapped a year of research to the code. The small fixes shipped on
  2026-12-06: approver keys can no longer act for an agent, duplicate API
  keys stop the guard, two more agent credential headers are removed, a
  grant's last call is spent once, admission and keyless signer checks fail
  closed, argument patterns must match the whole value, an unknown flow mode
  is refused, every fuzz target runs, and the
  chart gives the guard a NetworkPolicy. The medium fixes followed on the
  same day: replies that are not strict JSON are refused, SSE is framed as
  browsers frame it, every tool-call shape is authorized, provider-run tool
  results taint the session, destinations are read as URL clients read
  them, approval hashes keep exact numbers, plugin replies are validated
  and only the guard redacts, and the pickle scanner models the stack and
  reports what it could not read. On 2026-12-07 the modelscan image gained
  the extras it needs for Keras, HDF5 and SavedModel files, feedback masks
  from spans, and the scanners stop skipping concatenated streams, large
  JSON and unparsed pickles. The pickle scanner reads numbers as the
  unpickler does (`I0x1` stopped the walk before a global) and walks a
  model file that starts with any pickle opcode. A broker error no longer reaches the agent,
  and admission refuses a malformed digest. Two maintainer decisions
  followed on 2026-12-07: a request that offers a provider-run egress tool
  (web search, web fetch, remote MCP) is decided by AgentPolicy and flow
  control before it reaches the provider (ADR-0016 amendment 3), and the
  operator reads policy objects only from the policy namespaces
  ([ADR-0047](docs/adr/0047-policy-namespaces.md)). The rest of the code
  items followed the same day: forms, deep JSON, tunnels and every
  `Content-Encoding` line at the parser; Unicode-defined invisible and
  look-alike sets and one normalizer; capped request values; A2A ids bound
  to their identity ([ADR-0048](docs/adr/0048-a2a-ids-bound-to-identity.md));
  validated SPIFFE ids, bounded CRDs and namespaced operator RBAC; plugins
  that read all of their input; the OWASP LLM Top 10 2026 in the catalog;
  and `guard.identityHeader` off by default. Wave 2 started the same day:
  policy directories and ConfigMap bundles are verified against a signed
  manifest before they compile
  ([ADR-0045](docs/adr/0045-signed-policy-bundles.md)); the session id comes
  from a signed SDK claim, the gateway or the API key, not from the agent,
  and so does a sub-agent's parent session and a plan's session
  ([ADR-0044](docs/adr/0044-session-identity.md)); and plugins are reached
  over mTLS by default and can report what they did not inspect
  ([ADR-0046](docs/adr/0046-plugin-output-is-untrusted.md)); the guard's
  ext_proc edge takes identity only from an mTLS-authenticated gateway
  ([ADR-0042](docs/adr/0042-authenticated-guard-edge.md)), and the route
  and MCP server from Envoy's own routing
  ([ADR-0043](docs/adr/0043-policy-inputs-from-the-gateway.md)); egress
  entries can be scoped to a path or tenant, written files carry taint,
  and encrypted reasoning items are bound to their session
  ([ADR-0049](docs/adr/0049-reasoning-items-bound-to-session.md)); a
  red-team campaign runs only listed images by digest, in listed
  namespaces, without a service account token
  ([ADR-0051](docs/adr/0051-campaign-images-and-namespaces.md)). Of the
  review's 67 gaps, two remain, both waiting on upstream releases (B176,
  B201). 31 items are open
  ([backlog](docs/backlog.md#hardening-review-2026-12-04)), 29 of them
  follow-ups (B218–B247); the decisions they wait on are listed there.
  ADR-0042 to ADR-0046 and ADR-0049 are accepted; SEC-22, SEC-23 and SEC-27
  are proposed.
- Phase 14, v1.0 hardening
  ([ADR-0038](docs/adr/0038-api-versions-and-compatibility.md)):
  - CRDs at `cigua.dev/v1beta1` (`v1alpha1` still served);
  - a [compatibility and upgrade policy](docs/compatibility.md);
  - `buf breaking` in CI;
  - Helm upgrade and rollback e2e on Kubernetes 1.35–1.37, not yet run;
  - a chaos test of detector failure modes;
  - FIPS 140-3 builds.

  The audit, Scorecard, OSS-Fuzz, the Sandbox application and the v1.0.0 tag
  need a public repository.

**Known gaps:** we list these rather than hide them.
- **Prompt injection is still below target on one external suite.**
  ml-detectors 0.4.0 adds Cigua's own open model (Apache-2.0, trained in
  `cigua-models`) to the ensemble: on deepset-pi F1 rose from 0.65 to 0.91
  (recall 0.48 to 0.83), gandalf stays at 1.00, and both meet the target. On
  jailbreak-cls it flags 2 of 123 benign prompts (FPR 0.016, target 0.01),
  the same two as 0.3.0, so `cigua coverage` and the console show
  `below-target`. The model is not published yet: run it with
  `CIGUA_MODEL_PI3=<model dir>`; without it the plugin is 0.3.0.
- Non-English prompts: the injection classifiers catch attacks in other
  languages but flag 36% of benign non-English prompts. The opt-in
  translation pass (`CIGUA_TRANSLATE=1`,
  [ADR-0032](docs/adr/0032-translation-pass.md)) cuts that to 4% at the same
  recall. It translates only messages the classifiers would flag, so benign
  non-English prompts stay fast (p50 79 ms), but a flagged one takes about
  0.7 s more on CPU (0.3 s with the CTranslate2 int8 model,
  `CIGUA_MODEL_MT_CT2`), and a mistranslation can hide an attack.
- Windowed streaming ([ADR-0031](docs/adr/0031-windowed-streaming-inspection.md))
  is opt-in. Text released before a late detection has already reached the
  client. Profiles that cannot accept this keep the default, buffered mode.

Open decisions are in the
[backlog](docs/backlog.md#decisions-decided-2026-12-07); a
recommendation for each, and a work prompt per backlog item group, is in
[backlog-prompts](docs/backlog-prompts.md).

**Next:**
- The [backlog](docs/backlog.md): open items deferred with context, such as
  the prompt-injection labeling decision and the v3 model regressions.
- The [roadmap](docs/roadmap.md) to v1.0 (Phases 9–14).
- The [expansion plan](docs/expansion-plan.md): RAG and data security,
  detection and response, privacy, workforce AI and fleet.

## Documentation

| Guide | |
|---|---|
| [Install](docs/install.md) · [FAQ](docs/faq.md) | How to install; short answers on requirements, data, detection quality and comparisons with other tools |
| [**User guides**](docs/guides/) | Step-by-step, tested guides for using Cigua: get started, CI, runtime guard, agents, red teaming, posture, console, compliance, threat intel, writing a detector plugin |
| [Brand](docs/brand.md) | Name, logo, color system and design tokens |
| [Strategy](docs/strategy.md) | Positioning and answers to the hard questions: detection quality, maintenance, standards, the maturity rule, competition |
| [Architecture](docs/architecture.md) · [C4 model](docs/c4-model.md) | Layers, single sources of truth, contracts; context, containers, components, dynamic views and deployment, checked against the code |
| [Runtime guard & gateway](docs/runtime-guard.md) · [Multimodal](docs/multimodal.md) | Modes, protocols, encodings, built-in detectors, extraction, actions, limits, gateways |
| [Agent security](docs/agent-security.md) · [Credentials](docs/credentials.md) | Identity, tool policy, approvals, information-flow control, grants, plans, kill switch, containment, credential broker |
| [Providers](docs/providers.md) · [Integrations](docs/integrations.md) | LLM providers and wire formats; SIEM pipelines, alert channels, framework hooks, generated Scan API clients, model registries, CI systems, cloud guardrails |
| [Console](docs/console.md) | Built-in web console: local and Helm, every page, sources and flags, security model |
| [Console UX specification](docs/console-ux-spec.md) | Workflows, every screen with its layout, states, edge cases and on-screen text, and a component inventory, for wireframes and front-end work |
| [Compliance](docs/compliance.md) | Control frameworks, evidence, OSCAL reports, AI system register, system cards, audit log |
| [Search](docs/query.md) | Query language, fields, saved views, CLI and Scan API, store and retention, alerts and suppressions |
| [Operations](docs/operations.md) · [Compatibility](docs/compatibility.md) | HA, SLOs, runbooks, key rotation, backups, load baseline; API versions, deprecation and upgrades |
| [Security-critical code](docs/security-critical-code.md) and [review checklist](docs/review-checklist.md) | Invariants per security-critical area, owners and how to review changes to them |
| [How Cigua stays current](docs/threat-intel.md) | Threat data versus detection logic, the threat-intel cache, and how vulnerable, malicious, typosquatted and hallucinated packages are detected |
| [Red teaming](docs/red-teaming.md) · [Inventory & posture](docs/inventory-posture.md) | Attack library, gates, scheduling; discovery, posture rules, threat intel, AI-BOM, Falco |
| [Cigua Bench](docs/bench.md) · [baseline results](bench/reports/2026-12-02-baseline.md) | Detector and scanner scorecards |
| [Feature map](docs/feature-map.md) · [Roadmap](docs/roadmap.md) · [Expansion plan](docs/expansion-plan.md) · [Backlog](docs/backlog.md) · [Changelog](CHANGELOG.md) | Parity, plans, deferred items and every change |
| [Threat model](docs/threat-model.md) · [ADRs](docs/adr/) · Session records: [phases 0–14](docs/sessions/2026-12-01.md), [expansion](docs/sessions/2026-12-02-expansion.md), [black-box test and gap closure](docs/sessions/2026-12-02-gap-closure.md), [hardening review](docs/sessions/2026-12-04-hardening-review.md) | Security design, decisions, open items |

<details>
<summary>Repository layout</summary>

```
contracts/   gRPC plugin contract (Detector, Extractor, TargetAdapter), OCSF profile, pinned standards
catalog/     detection taxonomy, control mappings (OWASP LLM / Agentic, MITRE ATLAS, OCSF, frameworks), LLM provider catalog
core/        domain, use cases, ports: standard library only
adapters/    inbound (CLI, ext_proc, Scan API, proxy, operator, events, web console), outbound, presenters
actions/     GitHub Actions (scan, red-team gate), CI templates (GitLab, Azure DevOps, Jenkins, Bitbucket, Tekton), verified installer
cmd/         cigua, cigua-guard, cigua-operator, cigua-worker, cigua-broker
api/         CRD types (cigua.dev/v1beta1; v1alpha1 served, deprecated)
policies/    Rego bundle; JSON Schemas of typed rule inputs (generated from Go types)
plugins/     reference detector, extractor and scanner plugins (+ optional cloud-guardrails, Tier D)
redteam/     attack library
bench/       Cigua Bench: suites, scorecards, baseline reports
sdk/         Python plugin SDK and framework hooks; generated Scan API clients (Go, TypeScript, Python)
conformance/ plugin conformance kit (detectors, extractors)
console/     Backstage plugin, tabbed (the built-in console lives in adapters/inbound/console)
deploy/      Helm chart, gateway, SPIRE, Falco, Custodian, OTel (+ SIEM pipelines), Grafana (Tetragon policies are rendered by `cigua agent containment`)
hack/        CI gates, e2e suites, demo, AgentDojo harness (hack/eval/agentdojo)
docs/        guides, ADRs, strategy, threat model, roadmap, session records
```

</details>

## Contributing

Contributions and design discussions are welcome. The quickest first
contribution is a detector plugin: [write one in 30 minutes](docs/guides/10-write-a-detector-plugin.md). Read
[CONTRIBUTING.md](CONTRIBUTING.md), sign off commits (DCO), and follow the
[Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).

*Cigua* is named after the *cigua palmera* (palmchat), the national bird of
the Dominican Republic. Palmchats live in communities that build one shared
nest in the royal palm. Cigua brings many AI security tools into one trusted
home in the same way. See the [brand guide](docs/brand.md).
