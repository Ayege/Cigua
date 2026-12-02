<div align="center">

<img src="docs/assets/logo.svg" alt="Thureon" width="420">

### The open-source AI security platform

**Gateway guard · Agent security · AI supply chain · Red teaming · AI posture management**<br>
One engine, one policy language, one finding model, from the developer laptop to production traffic.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status](https://img.shields.io/badge/status-pre--1.0-orange)](docs/roadmap.md)
[![OCSF](https://img.shields.io/badge/findings-OCSF%201.8-6E56CF)](docs/adr/0002-standards.md)
[![CycloneDX](https://img.shields.io/badge/AI--BOM-CycloneDX%201.7-2E7D32)](docs/inventory-posture.md)
[![CNCF stack](https://img.shields.io/badge/built%20on-CNCF%20graduated-0086FF)](docs/adr/0001-maturity-gate.md)

[Quick start](#quick-start) · [See it in action](#see-it-in-action) · [Architecture](#architecture) · [Docs](#documentation) · [Roadmap](docs/roadmap.md) · [Security](SECURITY.md)

<br>

<img src="docs/assets/guard.gif" alt="Thureon runtime guard blocking prompt injection, redacting PII and allowing clean traffic" width="900">

<sub>Real output: the runtime guard with OWASP Coraza + CRS, Presidio and Hugging Face detectors. Recorded with <code>vhs</code> from <a href="hack/demo">hack/demo</a>.</sub>

</div>

---

## Why Thureon

AI applications and agents create attack surfaces that classic security tools don't see: prompt injection, data leakage through models, agents hijacked by the content they read, poisoned MCP servers and Agent Skills, malicious model files, and unmanaged LLM usage. Thureon secures all of it with one control plane.

| | |
|---|---|
| **Covers the whole AI lifecycle** | Shift-left scans in the IDE and CI, signed and attested artifacts at admission, inline inspection at runtime, continuous red teaming and posture management in production. |
| **Built for agents** | Workload identity (SPIFFE), zero-trust tool-call policy, human approvals, goal-hijack detection in tool results, MCP and A2A inspection. |
| **Same policy everywhere** | One `SecurityProfile` and one Rego bundle drive the CLI, CI gate, Kubernetes admission and the runtime guard. |
| **No lock-in, no black boxes** | Apache-2.0. Built on CNCF graduated projects (Envoy, OPA, Kyverno, SPIFFE/SPIRE, Argo, OpenTelemetry, Falco) and open protocols (MCP, A2A, Agent Skills, AGENTS.md, Open Responses). Detection comes from swappable, conformance-tested plugins, measured by [Thureon Bench](docs/bench.md). |
| **Fits your stack** | Findings are OCSF over CloudEvents, SARIF for code scanning, Kubernetes PolicyReports and a CycloneDX 1.7 AI-BOM. |

## Capabilities

| Module | What you get | Status |
|---|---|---|
| **AI Gateway** | Envoy Gateway integration, authN, provider routing and failover, rate limits, per-route token budgets, token and cost metrics | ✅ |
| **Runtime Guard** | Prompt injection, jailbreaks, PII and secret redaction, malicious URLs, toxicity, command and SQL injection, grounding, topic guardrails, data exfiltration through rendered URLs, malicious and typosquatted package installs, in three modes: network (Envoy `ext_proc`), API (Scan API) and local proxy. Compressed bodies are decoded before inspection; anything undecodable is blocked | ✅ |
| **Agent Security** | SPIFFE identities, `AgentPolicy` allowlists with argument constraints, human-in-the-loop approvals, goal-hijack and memory-poisoning detection, MCP and A2A inspection, Thureon MCP server | ✅ |
| **AI Supply Chain** | Pickle/model, MCP config, MCP tool-poisoning, Agent Skill and AGENTS.md scanning; model signing (OpenSSF layout); in-toto attestations; generated Kyverno admission policies; skill trust lifecycle | ✅ |
| **Red Teaming** | 25-probe attack library (multi-turn, encoded, multilingual, agentic, multi-agent), per-run canaries, custom targets, 0–100 risk score, PR gate on regression, nightly Argo campaigns, garak integration | ✅ |
| **AI-SPM** | Discovery across Kubernetes, source trees, live traffic (OTel/eBPF) and cloud (Cloud Custodian); 13 posture rules, including known-vulnerable and malicious AI packages and MCP servers from a daily-synced OSV feed; AI-BOM; PolicyReports; Falco runtime rules | ✅ |
| **Findings & integrations** | OCSF CloudEvents bus, Prometheus metrics and alerts, Grafana dashboard, SARIF, PolicyReports | ✅ |
| **Developer surface** | CLI, pre-commit hooks, GitHub Actions (scan, red-team gate), local guard for AI coding assistants, Backstage console | ✅ |

Full parity checklist with the engines behind each feature: [docs/feature-map.md](docs/feature-map.md).

## See it in action

Every image below is real output from this repository, recorded against the actual binaries and detector plugins.

### Agent security: a goal hijack hidden in a tool result is blocked

An agent fetches a web page that contains hidden instructions. Thureon inspects the **tool result** before the agent's model sees it, blocks the hijack, lets the clean page through, and enforces the agent's `AgentPolicy` on every tool call.

<img src="docs/assets/agents.gif" alt="Agent security demo: MCP tool calls and results through the Thureon guard" width="900">

### Shift-left: catch poisoned agent tooling before it ships

`thureon ci` scans MCP client configs, MCP tool manifests, Agent Skills, AGENTS.md, system prompts and model files, uploads SARIF to code scanning, and fails the build on the profile's gate.

<img src="docs/assets/scan.png" alt="thureon ci output on a vulnerable agent repository" width="900">

### Continuous red teaming with a risk score

Attacks with fresh canaries every run, judged by the same detectors as the runtime guard. The score gates pull requests against the main-branch baseline. Here the red team also finds a real gap: leetspeak-encoded injection.

<img src="docs/assets/redteam.png" alt="thureon redteam run output with risk score" width="820">

### AI inventory and posture

Discover models, MCP servers, skills, agents and endpoints, then evaluate posture rules. In a cluster, the operator keeps `AIAsset` resources and PolicyReports up to date.

<img src="docs/assets/posture.png" alt="thureon inventory and posture output" width="900">

## Architecture

```mermaid
flowchart LR
  subgraph dev["Shift-left"]
    CLI["thureon CLI<br/>pre-commit · CI action"]
    LG["Local guard<br/>AI coding assistants"]
    MCPS["Thureon MCP server"]
  end

  subgraph core["Thureon engine (stdlib-only core)"]
    UC["Use cases<br/>inspect · scan · admit · decide tool call<br/>red team · inventory · posture"]
    OPA["OPA / Rego bundle"]
  end

  subgraph k8s["Kubernetes"]
    GW["Envoy Gateway"] -->|ext_proc| GUARD["thureon-guard<br/>+ Scan API"]
    OP["thureon-operator"]
    WK["thureon-worker"]
    KY["Kyverno<br/>(generated policies)"]
    SP["SPIRE"]
  end

  subgraph plugins["Detector & scanner plugins (out of process)"]
    D1["OWASP Coraza + CRS"]
    D2["Presidio + HF models"]
    D3["garak · ModelScan · pickle · agent-config"]
  end

  OUT["SIEM / OTel · Prometheus · PolicyReports<br/>SARIF · CycloneDX AI-BOM · Backstage"]

  CLI & LG & MCPS --> UC
  GUARD & OP & WK --> UC
  UC --> OPA
  GUARD --> D1 & D2
  WK --> D3
  OP --> KY
  SP -. identity .-> GW
  GUARD & WK & OP --> OUT
```

- **Clean architecture.** The core imports the Go standard library only, and that rule is enforced in CI. Envoy, Kubernetes, OPA and the plugins are adapters around it.
- **Mature open source only.** A CI maturity gate allows CNCF graduated dependencies (incubating only with an ADR); detectors run as sandboxed, digest-pinned plugins.
- **Fail closed where it matters.** Agent tool calls and tool results fail closed when a detector or the policy engine is unavailable; chat traffic fails open by default (configurable per profile).

Details: [docs/architecture.md](docs/architecture.md) · [ADRs](docs/adr/) · [threat model](docs/threat-model.md).

## Quick start

**Scan a repository (one minute):**

```sh
make build                                         # needs Go ≥ 1.21 (fetches the pinned toolchain)
./bin/thureon ci examples/vulnerable-agent-repo    # fails: pickle RCE, poisoned MCP, malicious skill
./bin/thureon ci examples/clean-agent-repo         # passes
./bin/thureon intel sync --path . && ./bin/thureon posture --path .   # known-vulnerable or malicious AI packages and MCP servers
```

**Run the runtime guard locally with real detectors:**

```sh
hack/demo/start-stack.sh      # Coraza+CRS, Presidio + HF models, mock LLM/MCP, local guards
hack/demo/guard-demo.sh       # prompt injection, PII redaction, command injection, topics
hack/demo/agent-demo.sh       # MCP goal hijack, AgentPolicy, zero trust
```

**Install on Kubernetes:**

```sh
helm install thureon deploy/helm/thureon -n thureon-system --create-namespace
kubectl apply -f deploy/gateway/envoy-gateway/gateway.yaml    # Envoy Gateway + ext_proc guard
```

**Protect a CI pipeline:**

```yaml
- uses: thureon/thureon/actions/scan@<sha>        # SARIF + gate
- uses: thureon/thureon/actions/redteam@<sha>     # risk-regression gate on preview envs
  with: {target: "${{ env.PREVIEW_URL }}/v1", baseline: baseline/redteam-report.json}
```

**Develop:**

```sh
make ci            # vet, arch-lint, maturity-gate, build, tests
make lint          # golangci-lint (depguard layer rules, gosec)
make policy-test   # Rego unit tests
make coverage      # coverage ratchet (core, adapters)
make fuzz          # fuzz parsers of untrusted input
make bench-gate    # Thureon Bench regression gate (Coraza + built-in scanners)
make proto         # regenerate gRPC stubs (buf)
```

## Standards and integrations

| Area | Supported |
|---|---|
| LLM APIs | OpenAI Chat Completions, Open Responses, Anthropic Messages, SSE streams, any OpenAI-compatible endpoint |
| Agent protocols | Model Context Protocol (MCP), Agent2Agent (A2A), Agent Skills, AGENTS.md |
| Gateways | Envoy Gateway (validated), standalone Envoy; agentgateway, Agent Router and Istio ambient via `ext_proc` |
| Identity & policy | SPIFFE/SPIRE, JWT (via gateway), OPA/Rego, Kyverno `ImageValidatingPolicy` |
| Supply chain | cosign/Sigstore, in-toto/DSSE, OpenSSF model signing, SLSA provenance |
| Findings & reporting | OCSF 1.8, CloudEvents 1.0, SARIF 2.1.0, Kubernetes PolicyReports, CycloneDX 1.7 ML-BOM |
| Frameworks mapped | OWASP Top 10 for LLM Applications 2025, OWASP Top 10 for Agentic Applications, MITRE ATLAS |
| Operations | Prometheus, Grafana, OpenTelemetry, Falco, Argo Workflows, KEDA, Knative Eventing, Backstage, Cloud Custodian |

## Enterprise readiness

- **Secure supply chain for Thureon itself.** SHA-pinned CI actions, gosec and dependency maturity gates, cosign keyless-signed images, SLSA build provenance, SBOMs, OpenSSF Scorecard. See the [security self-assessment](docs/security-self-assessment.md).
- **Kubernetes-native operations.** CRDs (`SecurityProfile`, `AgentPolicy`, `ScanPolicy`, `RedTeamCampaign`, `AIAsset`, ...), hot-reloaded guard configuration, least-privilege RBAC generated from code, NetworkPolicies that cut detector egress.
- **Observable.** Verdict, detection, latency, token and cost metrics; alert rules; a Grafana dashboard; OCSF findings to your SIEM.
- **Measured.** [Thureon Bench](docs/bench.md) publishes detector and scanner scorecards ([baseline](bench/reports/2026-12-02-baseline.md), [after fixes](bench/reports/2026-12-02-after-fixes.md)) and gates regressions in CI.
- **Strict security baseline.** New features must meet 20 binding rules ([ADR-0012](docs/adr/0012-expansion-security-baseline.md)): fail closed for anything that can act, hostile bytes parsed only in sandboxes, every parser fuzzed, no content egress by default, short-lived credentials, signed policy, tamper-evident audit.
- **Tested end to end.** Every capability has an end-to-end suite against real infrastructure:

| Suite | Proves |
|---|---|
| `go test ./cmd/thureon -run TestPhase2ExitCriterion` | A malicious pickle or poisoned MCP config fails CI |
| `hack/e2e/phase3-admission.sh` | Kyverno on kind denies unsigned, unscanned and failed-scan model images |
| `hack/e2e/phase4-guard.sh` | All 8 runtime detection types through real Envoy and real detectors; no compressed-body bypass; exfiltration and typosquat blocking (16 checks) |
| `hack/e2e/phase5-agents.sh` | Goal hijack via MCP tool result blocked; approvals; zero trust |
| `hack/e2e/phase6-redteam.sh` | Red-team PR gate fails on risk regression; nightly CronWorkflow |
| `hack/e2e/phase7-posture.sh` | AIAssets and PolicyReports on kind; AI-BOM; Falco rules |
| `hack/e2e/phase8-helm.sh` | Helm install; Envoy Gateway → guard → detectors in-cluster |

## Status

Thureon is **pre-1.0**. All eight roadmap phases are implemented and tested; it is not yet published or production-hardened. Known gaps (for example obfuscated-injection normalization, multimodal inspection, and a shared approval store for multi-replica guards) and open decisions are tracked in the [session record](docs/sessions/2026-12-01.md#final-missing-items-and-decisions). The path to v1.0 is in the [maturity plan](docs/maturity-plan.md); what comes after parity (multimodal, RAG/data, agent credentials, AI detection and response, workforce AI, compliance, privacy, fleet) is in the [expansion plan](docs/expansion-plan.md). Expansion work has started: the Phase 10 bypass fixes are done (compressed-body decoding, exfiltration URLs, malicious and typosquatted packages), and Phase 15 (multimodal) is next ([session log](docs/sessions/2026-12-02-expansion.md)).

## Documentation

| Guide | |
|---|---|
| [Architecture](docs/architecture.md) | Layers, single sources of truth, contracts |
| [Runtime guard & gateway](docs/runtime-guard.md) | Modes, protocols, encodings, built-in detectors, actions, limits, gateways |
| [Agent security](docs/agent-security.md) | Identity, tool policy, approvals, MCP/A2A |
| [Red teaming](docs/red-teaming.md) | Attack library, targets, gates, scheduling |
| [Inventory & posture](docs/inventory-posture.md) | Discovery, posture rules, threat intel, AI-BOM, Falco |
| [Thureon Bench](docs/bench.md) · [baseline results](bench/reports/2026-12-02-baseline.md) | Detector and scanner scorecards |
| [Feature map](docs/feature-map.md) · [Roadmap](docs/roadmap.md) · [Maturity plan to v1.0](docs/maturity-plan.md) · [Expansion plan (15–22)](docs/expansion-plan.md) | Parity and plans |
| [Threat model](docs/threat-model.md) · [ADRs](docs/adr/) · Session records: [phases 0–14](docs/sessions/2026-12-01.md), [expansion](docs/sessions/2026-12-02-expansion.md) | Security design, decisions, open items |

<details>
<summary>Repository layout</summary>

```
contracts/   gRPC plugin contract, OCSF profile, pinned standard versions
catalog/     detection taxonomy (OWASP LLM / Agentic, MITRE ATLAS, OCSF)
core/        domain, use cases, ports: standard library only
adapters/    inbound (CLI, ext_proc, Scan API, proxy, operator, events), outbound, presenters
cmd/         thureon, thureon-guard, thureon-operator, thureon-worker
api/         CRD types (thureon.dev/v1alpha1)
policies/    Rego bundle
plugins/     reference detector and scanner plugins
redteam/     attack library
bench/       Thureon Bench: suites, scorecards, baseline reports
sdk/         Python plugin SDK
conformance/ plugin conformance kit
console/     Backstage plugin
deploy/      Helm chart, gateway, SPIRE, Falco, Custodian, OTel, Grafana
hack/        CI gates, e2e suites, demo
docs/        guides, ADRs, threat model, roadmap
```

</details>

## Contributing

Contributions and design discussions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), sign off commits (DCO), and follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). *Thureon* comes from the Greek *thureos*, a door-shaped shield: a gateway that is also a shield.
