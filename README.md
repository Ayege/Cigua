# Thureon

**An open-source AI security platform: a gateway that is also a shield.**

*Thureon* comes from the Greek *thureos*, a door-shaped shield (from *thura*, "door").

Thureon protects LLM applications and AI agents across their whole lifecycle with
one engine, one policy language and one finding model: from the developer's laptop,
through CI and Kubernetes admission, to runtime traffic. It covers what commercial
AI security platforms do (gateway, runtime protection, agent security, supply chain,
red teaming, inventory and posture) using only mature CNCF and Linux Foundation
projects.

Thureon does **not** write its own ML detectors. It orchestrates, normalizes,
decides and enforces. Detection comes from sandboxed plugins (Presidio, LLM Guard,
LlamaFirewall, garak, PyRIT, ModelScan and others).

> **Status: Phases 0–8 implemented and tested end to end** (engine, shift-left,
> supply chain, runtime guard + gateway, agent security, red teaming, AI-SPM,
> Helm/console/release). Pre-1.0: not yet published; see the open decisions in
> the [session record](docs/sessions/2026-12-01.md#missing-items-and-decisions)
> and the [maturity plan](docs/maturity-plan.md) for Phases 9–14. The engine, Rego
> policies, detection catalog, OPA adapter, gRPC plugin contract, CRD types,
> presenters (OCSF, SARIF), plugin runtime, Python SDK and conformance kit are
> built and tested. See the
> [roadmap](docs/roadmap.md) and the [session record](docs/sessions/2026-12-01.md).

## Principles

1. **Clean Architecture.** Dependencies point inward. The domain knows nothing
   about Kubernetes, Envoy or any tool. Enforced in CI by `hack/arch-lint` and
   golangci-lint `depguard`.
2. **DRY.** One engine, one finding model, one policy language (Rego), one
   detection taxonomy, reused on every surface.
3. **Shift-left.** The same engine and `SecurityProfile` run on the laptop, in CI,
   at admission and at runtime.
4. **Mature open source only.** Core dependencies are CNCF Graduated (Incubating
   only with an ADR, Sandbox never). Enforced in CI by `hack/maturity-gate`.

## Modules

| # | Module | What it does |
|---|---|---|
| M1 | Gateway | Central policy, authN/Z, LLM routing, rate/token limits, cost, MCP + A2A proxying |
| M2 | Runtime Guard | Prompt injection, DLP, malicious URLs, toxicity, code/SQL injection, grounding, topic rails |
| M3 | Agent Security | Agent identity, tool-call policy, goal-hijack checks, MCP/A2A inspection |
| M4 | Supply Chain | Model, skill and MCP server scanning; model signing; admission gating |
| M5 | Red Teaming | Single/multi-turn and agentic campaigns, risk score, regression baselines |
| M6 | Inventory & Posture | Discovery of AI assets in K8s and clouds, AI-BOM, misconfigurations |
| M7 | Findings & Integrations | Unified findings (OCSF), SIEM/SOAR export, dashboards |
| M8 | Developer Surface | CLI, pre-commit, CI action, local guard for AI coding assistants |

Full parity checklist with the engines behind each feature: [docs/feature-map.md](docs/feature-map.md).

## Quick start (contributors)

Requirements: Go 1.21+ installed (go.mod pins Go 1.26 / toolchain 1.27.4, downloaded automatically), `make`. Optional: `golangci-lint` v2.

```sh
make ci                   # vet, arch-lint, maturity-gate, build, tests
./bin/thureon ci examples/vulnerable-agent-repo   # fails: pickle RCE, poisoned MCP, malicious skill
./bin/thureon ci examples/clean-agent-repo        # passes
make lint                 # golangci-lint with depguard layer rules
make proto                # regenerate gRPC stubs (buf)
make policy-test          # Rego unit tests
./bin/thureon version
```

## Shift-left in 30 seconds

```sh
thureon scan .                                   # MCP configs, Agent Skills, AGENTS.md, prompts, models
thureon scan . --profile examples/profiles/strict.yaml --format sarif -o out.sarif
thureon policy test --policy-dir policies/custom # Rego unit tests for your custom rules
```

- GitHub Action: [`actions/scan`](actions/README.md) (SARIF upload, profile gate).
- pre-commit: hooks `thureon-scan` and `thureon-policy-test` in [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml).
- Same `SecurityProfile` file locally, in CI and in the cluster ([examples/profiles](examples/profiles)).

## Install on Kubernetes

```sh
helm install thureon deploy/helm/thureon -n thureon-system --create-namespace
kubectl apply -f deploy/gateway/envoy-gateway/gateway.yaml   # Envoy Gateway + ext_proc guard
```

Components: `thureon-operator` (CRDs → Kyverno policies, guard config,
Argo campaigns, AI inventory + PolicyReports), `thureon-guard` (Envoy ext_proc,
Scan API, approvals, metrics), `thureon-worker` (CloudEvents scans), detector
plugins (Coraza + CRS, Presidio + Hugging Face models). Guides:
[runtime guard](docs/runtime-guard.md), [agent security](docs/agent-security.md),
[red teaming](docs/red-teaming.md), [inventory & posture](docs/inventory-posture.md).

## End-to-end suites

| Suite | Proves |
|---|---|
| `go test ./cmd/thureon -run TestPhase2ExitCriterion` | Malicious pickle / poisoned MCP config fails CI |
| `hack/e2e/phase3-admission.sh` | Kyverno (kind) denies unsigned, unscanned, failed-scan modelcars |
| `hack/e2e/phase4-guard.sh` | 8 runtime detection types through real Envoy with real detectors |
| `hack/e2e/phase5-agents.sh` | Goal hijack via MCP tool result blocked; approvals; zero trust |
| `hack/e2e/phase6-redteam.sh` | Red-team PR gate fails on regression; nightly CronWorkflow |
| `hack/e2e/phase7-posture.sh` | AIAssets + PolicyReports on kind; AI-BOM; Falco rules |
| `hack/e2e/phase8-helm.sh` | Helm install on kind; Envoy Gateway → guard → Coraza in-cluster |

## Repository layout

```
contracts/   proto + OCSF profile + pinned standard VERSIONS
catalog/     detection taxonomy (OWASP LLM / Agentic, MITRE ATLAS)
core/        domain, use cases, ports (+ fakes): stdlib only
adapters/    inbound (grpc, http, cli, ext_proc, k8s), outbound, presenters
cmd/         thureon, thureon-guard, thureon-operator, thureon-worker
api/         CRD types (thureon.dev/v1alpha1)
policies/    Rego bundle + Kyverno templates
sdk/         Python plugin SDK, Go SDK
plugins/     reference detector plugins (separate images)
conformance/ plugin conformance kit
actions/     GitHub Action
deploy/helm/ Helm chart
console/     Backstage plugin
redteam/     attack library
internal/    shared wiring for the binaries
docs/        architecture, ADRs, threat model, feature map, roadmap
hack/        maturity-gate, arch-lint
```

More detail: [docs/architecture.md](docs/architecture.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Feature map](docs/feature-map.md)
- [Roadmap](docs/roadmap.md) · [Maturity plan to v1.0](docs/maturity-plan.md)
- [Threat model](docs/threat-model.md)
- [Architecture decision records](docs/adr/)
- [Session record and open decisions](docs/sessions/2026-12-01.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Governance](GOVERNANCE.md)

## License

[Apache License 2.0](LICENSE).
