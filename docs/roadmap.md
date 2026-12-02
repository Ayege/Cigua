# Roadmap

Order: engine first, then shift-left, then cluster.

| Phase | Goal | Exit criteria | Status |
|---|---|---|---|
| 0 | **Foundations**: repo, ADR-0001 maturity gate, ADR-0002 standards, ADR-0003 clean-arch rules, CI (arch-lint, maturity-gate), threat model, governance files | CI green with an empty core | **Done** (local); CI green pending first push |
| 1 | **Core engine + contracts**: domain, ports, use cases with fakes; proto + codegen (buf); detection catalog; OCSF/SARIF presenters; Python SDK; conformance kit | A toy detector passes `thureon plugin verify` | **Done**: Go and Python toy detectors pass the conformance kit (`go test ./conformance/...`) |
| 2 | **Shift-left first**: CLI, pre-commit, GitHub Action; MCP-config, skill and model scanning locally; SARIF upload; `policy test` | A PR with a malicious pickle or a poisoned MCP config fails CI | **Done**: `TestPhase2ExitCriterion` + `shift-left-selftest.yml` (vulnerable repo fails, clean passes) |
| 3 | **Supply chain admission**: OMS signing, in-toto attestations, generated Kyverno policies, `SkillTrust` lifecycle, custom model rules in Rego | An unsigned or unscanned modelcar is denied on kind | **Done**: `hack/e2e/phase3-admission.sh` on kind + Kyverno 1.20 denies unsigned, unscanned and failed-scan modelcars. Positive path needs Rekor (ADR-0005) |
| 4 | **Runtime guard + gateway**: ext_proc guard, Scan API, all M2 detections via plugins, OPA verdicts, token/cost metrics, local guard mode | The 8 runtime detection types demo end-to-end | **Done**: `hack/e2e/phase4-guard.sh`: real Envoy ext_proc, Coraza+CRS, Presidio, HF models; 11/11 checks |
| 5 | **Agent security**: SPIFFE identities, `AgentPolicy` tool-call rules, MCP/A2A inspection, AlignmentCheck plugin | A goal-hijack via tool result is blocked | **Done**: `hack/e2e/phase5-agents.sh` (14/14): hijack in MCP tool result blocked (TH-PI-003, TH-AG-001), policy denials, arg constraints, tool poisoning, approvals |
| 6 | **Red teaming**: garak + PyRIT plugins, TargetAdapters, multi-turn/agentic campaigns, risk score, preview-env smoke gate, feedback loop | A nightly campaign plus a PR gate on risk regression | **Done**: `hack/e2e/phase6-redteam.sh`: baseline 5 passes, regression 64 fails the gate, regression probes replayed, CronWorkflow accepted by Argo v4 |
| 7 | **Inventory & posture**: K8s + cloud discovery (Cloud Custodian ADR), OBI tracer, AI-BOM, posture Rego, Falco AI rules, agent posture | AIAsset inventory + PolicyReports | **Done**: `hack/e2e/phase7-posture.sh` on kind: 4 AIAssets, PolicyReport with 8 failures, AI-BOM (CycloneDX 1.7, schema-valid), Falco rules validated |
| 8 | **Console & ship**: Backstage plugin (ADR), Helm, docs, OpenSSF Scorecard, CLOMonitor, security self-assessment, CNCF Sandbox application | Sandbox-ready | **Done** (pending your decisions): Helm chart installed and exercised on kind (`hack/e2e/phase8-helm.sh`: Envoy Gateway → guard → Coraza in-cluster), worker + CloudEvents/OCSF bus, images, goreleaser (validated) + signed/provenance release workflow, Scorecard, CLOMonitor, Backstage plugin (type-checked), Grafana, self-assessment, Sandbox draft |
| 9 | **Thureon Bench + quality harness** (design Phase 4b): datasets, scorecards, `detector: auto`, upgrade gate, fuzzing, Go benchmarks, coverage gate | Public scorecards for every detector and scanner; upgrade gate in CI | **Done for reference plugins**: harness (detectors + scanners), Rego gate, seed + scanner corpus + 3 pinned public suites, scorecards for coraza-crs, ml-detectors and built-in scanners, CI gate (Coraza + scanners), fuzzing, benchmarks, coverage ratchet (86% / 65%), [baseline](../bench/reports/2026-12-02-baseline.md) and [after-fixes](../bench/reports/2026-12-02-after-fixes.md) reports. Moved to Phase 10: `detector: auto`, upstream-wrapper scorecards, Nighthawk load test |
| 10 | **Scanner and detector completion**, driven by Bench: model formats, Cisco MCP/Skill, Granite Guardian, NeMo, PyRIT, AIBOM, streaming, normalization | Every catalog id has a published plugin with a scorecard meeting its targets | **In progress**: normalization pre-pass (ADR-0010), Coraza statement mode (0.2.0), ML per-model locks, 4 scanner fixes (pickle denylist bypass, VS Code MCP parsing, 2 false positives). Open: GPU/quantized ML serving, multilingual PI model, ensembles, `detector: auto`, plugin promotions |
| 11 | **Vendor integrations**: Bedrock, Azure OpenAI, Gemini/Vertex, Cohere, self-hosted; agent frameworks; SIEM/alerting/ticketing (M7); CI systems; registries; cloud AI-SPM | Each vendor has a contract test, an example and a docs page | Planned |
| 12 | **Continuous learning**: feedback labels, redacted sample store, calibration PRs, shadow mode, drift alerts, threat-intel ingestion, poisoning defenses | A labeled FP produces a calibrated profile PR and a regression case; poisoning is rejected | **Started**: threat-intel ingestion done (ADR-0011: OSV advisories for AI packages and MCP servers, TH-POS-012/013, daily intel workflow, Dependabot for wrapped detectors with the Bench gate, dataset drift check). Open: feedback labels, sample store, calibration, shadow mode, drift alerts, poisoning defenses |
| 13 | **Ecosystem adapters (Tier D)** (design Phase 5b): OpenShell/Cedar, Agent Substrate, agentgateway, importers | The same `AgentPolicy` is enforced in Envoy and in an OpenShell sandbox | Planned |
| 14 | **v1.0 GA hardening**: stable APIs, compatibility matrix, scale/chaos, audit, Scorecard ≥ 8, Sandbox application | v1.0.0 tagged | Planned |

Phases 9–14 are detailed in the [maturity plan](maturity-plan.md).

## Open items

See the end of the [session record](sessions/2026-12-01.md#missing-items-and-decisions) for the live list.

## Phase 0 open items (historical)

- Confirm `github.com/thureon` is available, create the org, push, and see CI go green.
- Pin GitHub Actions to commit SHAs (Dependabot then keeps them current).
- Re-verify gRPC's CNCF level at cncf.io/projects (allowlisted as Incubating under ADR-0001).
- Add maintainers to `MAINTAINERS.md`.
