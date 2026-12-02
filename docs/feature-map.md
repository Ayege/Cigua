# Feature map (parity checklist)

Each module is one bounded context. **Core** is what does the detection or
enforcement work and must pass the [maturity gate](adr/0001-maturity-gate.md).
**Detector plugins** are Tier C, out of process, behind the plugin contract.

**Rule:** when a new commercial feature appears, add a row here *before*
writing code: name the module, the core component and the plugin. If no
mature component fits, write an ADR.

| # | Module | Features | Core (mature) | Detector plugins (Tier C) | Status |
|---|---|---|---|---|---|
| M1 | **Gateway** | Central policy, authN/Z, routing/failover across LLM providers, rate and token limits, cost accounting, MCP + A2A proxying, observability | Envoy Gateway, OPA (`ext_authz`), OTel metrics | — | Done: Envoy Gateway manifests (authN, failover, rate limits), guard token budgets, token/cost metrics, MCP + A2A parsing |
| M2 | **Runtime Guard** | Network intercept (gateway or mesh, no code change) and API intercept (Scan API + SDKs). Detections: prompt injection/jailbreak (multilingual), sensitive data / DLP, malicious URL, toxic content (severity levels), malicious code / command injection in prompts, responses and MCP content, database attacks (SQLi), contextual grounding, custom topic guardrails | Envoy `ext_proc`, Istio ambient waypoint (optional), OPA verdicts | Prompt Guard 2 / LlamaFirewall, Microsoft Presidio, LLM Guard, Llama Guard / IBM Granite Guardian, NeMo Guardrails, LlamaFirewall CodeShield, OWASP Coraza + CRS | Done: all 8 detection types via ext_proc, Scan API and local guard (Phase 4 e2e) |
| M3 | **Agent Security** | Agent identity (zero trust), tool-call policy (allowlists, argument constraints, human approval), goal-hijack / alignment checks, memory/context-poisoning signals, MCP runtime inspection, A2A authZ | SPIFFE/SPIRE, OPA tool-call policies, Envoy `ext_authz` | HF injection classifier on tool results (LlamaFirewall rejected, ADR-0006) | Done: identity, tool policy + arg constraints, approvals, goal-hijack, memory poisoning, MCP/A2A, MCP server |
| M4 | **Supply Chain** | Model scanning (deserialization, backdoor indicators, many formats), managed + custom rules, model signing and verification, agent skill scanning with trust lifecycle (trust → revoke → re-evaluate), MCP server scanning, admission gating | OpenSSF model-signing + Sigstore, in-toto attestations, Kyverno | ModelScan, Fickling, picklescan, Cisco Skill Scanner, Cisco MCP Scanner (Cisco API off by default) | Done: scanning (local/CI), model signing + verification, attestations, Kyverno admission (kind e2e), SkillTrust lifecycle, custom Rego rules |
| M5 | **Red Teaming** | Attack library, single- and multi-turn, agentic and multi-agent campaigns, target profiling, custom target adapters, 0–100 risk score, regression baselines, scheduled campaigns | Argo Workflows, KEDA | garak (verified), PyRIT (open) | Done: library, multi-turn/agentic/multi-agent, profiling, custom targets, risk score, baselines, scheduling, feedback loop, attestations |
| M6 | **Inventory & Posture (AI-SPM)** | Discover models, endpoints, datasets, agents, MCP servers and skills in K8s + AWS/Azure/GCP; AI-BOM; misconfigurations, excessive permissions, data exposure; agent posture; zero-code traffic discovery | Kubernetes API + RBAC analysis, OTel eBPF instrumentation (OBI), Falco, Cloud Custodian (Incubating, ADR-0007) | Cisco AI BOM (candidate) | Done: K8s/filesystem/traffic/cloud discovery, AI-BOM, 13 posture rules (incl. OSV threat intel for AI packages and MCP servers, ADR-0011), agent posture, PolicyReports, Falco rules |
| M7 | **Findings & Integrations** | Unified violations view, SIEM/SOAR export, alerting, dashboards | OTel Collector, Prometheus, Jaeger, Knative Eventing | — | Done: OCSF findings as CloudEvents (guard, worker, scans), Prometheus metrics, PrometheusRule alerts, Grafana dashboard, SARIF, PolicyReports; vendor SIEM connectors in Phase 11 |
| M8 | **Developer Surface (shift-left)** | CLI, pre-commit hooks, CI actions, local guard proxy for AI coding assistants, policy unit tests, console | Same core library; Backstage plugin as console (Incubating, ADR) | Same plugins as cluster | Done: CLI (scan, ci, guard --local, mcp, redteam, inventory, posture, bom, sign/verify/attest/admit), pre-commit, GitHub Actions (scan, red-team gate), Backstage console |

Plugin governance changes over time (for example, Promptfoo and ModelAudit are
now owned by OpenAI). Re-check each plugin against the Tier C bar in
[ADR-0001](adr/0001-maturity-gate.md) before adopting it.
