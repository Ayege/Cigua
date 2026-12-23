# Cigua documentation

| Page | What it covers |
|---|---|
| [install.md](install.md) | Install Cigua: from source, with `go install`, on Kubernetes |
| [faq.md](faq.md) | Frequently asked questions: what Cigua needs, what it sends, how good detection is, how it compares to other tools |
| [guides/](guides/) | **Start here if you use Cigua.** Step-by-step guides for users and developer how-tos, each run end to end by `make docs-test` |
| [reference/](reference/) | Generated references, drift-checked in `make ci`: CLI commands and flags, server flags, CRD fields, the detection catalog, Helm values, metrics, the plugin contract |
| [architecture.md](architecture.md) | Layers, dependency rule, single sources of truth, contracts, repo layout |
| [c4-model.md](c4-model.md) | C4 model checked against the code: system context, containers (ports, protocols, keys, events), components of the engine and each binary, the decision path in code, dynamic views, deployment, trust boundaries |
| [feature-map.md](feature-map.md) | Parity checklist: every feature mapped to a module, core component and plugin |
| [roadmap.md](roadmap.md) | Phases 0–22, exit criteria and current status |
| [query.md](query.md) | Search over findings and decisions: query language, fields, saved views, CLI and Scan API, store and retention |
| [security-critical-code.md](security-critical-code.md) | Security-critical code map: the files where a bug lets an attack through, with the invariants each must keep and the tests that hold them |
| [review-checklist.md](review-checklist.md) | Review checklist for pull requests that touch security-critical code |
| [backlog.md](backlog.md) | Open defects with a severity, context and a next step; the rules for adding and closing a row; open decisions; and rows blocked on a cluster, an account or a Bench run |
| [expansion-plan.md](expansion-plan.md) | Phases 15–22 beyond parity: gap analysis, strict security baseline SEC-01…SEC-20 (SEC-21…SEC-27 proposed), open-source component register, per-phase work packages |
| [multimodal.md](multimodal.md) | Multimodal inspection: Extractor contract, media sniffing, budgets, unresolved parts, extractor plugins |
| [one-policy.md](one-policy.md) | What each field of a `SecurityProfile` does in a scan, in CI, at admission and in the guard, and where they differ |
| [runtime-guard.md](runtime-guard.md) | Runtime guard modes, inspect-by-default protocol handling, streams, large content, Content-Encoding, normalization, built-in detectors, Scan API authentication, actions, limits, gateways |
| [agent-security.md](agent-security.md) | Agent identity, tool-call policy, approvals, goal-hijack, MCP/A2A, MCP server |
| [red-teaming.md](red-teaming.md) | Attack library, targets, risk score, gates, scheduling, feedback loop, garak |
| [threat-intel.md](threat-intel.md) | How Cigua stays current: threat data (OSV advisories, registry name lists) versus detection logic (gated upgrades), the local cache, and how posture and the guard detect vulnerable, malicious, typosquatted and hallucinated packages |
| [inventory-posture.md](inventory-posture.md) | AI-SPM sources, posture rules, AIAssets, PolicyReports, AI-BOM, Falco |
| [security-self-assessment.md](security-self-assessment.md) | CNCF TAG Security self-assessment (draft) |
| [bench.md](bench.md) | Cigua Bench: metrics, suites, importing datasets, the gate, fuzzing and coverage |
| [scanner-results.md](scanner-results.md) | Every scanner run behind the README's scoreboard: model files, MCP configurations, tool descriptions and Agent Skills, beside other open-source scanners |
| [known-gaps.md](known-gaps.md) | What Cigua does not do yet, or not well enough, with the numbers and the tracking row of each gap |
| [threat-model.md](threat-model.md) | Assets, trust boundaries, STRIDE threats and mitigations |
| [credentials.md](credentials.md) | Credential broker: per-call upstream credentials, sources, guard injection, Helm |
| [compliance.md](compliance.md) | Control frameworks, OSCAL evidence reports, AI system register, system cards, audit log |
| [brand.md](brand.md) | Name, logo and color system: palette, light and dark tokens, status and severity colors, computed WCAG contrast, terminal and print |
| [operations.md](operations.md) | Running in production: HA, SLOs, runbooks, key rotation, backups, air-gapped installs |
| [production-support.md](production-support.md) | Draft: which deployment and integration combinations may be called production-supported, the qualification rule for each state (supported, conditional, preview, unsupported), version and integration matrices, and proposed service objectives |
| [test-suites.md](test-suites.md) | The end-to-end, chart and replay suites, and the claim each one proves |
| [live-testing-and-training.md](live-testing-and-training.md) | Plan of 2026-12-18: live tests on real cloud assets (parameters by name, order, permissions, safety rules, the recorder to write) and the training cycle of the prompt-injection model (data, compute, gate, decisions). Part 3 (2026-12-22): where Claude, open models and rented GPUs can close the scoreboard's gaps, what Anthropic's terms allow (training on Claude's outputs needs Anthropic's authorization), phases, costs and caps. Nothing in it has been run |
| [console.md](console.md) | Built-in web console: `cigua ui`, Helm, pages, security model |
| [console-ux-spec.md](console-ux-spec.md) | Console UX specification: workflows, every screen with its layout, states, edge cases and on-screen text, component inventory, and what became of each proposed change |
| [strategy.md](strategy.md) | Positioning, answers to the hard objections (detection quality, maintenance, standards, maturity rule, competition), beachhead, governance |
| [adr/](adr/) | Architecture decision records |
| [sessions/](sessions/) | The one session record kept, because ADRs and the review checklist cite its findings. [2026-12-04-hardening-review](sessions/2026-12-04-hardening-review.md): research mapped to the code, review checklist, spot-check |

Docs are updated in the same change as the code they describe (see
[CONTRIBUTING.md](../CONTRIBUTING.md)).

The site home page is [index.md](index.md). These pages are also built into the documentation site with MkDocs
([ADR-0034](adr/0034-documentation-site.md)). The Markdown here is the only
source: edit a page, and the site follows when the change merges. Preview
with `make docs-serve`. A new page appears in the site menu once it is added
to `nav` in [`mkdocs.yml`](../mkdocs.yml).
