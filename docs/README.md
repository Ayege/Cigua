# Cigua documentation

New here? Start with [install](install.md) and the [guides](guides/). The
groups below are the ones the site menu uses.

## Use

| Page | What it covers |
|---|---|
| [install.md](install.md) | Install Cigua: from source, with `go install`, on Kubernetes |
| [faq.md](faq.md) | Frequently asked questions: what Cigua needs, what it sends, how good detection is, how it compares to other tools |
| [guides/](guides/) | **Start here if you use Cigua.** Step-by-step guides for users and developer how-tos, each run end to end by `make docs-test` |

## Results

| Page | What it covers |
|---|---|
| [scanner-results.md](scanner-results.md) | Every scanner run behind the README's scoreboard: model files, MCP configurations, tool descriptions and Agent Skills, beside other open-source scanners |
| [known-gaps.md](known-gaps.md) | What Cigua does not do yet, or not well enough, with the numbers and the tracking row of each gap |
| [bench.md](bench.md) | Cigua Bench: metrics, suites, importing datasets, the gate, fuzzing and coverage |

## Reference

| Page | What it covers |
|---|---|
| [one-policy.md](one-policy.md) | What each field of a `SecurityProfile` does in a scan, in CI, at admission and in the guard, and where they differ |
| [runtime-guard.md](runtime-guard.md) | Runtime guard modes, inspect-by-default protocol handling, streams, large content, Content-Encoding, normalization, built-in detectors, Scan API authentication, actions, limits, gateways |
| [providers.md](providers.md) | LLM providers: the catalog, what each wire format understands, credentials, prices and red teaming a provider |
| [integrations.md](integrations.md) | SIEM pipelines, alerts and tickets, agent frameworks, model registries, CI systems, SARIF import and the optional cloud guardrail APIs |
| [multimodal.md](multimodal.md) | Multimodal inspection: Extractor contract, media sniffing, budgets, unresolved parts, extractor plugins |
| [agent-security.md](agent-security.md) | Agent identity, tool-call policy, approvals, goal-hijack, MCP/A2A, MCP server |
| [credentials.md](credentials.md) | Credential broker: per-call upstream credentials, sources, guard injection, Helm |
| [red-teaming.md](red-teaming.md) | Attack library, targets, risk score, gates, scheduling, feedback loop, garak |
| [inventory-posture.md](inventory-posture.md) | AI-SPM sources, posture rules, AIAssets, PolicyReports, AI-BOM, Falco |
| [threat-intel.md](threat-intel.md) | How Cigua stays current: threat data (OSV advisories, registry name lists) versus detection logic (gated upgrades), the local cache, and how posture and the guard detect vulnerable, malicious, typosquatted and hallucinated packages |
| [console.md](console.md) | Built-in web console: `cigua ui`, Helm, pages, security model |
| [console-ux-spec.md](console-ux-spec.md) | Console UX specification: workflows, every screen with its layout, states, edge cases and on-screen text, component inventory, and what became of each proposed change |
| [compliance.md](compliance.md) | Control frameworks, OSCAL evidence reports, AI system register, system cards, audit log |
| [query.md](query.md) | Search over findings and decisions: query language, fields, saved views, CLI and Scan API, store and retention |
| [reference/](reference/) | Generated references, drift-checked in `make ci`: CLI commands and flags, server flags, CRD fields, the detection catalog, Helm values, metrics, the plugin contract |

## Operate

| Page | What it covers |
|---|---|
| [operations.md](operations.md) | Running in production: HA, SLOs, runbooks, key rotation, backups, air-gapped installs |
| [compatibility.md](compatibility.md) | Supported versions, API stability, upgrading and FIPS 140-3 builds |
| [production-support.md](production-support.md) | Draft: which deployment and integration combinations may be called production-supported, the qualification rule for each state (supported, conditional, preview, unsupported), version and integration matrices, and proposed service objectives |
| [test-suites.md](test-suites.md) | The end-to-end, chart and replay suites, and the claim each one proves |

## Design

| Page | What it covers |
|---|---|
| [architecture.md](architecture.md) | Layers, dependency rule, single sources of truth, contracts, repo layout |
| [c4-model.md](c4-model.md) | C4 model checked against the code: system context, containers (ports, protocols, keys, events), components of the engine and each binary, the decision path in code, dynamic views, deployment, trust boundaries |
| [feature-map.md](feature-map.md) | Parity checklist: every feature mapped to a module, core component and plugin |
| [threat-model.md](threat-model.md) | Assets, trust boundaries, STRIDE threats and mitigations |
| [security-self-assessment.md](security-self-assessment.md) | CNCF TAG Security self-assessment (draft) |
| [security-critical-code.md](security-critical-code.md) | Security-critical code map: the files where a bug lets an attack through, with the invariants each must keep and the tests that hold them |
| [review-checklist.md](review-checklist.md) | Review checklist for pull requests that touch security-critical code |
| [strategy.md](strategy.md) | A snapshot of 2026-12-02, not the current plan and not on the site. Positioning, answers to the hard objections (detection quality, maintenance, standards, maturity rule, competition), beachhead, governance |
| [brand.md](brand.md) | Name, logo and color system: palette, light and dark tokens, status and severity colors, computed WCAG contrast, terminal and print |
| [adr/](adr/) | Architecture decision records |

## Plans and history

| Page | What it covers |
|---|---|
| [roadmap.md](roadmap.md) | Phases 0–22 with exit criteria and status, the evaluations in preparation and the feature backlog |
| [expansion-plan.md](expansion-plan.md) | Phases 15–22 beyond parity: gap analysis, strict security baseline SEC-01…SEC-20 (SEC-21…SEC-27 proposed), open-source component register, per-phase work packages |
| [backlog.md](backlog.md) | Open defects with a severity, context and a next step; the rules for adding and closing a row; open decisions; and rows blocked on a cluster, an account or a Bench run |
| [detection-strategy.md](detection-strategy.md) | Strategy, nothing in it has been started: how to close the measured detection gaps (malicious skills, model-file false alarms) after the backlog is finished, round by round, with the test data each round needs and the decisions that are the maintainer's |
| [live-testing-and-training.md](live-testing-and-training.md) | Plan, nothing in it has been run: live tests on real cloud assets, the training cycle of the prompt-injection model, and where Claude, open models and rented GPUs can close the scoreboard's gaps, with phases, costs and caps |
| [sessions/](sessions/) | The one session record kept, because ADRs and the review checklist cite its findings: the [hardening review of 2026-12-04](sessions/2026-12-04-hardening-review.md) |
Docs are updated in the same change as the code they describe (see
[CONTRIBUTING.md](../CONTRIBUTING.md)).

The site home page is [index.md](index.md). These pages are also built into the documentation site with MkDocs
([ADR-0034](adr/0034-documentation-site.md)). The Markdown here is the only
source: edit a page, and the site follows when the change merges. Preview
with `make docs-serve`. A new page appears in the site menu once it is added
to `nav` in [`mkdocs.yml`](../mkdocs.yml).

## Translations

The README, [index.md](index.md), [install.md](install.md), [faq.md](faq.md),
[scanner-results.md](scanner-results.md) and the user guides exist in Spanish (`es`), French (`fr`), German (`de`),
Japanese (`ja`) and Simplified Chinese (`zh`)
([ADR-0101](adr/0101-translated-readme-and-docs.md)). A translation sits next
to its source: `install.es.md` beside `install.md`.

- **English is the source.** Change the English page; you do not have to
  touch a translation. The site marks a translation whose English page has
  changed since, and `make docs-i18n` lists them.
- **To translate or refresh a page,** write `name.<language>.md` with the
  same headings, the code blocks unchanged and the same links, then run
  `python3 hack/docs/site/i18n.py finish <file>`: it points the links at the
  translated pages that exist and records which English text the page was
  made from. `make docs-site` checks the result.
- The first translations were written by a language model. Corrections from
  native speakers are welcome.
