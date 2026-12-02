# Completion plan: query, views, and closing every open item

Snapshot: 2026-12-02. Owner: session `thureon-e7`. Status: **in progress** (M0 done).

This plan takes Cigua from "the controls work" to "an operator can find,
filter and act on what Cigua saw". It also closes every open item left by the
earlier sessions. It does not repeat other plans; it points to them:
- [production-readiness.md](production-readiness.md) (rows referred to as PR-n);
- [roadmap.md](roadmap.md) and [expansion-plan.md](expansion-plan.md) for the phases;
- the session records in [sessions/](sessions/).

## When it runs

Work starts only when all of these hold:
1. The other session reports its production-gap work committed and the tree
   clean.
2. `make ci`, lint, Rego, Helm, Bench gate and the e2e suites pass on that tree.
3. No open coordination items between sessions.

Each milestone ends in the same state: committed, green, no pending items.

## 0. Baseline: what can be queried today

| Data Cigua produces | Where it goes now | Can an operator query or filter it in Cigua? |
|---|---|---|
| Findings (detections, posture, scans, red team) | OCSF CloudEvents to the bus or SIEM; stdout | **No**. No store, no query API, no findings view |
| Verdicts and decisions (allow, block, approval, which control decided) | Prometheus counters; Scan API reply to the caller | **No**. Only aggregates; individual decisions are lost |
| Approvals, grants, quarantines | CRDs (ADR-0027) | Partly: console approvals page; CLI lists; no filters |
| Audit log | Hash-chained files per pod | CLI `audit verify` only; no viewer |
| Inventory and posture | `AIAsset` CRDs, PolicyReports | Console inventory page; no filters |
| Coverage | Computed (`cigua coverage`, console detectors page) | Global only; not per route, agent or profile |
| Bench scorecards, red-team reports, compliance reports | Files | CLI and console summary pages; no history or trends |
| Threat intel advisories | Local cache | `cigua intel list`; not joined to inventory in a view |

Console pages today: overview, approvals, agents, inventory, red teaming,
detectors. None has search, filters or saved views.

## 1. Engineering rules for every work package

These are part of the definition of done, not advice.

**One source per concern (DRY).**

| Concern | Single source | Reused by |
|---|---|---|
| Query model and grammar | `core/domain.Query` and one parser in `core/app` | CLI, Scan API, console, alerts, saved views, exports |
| Queryable fields | A field registry derived from `domain.Finding`, `domain.Decision` and the catalog | parser validation, API docs, console facets, CLI completion |
| Views | `View` definitions (YAML: name, query, columns, sort) | console pages, `cigua findings --view`, alert rules, compliance evidence |
| Storage access | Ports `FindingStore`, `DecisionStore` | worker ingestion, guard local mode, CLI, API, console |
| Presentation | Existing presenters (OCSF, SARIF, table, JSON) | query results and exports |

**Clean code.**
- No duplicated logic between surfaces. A view or filter is defined once;
  surfaces only render it.
- `core/` stays stdlib-only (arch-lint). New dependencies need an allowlist
  entry, and an ADR when Incubating.
- Every WP ends with:
  - unit and table tests with fakes;
  - fuzzing for every parser of untrusted input;
  - an e2e or integration exit test;
  - the doc updates CLAUDE.md requires;
  - a `/simplify` pass over the diff.
- Lint grows a duplication check: enable the `dupl` linter at a threshold
  that fails today's known clones, then fix them (WP M0.2).
- The coverage ratchet rises to core 90%, adapters 80% by the end of the
  plan.

## 2. Workstreams

### M0. Preconditions and hygiene (size S)

| WP | Deliverable | Exit test |
|---|---|---|
| M0.1 | Verify the start conditions above; record the baseline (test counts, coverage, Bench numbers) in the session record | All gates green on the starting commit |
| M0.2 | `dupl` and `goconst` in `.golangci.yml`; remove the clones they report | **Done**: lint 0 issues with both on (dupl threshold 100 tokens: no clones; goconst fixes: ecosystem, role, header, attribute and scanner constants; tool-call content built once) |
| M0.3 (moved into M1.3) | One `domain.DecisionEvent` type for every verdict, tool-call decision, approval, grant and quarantine event (today spread over `Verdict`, `Approval`, `AuditRecord`) | Existing tests pass; no behavior change |

### M1. Security data store and query (ADR-0028, size L)

**Goal:** every finding and decision can be searched, filtered, counted and
exported, locally and in the cluster.

**Design (to be confirmed in ADR-0028):**
- **Query model:** `domain.Query` holds:
  - field filters (`=`, `!=`, `>=`, `<=`, contains, in, glob);
  - a time range and free text;
  - sort, limit and an opaque cursor.
- **Grammar,** the same everywhere:
  - `severity>=high agent:spiffe://acme/* control:flow since:24h -action:allow "send_email"`
  - Fields are validated against the field registry. Unknown fields are an
    error, never ignored.
- **Ports:** `FindingStore` and `DecisionStore`, each with `Put`, `Query`
  (page plus cursor), `Facets` (counts per field value) and `Get`.
- **Default adapter, no new dependency:** a segmented, append-only JSON-lines
  store with time-partitioned segments, a per-segment field index for the
  indexed fields, bounded retention (30 days default) and compaction. It runs
  in the worker.
- **Scale path:** OCSF export to the SIEM stays the system of record for
  large fleets. Prometheus stays the source for aggregates and trends. A
  relational or search backend would be an optional adapter behind the same
  port, subject to the maturity gate (none is CNCF Graduated today).
- **Ingestion:**
  - cluster: the guard and scanners publish to the bus, and the worker
    stores;
  - local or dev: the guard writes to the same port directly.
- **Security:**
  - evidence is already redacted (SEC-09); the store never holds raw
    prompts;
  - read-only `query` API keys, separate from application and approver
    keys;
  - namespace scoping for multi-team clusters (tenancy itself is Phase 22);
  - retention and deletion by query, audited (privacy, GDPR erasure).

| WP | Deliverable | Exit test |
|---|---|---|
| M1.1 | `domain.Query`, field registry, parser (fuzzed), evaluator | Property test: indexed evaluation equals brute-force filtering on random data; `FuzzQuery` |
| M1.2 | `FindingStore` and `DecisionStore` ports and fakes; segmented store adapter with index, retention, compaction | 1M findings: p95 query under 300 ms on indexed fields (laptop); crash-safety test (kill during write, no corruption) |
| M1.3 | Worker ingestion from CloudEvents; guard local-mode writer; every decision published (with `control` and coverage provenance) | e2e: a blocked request is queryable within 5 s |
| M1.4 | Scan API `GET /v1/findings`, `/v1/decisions`, `/v1/facets`, `/v1/export` (OCSF, SARIF, CSV) with `query` keys | API tests: key scopes, pagination, cursor stability, export validates against OCSF/SARIF schemas |
| M1.5 | CLI `cigua findings`, `cigua decisions` (table, JSON, `--view`, `--export`) | CLI tests reuse the API fakes; same results as the API |

### M2. Activity and decision log (ADR-0029, size M)

**Goal:** answer "what did this agent do, why was it allowed or stopped, and
what was it reading at the time?" It builds the base for Phase 18.

| WP | Deliverable | Exit test |
|---|---|---|
| M2.1 | Session-scoped decision records: tool, server, arguments digest (never values), class, flow facts, plan, grant used, approval id, control, coverage provenance | Unit tests; argument values never stored |
| M2.2 | Timeline query per agent and session; join to findings and audit entries by request id | e2e: phase17 scenario produces a complete timeline |
| M2.3 | Approval latency, flow-control hit rate and approvals-per-session metrics (Prometheus) | Metrics present; Grafana panels |

### M3. Views and filters (size L)

All views are `View` definitions over M1 queries, rendered by the console,
the CLI (`--view`) and alert rules (M4). Every list view gets the same filter
bar (the grammar), facets, saved views and export.

| WP | View | Shows |
|---|---|---|
| M3.1 | Findings explorer | Search, facets (severity, id, category, OWASP, ATLAS, agent, route, tool, control, coverage status), detail with OCSF JSON and linked decision |
| M3.2 | Agent activity | Per agent or session: timeline, decisions by control, plan, grants, quarantine state; kill switch and release for approver users only, audited |
| M3.3 | Tool-call decisions | Blocked, approval and allowed calls by tool, server and agent; flow-control hits with their facts |
| M3.4 | Coverage | Per route, agent and profile (today global only); `CG-POS-020/021` gaps; what to deploy to close each |
| M3.5 | Supply chain | Scan results per artifact and repo, signatures and attestations, admission denials (PolicyReports), skill trust |
| M3.6 | Compliance | Framework, then controls, then evidence or named gap; link to the signed OSCAL report |
| M3.7 | Audit log | Entries with chain and checkpoint verification status; filter by actor, action and subject |
| M3.8 | Grants and quarantines | Live state CRDs (ADR-0027) with expiry and who decided |
| M3.9 | Threat intel | Advisories affecting inventoried packages and MCP servers, with fix versions |
| M3.10 | Trends | Verdict and detection rates, red-team risk over time, posture drift, Bench history |
| M3.11 | Saved views | Shipped defaults (`high-severity-24h`, `flow-control-hits`, `detection-only-critical`, `pending-approvals`) and user-defined ones in a ConfigMap |

Exit test for M3:
- console e2e: each view renders from the e2e data, its filters change the
  result, and its export matches the API;
- security tests per view (CSP, CSRF on actions, role checks);
- accessibility check (labels, keyboard navigation).

### M4. Alerting, suppression and feedback (ADR-0030, size M)

| WP | Deliverable | Exit test |
|---|---|---|
| M4.1 | Alert rules = a saved view plus a threshold and a window; delivered as CloudEvents (Knative), webhook, Slack, PagerDuty | e2e: a rule fires once, deduplicated, with a link to the view |
| M4.2 | Suppressions: query-scoped, expiring, with reason and approver; audited; never applied to `block` decisions, only to alerting and reporting | Tests: expiry, audit record, no effect on enforcement |
| M4.3 | Feedback labels (false positive or false negative) on findings, feeding Bench regression cases and calibration (Phase 12) | A labeled false positive produces a regression case |

### M5. Close every open item from earlier sessions

Owner column: `e7` = this session, `9e` = the other session, `user` = needs
a decision.

| # | Item | Source | Owner | Exit test |
|---|---|---|---|---|
| G1 | Inspection while streaming (hold-back window; tool calls released only when complete; Envoy `ext_proc` STREAMED) | PR-10 | e7 (ADR-0031) | e2e: SSE injection blocked mid-stream; first-token latency within budget |
| G2 | Prompt-injection quality: recall 0.37 on deepset-pi; multilingual; ensembles; `detector: auto` | PR-11, roadmap 10 | e7 | Bench: external-suite F1 meets the target, or labeled below target with the next step (ADR-0017 order) |
| G3 | Residual evasions: ROT13, reversed, whitespace splits for regex detectors, markdown emphasis, translation | Bench `guard-residuals` | e7 | Each moves to `guard-bypass` or gets a documented model-level owner |
| G4 | False positives found by Bench: Coraza on `ls -la`; exfil on base64 pagination cursors | Bench report | e7 | `guard-bypass` FPR targets hold for `CG-CODE-001` and `CG-EXF-001` |
| G5 | Phase 15 rest: VLM captioner (15.8), C2PA (15.10), no-egress check of extractor pods, multimodal suite in the CI gate | roadmap 15 | e7 | phase15 e2e on kind with NetworkPolicy; Bench gate includes multimodal |
| G6 | Extractor release hygiene: LGPL note for asr (PyAV and FFmpeg), apt version pins; Tika stays on 3.x (decision 3) | extractor report | e7 | ADR-0014 amendment; reproducible image digests |
| G7 | Phase 17 rest: SPIRE and broker in-cluster e2e (agent pod mounts no secret), SPIRE entry deletion on quarantine, AWS SigV4 at egress | roadmap 17 | e7 | phase17 e2e extended; quarantine removes the entry |
| G8 | Flow-control noise: approvals per session in realistic agent traffic | ADR-0016 | e7 | Measured on an AgentDojo-style suite; tuning guide in agent-security.md |
| G9 | `CG-CODE-004` live name lists verified; names sync in `intel.yml` and Helm | Phase 10 report | e7 | Real lists parsed; cluster guards receive the snapshot |
| G10 | Audit: WORM S3 Object Lock binding, Rekor anchoring of checkpoints, audit logs per pod shipped to WORM | roadmap 20, PR-14b | e7 | WORM integration test against an S3-compatible test server; anchored checkpoint verifies |
| G11 | Garbage collection of expired state objects | PR-14a | 9e | **Done** in `9df0832` (`kubestate.Collect` every 10 min) |
| G12 | CRDs `v1alpha1` to `v1beta1` with conversion | PR-13 | 9e | Conversion webhook tests; upgrade e2e |
| G13 | GitHub org, first push, CI on GitHub, OpenSSF Scorecard, OSS-Fuzz | PR-3, PR-15 | user | CI green on GitHub |
| G14 | Plugin promotions to `supported` with external-suite scorecards; GPU or quantized serving | roadmap 10, ADR-0019 | e7 | Index tiers match Bench evidence |

### M6. Remaining roadmap phases

Each keeps its plan in the maturity or expansion plan; this table only fixes
the order and the entry criterion.

| Order | Phase | Entry criterion |
|---|---|---|
| 1 | 12 Continuous learning (rest) | M4.3 done: labels flow into Bench |
| 2 | 18 AI detection and response | M2 done: the session timeline exists |
| 3 | 16 RAG and data security | M1 done: findings and decisions are queryable |
| 4 | 11 Vendor integrations | G13 done: CI on GitHub for contract tests |
| 5 | 13 Ecosystem adapters | 11 done |
| 6 | 14 v1.0 GA hardening | G12, G13 done; all above green |
| 7 | 21 Privacy, 19 Workforce, 22 Fleet | Milestone C of the expansion plan |

## 3. Order and milestones

```
M0 ─► M1 ─► M2 ─► M3 ─► M4
        └► M5 (G1–G10, G14 run in parallel where files do not overlap)
M6 phases follow their entry criteria
```

| Milestone | Contents | Done when |
|---|---|---|
| A | M0, M1 | Findings and decisions are queryable from the CLI and API; e2e green |
| B | M2, M3.1–M3.4, G1, G4 | Agent activity and core views in the console; streaming inspection |
| C | M3.5–M3.11, M4, G2, G3, G5–G10 | All views, alerting, every open item closed or owned by a later phase |
| D | M6 in order | Per phase exit criteria in the roadmap |

## 4. Threats this plan adds (planned)

| ID | Threat | Planned control |
|---|---|---|
| T150 | The findings store becomes a store of sensitive content | Redacted evidence only (SEC-09), no raw prompts or argument values, retention, encryption at rest where the volume supports it |
| T151 | Query API used to map defenses (which ids are below target, which agents are watched) | Separate read-only `query` keys, namespace scoping, rate limits, audited queries |
| T152 | Suppressions used to hide an attack | Suppressions never affect enforcement, always expire, need an approver, and are audited and visible in a view |
| T153 | Query parser denial of service | Fuzzed parser, bounded query cost (time range, result size, facet cardinality) |
| T154 | Streaming inspection releases a harmful prefix before the end of the message | Hold-back window, tool calls released only when complete, fail closed for tool calls |

## 5. Decisions (resolved 2026-12-02)

The user applied the recommended options.

| # | Decision | Reason |
|---|---|---|
| 1 | **Default store: a stdlib segmented store in the worker** (no new dependency); the SIEM, through OCSF export, is the scale path; an external backend can be added later behind the same port, subject to the maturity gate | Keeps the core dependency-free and the maturity gate intact; large fleets already have a SIEM |
| 2 | **Retention: 30 days** for findings and decisions, configurable per deployment | Enough for investigations; bounds the sensitive data held (T150) |
| 3 | **Tika stays on 3.x** (3.4.0 pinned by checksum) | ADR-0014 names the 3.x line; a move to 4.x needs its own ADR and Bench run |
| 4 | **GitHub organization and first push: stays with the user** | Needs the user's account; G13 is blocked on it, and nothing else waits for it except G13 and Phase 11 |

## 6. Reporting

Progress goes in the roadmap rows and a new session record per milestone.
Each milestone report lists:
- the exit tests with their results;
- the gates run;
- any item moved to a later phase, with its reason.

A WP is not done while any item it raised is still open without an owner.
