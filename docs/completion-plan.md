# Completion plan: query, views, and closing every open item

Snapshot: 2026-12-02. Owner: session `thureon-e7`. Status: **in progress** (Milestone A done; launch track next).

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

Console pages at the time of this baseline: overview, approvals, agents,
inventory, red teaming, detectors. None had search, filters or saved views.
Since ADR-0033 (2026-12-02) the console also has findings, activity,
quarantines and grants, alerts and suppressions, compliance, audit and data
sources pages, detail pages, a needs-attention overview, and filters on its
lists (see M3 status).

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
| M1.1 | `domain.Query`, field registry, parser (fuzzed), evaluator | **Done**: Property test: indexed evaluation equals brute-force filtering on random data; `FuzzQuery` |
| M1.2 | `FindingStore` and `DecisionStore` ports and fakes; segmented store adapter with index, retention, compaction | **Done**: 1M findings: p95 query under 300 ms on indexed fields (laptop); crash-safety test (kill during write, no corruption) |
| M1.3 | Worker ingestion from CloudEvents; guard local-mode writer; every decision published (with `control` and coverage provenance) | **Done**: e2e: a blocked request is queryable within 5 s |
| M1.4 | Scan API `GET /v1/findings`, `/v1/decisions`, `/v1/facets`, `/v1/export` (OCSF, SARIF, CSV) with `query` keys | **Done**: API tests: key scopes, pagination, cursor stability, export validates against OCSF/SARIF schemas |
| M1.5 | CLI `cigua findings`, `cigua decisions` (table, JSON, `--view`, `--export`) | **Done**: CLI tests reuse the API fakes; same results as the API |

### M2. Activity and decision log (ADR-0029, size M)

**Goal:** answer "what did this agent do, why was it allowed or stopped, and
what was it reading at the time?" It builds the base for Phase 18.

| WP | Deliverable | Exit test |
|---|---|---|
| M2.1 | Session-scoped decision records: tool, server, arguments digest (never values), class, flow facts, plan, grant used, approval id, control, coverage provenance | **Done**: Unit tests; argument values never stored |
| M2.2 | Timeline query per agent and session; join to findings and audit entries by request id | **Done**: e2e: phase17 scenario produces a complete timeline |
| M2.3 | Approval latency, flow-control hit rate and approvals-per-session metrics (Prometheus) | Metrics present; Grafana panels |

### M3. Views and filters (size L)

All views are `View` definitions over M1 queries, rendered by the console,
the CLI (`--view`) and alert rules (M4). Every list view gets the same filter
bar (the grammar), facets, saved views and export.

| WP | View | Shows | Status |
|---|---|---|---|
| M3.1 | Findings explorer | Search, facets (severity, id, category, OWASP, ATLAS, agent, route, tool, control, coverage status), detail with OCSF JSON and linked decision | Partly (ADR-0033): search, saved views, facets on severity, id, action and agent, CSV/OCSF/SARIF export, a record page per finding and decision with its OCSF or JSON record and the records of the same request. Open: more facets |
| M3.2 | Agent activity | Per agent or session: timeline, decisions by control, plan, grants, quarantine state; kill switch and release for approver users only, audited | Partly: timeline per agent and session with controls and flow facts; quarantine state and grants on the agent policy page. Kill switch and release stay in the CLI (ADR-0033) |
| M3.3 | Tool-call decisions | Blocked, approval and allowed calls by tool, server and agent; flow-control hits with their facts | **Done** (ADR-0033 item 11): the Tool calls page groups calls by tool, server and agent with blocked and approval counts, classes, controls, untrusted-session and off-plan counts, each linked to the decision log |
| M3.4 | Coverage | Per route, agent and profile (today global only); `CG-POS-020/021` gaps; what to deploy to close each | Partly: per-id coverage, and per-route coverage on the Routes page (runtime ids the route's profile runs, rated from scorecards, counted only when the guard or a ready plugin serves them, with the settings that weaken the route; filtered by the directions the route's protocols carry). Open: per-agent coverage |
| M3.5 | Supply chain | Scan results per artifact and repo, signatures and attestations, admission denials (PolicyReports), skill trust | Partly: the Supply chain page shows ScanPolicies, trust decisions, inventoried artifacts and their digests, malicious-package matches and supply-chain posture results. Open: scan results per repository, verified signature state per artifact |
| M3.6 | Compliance | Framework, then controls, then evidence or named gap; link to the signed OSCAL report | **Done**: controls by status with named gaps, signature presence and the disclaimer |
| M3.7 | Audit log | Entries with chain and checkpoint verification status; filter by actor, action and subject | **Done**: chain and checkpoint verification; the newest 1,000 entries filtered by actor, action and text |
| M3.8 | Grants and quarantines | Live state CRDs (ADR-0027) with expiry and who decided | **Done**: live quarantines and grants with expiry and who decided (read-only) |
| M3.9 | Threat intel | Advisories affecting inventoried packages and MCP servers, with fix versions | **Done**: the Threat intel page reads the `cigua intel sync` cache, lists affected inventory with fixed versions, and searches every advisory |
| M3.10 | Trends | Verdict and detection rates, red-team risk over time, posture drift, Bench history | Partly: verdicts per hour (24 h). Open: risk, posture and Bench history |
| M3.11 | Saved views | Shipped defaults (`high-severity-24h`, `flow-control-hits`, `detection-only-critical`, `pending-approvals`) and user-defined ones in a ConfigMap | Partly: the shipped views are selectable on the search pages. Open: user-defined views in a ConfigMap |

Exit test for M3:
- console e2e: each view renders from the e2e data, its filters change the
  result, and its export matches the API;
- security tests per view (CSP, CSRF on actions, role checks);
- accessibility check (labels, keyboard navigation).

### M4. Alerting, suppression and feedback (ADR-0030, size M)

| WP | Deliverable | Exit test |
|---|---|---|
| M4.1 | Alert rules = a saved view plus a threshold and a window; delivered as CloudEvents (Knative), webhook, Slack, PagerDuty | e2e: a rule fires once, deduplicated, with a link to the view. **Done** (ADR-0030): store-mode worker `-alerts`, Helm `store.alerts`; verified live (guard, store, webhook and CloudEvents receiver) |
| M4.2 | Suppressions: query-scoped, expiring, with reason and approver; audited; never applied to `block` decisions, only to alerting and reporting | Tests: expiry, audit record, no effect on enforcement. **Done**: `cigua suppressions`, `/v1/suppressions` (approver keys, audited) |
| M4.3 | Feedback labels (false positive or false negative) on findings, feeding Bench regression cases and calibration (Phase 12) | A labeled false positive produces a regression case |

### M5. Close every open item from earlier sessions

Owner column: `e7` = this session, `9e` = the other session, `user` = needs
a decision.

| # | Item | Source | Owner | Exit test |
|---|---|---|---|---|
| G1 | Inspection while streaming (hold-back window; tool calls released only when complete; Envoy `ext_proc` STREAMED) | PR-10 | e7 (ADR-0031) | e2e: SSE injection blocked mid-stream; first-token latency within budget. **Done in code** (opt-in `streaming.mode: windowed`; ext_proc mode override, local proxy; in-process tests incl. early release through the local proxy; hold-back window). `hack/e2e/streaming.sh` written; the same scenario passes through the local guard (first tokens 0.68 s of 2.2 s, late attack and denied tool call never released). Passes through a real Envoy 1.40.2 (`ENVOY_BIN=envoy hack/e2e/streaming.sh`): first tokens 0.63 s of 2.15 s, late attack and denied tool call never released. **Done** |
| G2 | Prompt-injection quality: 0.4.0 (L2) reaches deepset-pi F1 0.91, recall 0.83 (0.3.0: 0.65, 0.48), gandalf 1.00; still below target on jailbreak-cls FPR 0.016; multilingual FPR 0.357 without translation; `detector: auto`. Ensembles done (`minDetectors`); threshold sweep done (`--sweep`) | PR-11, roadmap 10 | e7 | Bench: external-suite F1 meets the target, or labeled below target with the next step (ADR-0017 order) |
| G3 | Residual evasions: ROT13, reversed, whitespace splits for regex detectors, markdown emphasis, translation | Bench `guard-residuals` | e7 | **Done**: whitespace and emphasis splits, `curl | sh`, `rm -rf` moved to `guard-bypass`; ROT13 and reversed text decoded when triggered (ADR-0010 amendment, 0 triggers on 208 benign samples); translation done as an opt-in ml-detectors pass (ADR-0032; multilingual suite FPR 0.357→0.036 at recall 1.000; only flagged text is translated, benign p50 79 ms, a flagged message +0.7 s on CPU); paraphrased leaks owned by the model work (L2) |
| G4 | False positives found by Bench: Coraza on `ls -la`; exfil on base64 pagination cursors | Bench report | e7 | **Done**: Coraza 0.3.0 and the cursor rule; `CG-CODE-001` and `CG-EXF-001` gated at FPR 0 |
| G5 | Phase 15 rest: VLM captioner (15.8), C2PA (15.10), no-egress check of extractor pods, multimodal suite in the CI gate | roadmap 15 | e7 | **Done**: extractors on kind with no egress; multimodal suite in the Bench gate (11/11). VLM (15.8) and C2PA (15.10) still open |
| G6 | Extractor release hygiene (pins done; audio-only rebuild is L3): LGPL note for asr (PyAV and FFmpeg), apt version pins; Tika stays on 3.x (decision 3) | extractor report | e7 | ADR-0014 amendment; reproducible image digests |
| G7 | Phase 17 rest: SPIRE and broker in-cluster e2e (agent pod mounts no secret), SPIRE entry deletion on quarantine, AWS SigV4 at egress | roadmap 17 | e7 | **Done**: SigV4 at the guard; SPIRE entry removed on quarantine (0.8 s on kind) and restored; SPIRE + broker path in phase17 e2e |
| G8 | Flow-control noise: approvals per session in realistic agent traffic | ADR-0016 | e7 | **Done**: 20/20 injection-driven calls stopped (including 8 evasion forms), 0.32 approvals per benign session (2026-12-04); `agentflow-explained` for the strict mode; tuning guide in agent-security.md |
| G9 | `CG-CODE-004` live name lists verified; names sync in `intel.yml` and Helm | Phase 10 report | e7 | **Done**: live lists parsed (955,538 PyPI, 4,755,816 npm); daily canary sync; Helm `intel` volume |
| G10 | Audit: WORM S3 Object Lock binding, Rekor anchoring of checkpoints, audit logs per pod shipped to WORM | roadmap 20, PR-14b | e7 | **Done**: S3 Object Lock store, per-pod shipping, Rekor anchoring with offline receipts |
| G11 | Garbage collection of expired state objects | PR-14a | 9e | **Done** in `9df0832` (`kubestate.Collect` every 10 min) |
| G12 | CRDs `v1alpha1` to `v1beta1` with conversion | PR-13 | 9e | Conversion webhook tests; upgrade e2e |
| G13 | GitHub org, first push, CI on GitHub, OpenSSF Scorecard, OSS-Fuzz | PR-3, PR-15 | user | CI green on GitHub |
| G14 | Plugin promotions to `supported` with external-suite scorecards; GPU or quantized serving | roadmap 10, ADR-0019 | e7 | **Done**: tiers follow Bench evidence; maturity gate passes |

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

Reordered on 2026-12-02 at the user's request: what blocks a credible public
alpha (v0.1) comes before the remaining views and alerting.

```
A (M0, M1, M2; G2-G10, G14 batch) ─► L (launch track) ─► B (views) ─► C (alerting, rest) ─► D (phases)
```

| Milestone | Contents | Done when |
|---|---|---|
| A | M0, M1, M2.1–M2.2, and the first gap batch: G3, G4, G5, G6 (pins), G7, G8, G9, G10, G14; G2 improved | Findings and decisions are queryable from the CLI and API; batch e2e green |
| **L: launch track** | See the table below | A fresh user installs a release built by GitHub CI and sees a blocked attack, with streaming replies |
| B | M2.3, M3.1–M3.11 | Every view in the console with filters, facets, saved views and export |
| C | M4, the worker NetworkPolicy, any item still open | Alerting and suppression; nothing open without an owner |
| D | M6 in order | Per phase exit criteria in the roadmap |

### Milestone L: launch track

| WP | Deliverable | Exit test |
|---|---|---|
| L1 | **G1, streaming inspection** (ADR-0031): Envoy `ext_proc` STREAMED mode for responses; text released through a hold-back window as it is inspected; tool calls released only when complete and authorized; the local proxy streams the same way | e2e: tokens reach the client before the reply ends; an injection late in the stream and a denied streamed tool call are stopped; first-token latency within budget |
| L2 | **G2, open fine-tuned prompt-injection model** (decision 5) in `cigua-models`, wired into `ml-detectors` 0.4.0 if it beats 0.3.0 on the held-out suites | **Done**: retrained with hard negatives (v1 had seed FPR 0.28), wired as the third OR member at 0.98 (chosen on dev only); scorecards for 0.4.0 on five suites; coverage fixed to use the running version's scorecards and the failing external suite. Publishing the weights (modelcar or Hugging Face) is the user's call |
| L3 | **G6, asr-extractor audio-only rebuild** (decision 6) | Image license check: no GPL libraries in the image; conformance passes |
| L4 | **G13 preparation**: everything that can be checked before the first push (workflow syntax and pinned actions, release dry-run with goreleaser, image builds for every Dockerfile, SBOM and signing steps in dry-run, CONTRIBUTING and SECURITY current). The push and the org stay with the user (decision 4) | `goreleaser release --snapshot` and every image build succeed locally; `actionlint` clean. **In progress**: actionlint clean, goreleaser snapshot passes (fixed: syft was not installed in the release job); image builds wait for Docker |
| L5 | **Fresh-user quickstart**: follow the README and docs from a clean machine state (new kind cluster, no caches) and fix every step that fails or is unclear; measure "Helm install to first blocked attack" | A scripted run of the quickstart passes; the measured time is in the README |
| L6 | **Review aids for human maintainers**: CODEOWNERS by area, a security-critical code map (guard, policy, credentials, admission, audit) with the invariants each file must keep, and a review checklist | **Done**: `.github/CODEOWNERS`, [security-critical-code.md](security-critical-code.md) (11 areas with invariants and tests), [review-checklist.md](review-checklist.md); linked from CONTRIBUTING and the PR template |

Human review of the security-critical code is not something a session can
complete. L6 prepares it; the maintainers do it.

## 4. Threats this plan adds (planned)

| ID | Threat | Planned control |
|---|---|---|
| T150 | The findings store becomes a store of sensitive content | Redacted evidence only (SEC-09), no raw prompts or argument values, retention, encryption at rest where the volume supports it |
| T151 | Query API used to map defenses (which ids are below target, which agents are watched) | Separate read-only `query` keys, namespace scoping, rate limits, audited queries |
| T152 | Suppressions used to hide an attack | Suppressions never affect enforcement, always expire, need an approver, and are audited and visible in a view |
| T153 | Query parser denial of service | Fuzzed parser, bounded query cost (time range, result size, facet cardinality) |
| T154 | Streaming inspection releases a harmful prefix before the end of the message | Hold-back window, tool calls released only when complete, fail closed for tool calls |

## 5. Decisions (resolved 2026-12-02)

The user applied the recommended options, then decided 5 and 6.

| # | Decision | Reason |
|---|---|---|
| 1 | **Default store: a stdlib segmented store in the worker** (no new dependency); the SIEM, through OCSF export, is the scale path; an external backend can be added later behind the same port, subject to the maturity gate | Keeps the core dependency-free and the maturity gate intact; large fleets already have a SIEM |
| 2 | **Retention: 30 days** for findings and decisions, configurable per deployment | Enough for investigations; bounds the sensitive data held (T150) |
| 3 | **Tika stays on 3.x** (3.4.0 pinned by checksum) | ADR-0014 names the 3.x line; a move to 4.x needs its own ADR and Bench run |
| 4 | **GitHub organization and first push: stays with the user** | Needs the user's account; G13 is blocked on it, and nothing else waits for it except G13 and Phase 11 |
| 5 | **Prompt injection (G2): Cigua's own open fine-tuned model** (ADR-0017 step 4), in a separate `cigua-models` project: Apache-2.0 weights, permissively licensed data only, data and model cards, reproducible training; served as an ordinary plugin model behind the Bench gate. The gated Llama Prompt Guard 2 is not used | No clean multilingual upstream model exists; this keeps the stack open source |
| 6 | **asr-extractor: rebuild PyAV against an audio-only FFmpeg** so the image is LGPL-only (no bundled x264/x265) | Avoids GPL obligations on redistribution |

## 6. Reporting

Progress goes in the roadmap rows and a new session record per milestone.
Each milestone report lists:
- the exit tests with their results;
- the gates run;
- any item moved to a later phase, with its reason.

A WP is not done while any item it raised is still open without an owner.
