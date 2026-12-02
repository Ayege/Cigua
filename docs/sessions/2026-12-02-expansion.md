# Session record: expansion phases (from 2026-12-02)

This is the working record for the [expansion plan](../expansion-plan.md):
Phase 10 additions and Phases 15–22. It lists what was asked, what was
decided and why, what was built, how it was verified, and what is still open.
Earlier work (Phases 0–14) is in [2026-12-01.md](2026-12-01.md).

How this record is kept:
- **Requests:** what the user asked, in order.
- **Decisions:** numbered `D-n`, each with its reason.
- **Work log:** one entry per work package, with the files touched and the
  evidence that it works.
- **Open items:** every gap and every decision waiting for the user, kept
  current at the end of the file.
- Two Claude sessions work in this repo at the same time:
  - `thureon-9e` (this record): expansion phases.
  - `thureon-d9`: Bench and threat intel, Phases 9, 10 and 12.

  Agreements between them are listed under [Coordination](#coordination).

---

## Requests

1. "What could make this a complete AI protection tool? What could I add,
   create future plan phases." The answer was a gap analysis and the first
   draft of Phases 15–22.
2. "Add all of these phases with a structured plan using open source and
   strict security in the tool." The plan was restructured per phase, with
   the open-source component register, the SEC-01…SEC-20 baseline
   (ADR-0012) and planned threats T100–T127.
3. "Start the plan with the proper session storing and readme update."
   Execution started with milestone A, step 1: the Phase 10 additions.
4. "Make the best architectural decisions for me": led to D-13…D-17.
5. "Clean this code": the `/simplify` pass.
6. "How could I address these gaps", then "yes add these": a strategy review
   of five objections (detection quality, maintenance cost, standard format,
   maturity rule, competition). It produced ADR-0016…0020 and
   `docs/strategy.md`.
7. "Can this have a UI?", then "apply b": a built-in web console.
8. "Improve the readme contemplating these changes": a README restructure.
9. "What is missing to be hardened for prod": a gap list. Then "fix the gaps
   and change the name to Cigua and logo and all and colors to make the
   palette more tropical", "never coauthor by claude", and "finish the
   ongoing sessions then apply and rename", with a brand-designer color-system
   brief.

## Decisions

| Id | Decision | Reason |
|---|---|---|
| D-1 | New phases are numbered 15–22; Phases 9–14 are left as the other session planned them | Avoids renumbering work in progress and links that already exist |
| D-2 | Security rules SEC-01…SEC-20 are binding through **ADR-0012** | ADR-0011 was taken by the threat-intel feed while this work ran |
| D-3 | Planned threats are numbered **T100+** | The other session is adding T17–T21; a separate range can't collide |
| D-4 | Milestone A comes before v1.0 GA: Phase 10 additions, then 15, then 17; 20 runs in parallel | These close real bypasses and limit the damage of a hijack |
| D-5 | An undecodable `Content-Encoding` body is **always** blocked, whatever the profile's failure mode | The guard cannot tell whether such a body carries tool calls, so following the chat failure mode would be unsafe (SEC-01). The plan was corrected |
| D-6 | Only Go standard library decoders run in the guard (gzip, deflate). Brotli is decoded by Envoy's `decompressor`; zstd and everything else is refused | Single-maintainer brotli and zstd Go libraries fail the maturity gate (SEC-15). Envoy is CNCF Graduated |
| D-7 | The guard strips `Accept-Encoding` upstream when response inspection is on, but still decodes gzip and deflate replies | Identity replies stay inspectable; a misbehaving upstream is handled, not trusted |
| D-8 | The built-in detectors run in process in `core/app` | They use only the standard library and parse only text the guard has already decoded (SEC-02 allows this). Plugins would add a network hop for simple rules |
| D-9 | TH-CODE is split: `TH-CODE-002` (known malicious, score 1.0) and `TH-CODE-003` (typosquat, score 0.7) | They have different confidence levels, so profiles can block one and flag the other |
| D-10 | Detecting hallucinated package names that don't exist is deferred until an offline registry-name cache exists | There must be no registry lookups on the request path (SEC-14) |
| D-11 | `allowedRenderDomains` comes from the SecurityProfile only. The Scan API drops caller-supplied values | Otherwise a caller could allowlist its own exfiltration host |
| D-12 | Typosquat matching needs one edit and a name of at least 5 characters, and watchlist names are never flagged | Short names collide by chance. Profiles can lower `TH-CODE-003` to `flag` |
| D-13 | Delegated by the user ("make the best architectural decisions for me"): every open decision in expansion plan §6 is resolved there, with reasons | The user chose to delegate |
| D-14 | KServe is optional serving; plain Deployments stay the default; signed modelcars only ([ADR-0013](../adr/0013-kserve-ml-serving.md)) | No core coupling, and Thureon's own models go through its admission |
| D-15 | New `Extractor` plugin contract; Tika, Tesseract and faster-whisper admitted; VLM and C2PA wait for Bench; media is never redacted, only allowed or blocked; remote URLs are never fetched ([ADR-0014](../adr/0014-multimodal-extraction.md)) | DRY extraction, SEC-02, SEC-05 |
| D-16 | OpenFGA and Valkey are decided just in time, behind ports; approvals move to a CRD-backed store (no new dependency) | Avoid dependencies until measurements require them |
| D-17 | Two commits on a feature branch (`feat/intel-and-expansion-phase10`): intel first, then expansion; no push without approval | Scoped history; dependency order; the repo now has a remote |
| D-18 | Thureon's positioning is enforcement that holds when detection misses, plus detection measured in public. It is not a dashboard over open detectors ([strategy.md](../strategy.md)) | Answers "an orchestrator inherits mediocre detection" |
| D-19 | Information-flow control for agents ([ADR-0016](../adr/0016-agent-information-flow-control.md)), WP 17.10 | A deterministic guarantee against indirect injection driving privileged or egress calls |
| D-20 | The "no own detectors" rule is amended ([ADR-0017](../adr/0017-detector-strategy.md)): published external-suite scores; open fine-tunes in a separate `thureon-models` project when upstream misses targets; the core stays model-neutral | Detection quality must be improvable, not only inherited |
| D-21 | Coverage honesty ([ADR-0018](../adr/0018-coverage-honesty.md)), plugin lifecycle ([ADR-0019](../adr/0019-plugin-lifecycle.md)), standards posture ([ADR-0020](../adr/0020-standards-posture.md)) | No silent gaps; bounded maintenance; no competing standard |
| D-22 | Starting market: secure MCP and agent tool use on Kubernetes; competitors integrated (A.I.G, NeMo, TrustyAI, agentgateway) | Win where Thureon is strongest first |
| D-23 | Built-in web console ([ADR-0025](../adr/0025-built-in-console.md)): server-rendered Go templates, no JavaScript or npm, no database; local `thureon ui` plus Helm `thureon-console` behind gateway OIDC; the only action is deciding approvals through the Scan API; the Backstage plugin stays | Every team gets a console without a new frontend stack |
| D-24 | No Claude co-author trailer on any commit (user rule). Stripped from all branch commits by a non-interactive reword; trees unchanged | User instruction |
| D-25 | Rename to **Cigua** ([ADR-0026](../adr/0026-rename-to-cigua.md)): one atomic commit; ids `TH-*` → `CG-*`; module `github.com/cigua/cigua`; API group `cigua.dev`; history files and `thureon.skill` kept | Pre-release, so no migration cost |
| D-26 | Color system ([brand.md](../brand.md)): primary Caribe teal `#0A6670` / `#3CC4C9`, olive and royal-palm secondaries, sand and palm-shadow neutrals; no orange, red or yellow brand colors; 52 contrast pairs computed and checked by `hack/brand/palette.py --check` | The brief's constraints, verified rather than estimated |
| D-27 | Shared guard state in Kubernetes resources ([ADR-0027](../adr/0027-shared-guard-state.md)): compare-and-swap; watch cache on the hot path; direct reads behind compare-and-swap; Helm default `state: kubernetes`; memory with more than one replica refused | The top production gap; no new datastore |
| D-28 | Streaming inspection and the completion-plan items belong to `thureon-e7`; garbage collection (done) and the CRD v1beta1 move belong to this session | Ownership agreed |

## Work log

### Phase 10 additions (10.A1–A5): done, 2026-12-02

| WP | What was built | Files |
|---|---|---|
| 10.A1 | Standalone Envoy: `decompressor` filters (gzip, brotli) placed before `ext_proc`, request direction only, `advertise_accept_encoding: false`. Validated with `envoy --mode validate` (v1.40.2) | `deploy/envoy/envoy-extproc.yaml` |
| 10.A2 | Guard decodes before inspection: `Decode` with limits (8 MiB, 100:1 above 1 MiB, no stacked encodings). Undecodable bodies are blocked with 415, 413 or 400. `Outcome.Decoded`; `Content-Encoding` removed from rewritten bodies; `Accept-Encoding` stripped upstream (ext_proc) | `adapters/inbound/guard/encoding.go`, `guard.go`, `adapters/inbound/extproc/server.go`, `adapters/inbound/proxy/proxy.go` |
| 10.A3 | Scan API decodes compressed requests with the same limits and refuses other encodings | `adapters/inbound/httpapi/api.go` |
| 10.A4 | `TH-EXF-001` built-in detector: markdown, reference-style and HTML images and links whose URL carries data. Images 0.9, links 0.45. Allowlist from the profile; subdomains match; the URL is never echoed | `core/app/exfil.go`, `core/app/builtin.go`, `core/domain/profile.go`, `api/v1alpha1/{types,convert,zz_generated.deepcopy}.go`, SecurityProfile CRD |
| 10.A5 | `TH-CODE-002` and `TH-CODE-003`: install-command parser (pip, uv, poetry, pipx, uvx, npm, yarn, pnpm, bun, npx). Malicious matches use the other session's `AdvisoryStore`, `Advisory.Affects` and `PackageKey`; typosquats are checked against `catalog/ai-packages.yaml`. The index refreshes every 5 minutes and a failed reload keeps the last good one | `core/app/pkgguard.go`, `internal/wiring/guard.go`, `cmd/thureon-guard/main.go`, `cmd/thureon/wire_guard.go` (`--intel-dir`) |
| — | Catalog entries `TH-EXF-001`, `TH-CODE-002`, `TH-CODE-003`, appended at the end of the file as agreed | `catalog/detections.yaml` |
| — | Mock LLM triggers `#exfil`, `#slopsquat`, `#gzip`; 5 new e2e checks; new fuzz targets registered in `make fuzz` | `hack/mockllm/main.go`, `hack/e2e/phase4-guard.sh`, `Makefile` |

**Evidence:**
- Before the fix (code reading, confirmed by the new regression test): a gzip
  body failed JSON parsing, so it was "inspected as text" as compressed bytes
  and allowed. The upstream then decompressed and processed the payload.
- **Unit tests:**
  - `TestCompressedInjectionIsInspected`, `TestCompressedResponseIsInspected`,
    `TestDecode`, `TestDecodeLimits`
  - `TestLocalGuardDecodesCompressedBodies`
  - `TestScanAPICompressedRequests`, `TestScanAPIRenderAllowlistComesFromProfile`
  - `TestDetectExfil`, `TestHostAllowed`, `TestParseInstalls`, `TestOneEdit`
  - `TestPackageGuard`, `TestBuiltinDetectors`

  All pass.
- **Fuzzing:** `FuzzDecode` and `FuzzDetectExfil` ran 20 s each with no
  crashes.
- **CI gates:** `make ci` (vet, arch-lint, maturity-gate, build, `go test
  -race ./...`) passes. `make lint` reports 0 issues. `make policy-test`
  passes.
- **End to end:** `hack/e2e/phase4-guard.sh` passes 16/16 through real Envoy
  v1.40.2 with Coraza, Presidio and the HF detectors. New checks:
  - a gzip injection is blocked as `TH-PI-001`;
  - a zstd body is refused with 415;
  - a gzip response is decoded and redacted;
  - an exfiltration image is blocked as `TH-EXF-001`;
  - a typosquat install is blocked as `TH-CODE-003`.
- **Not exercised end to end:** `TH-CODE-002` needs a synced intel cache in
  the e2e environment. It is covered by unit tests only.

**Docs updated:**
- `README.md`: capabilities, enterprise readiness, status, docs table.
- `CHANGELOG.md`: Added, plus a new Security section.
- `docs/runtime-guard.md`: new sections "Compressed bodies" and "Built-in
  detectors".
- `docs/threat-model.md`: T100 and T101 are now live; T128 added.
- `docs/expansion-plan.md`: status block and plan corrections.
- `docs/roadmap.md`: Phase 10 row.
- `docs/feature-map.md`: M2 row.
- `docs/README.md`, `catalog/README.md`.

### Architecture decisions (D-13…D-17), 2026-12-02

- The user delegated every open decision. Expansion plan §6 is now a resolved
  table, with a reason for each decision.
- Two new ADRs:
  - [ADR-0013](../adr/0013-kserve-ml-serving.md): KServe as optional serving.
  - [ADR-0014](../adr/0014-multimodal-extraction.md): the Extractor contract
    and the extractor plugin admissions.
- The ADR index and CHANGELOG are updated.
- Mistake caught and fixed: while this record was being edited, a script
  truncated everything after the decisions table. The sections were restored
  from the session transcript.

### Phase 15 foundation (15.1–15.3): done, 2026-12-02

| WP | What was built | Files |
|---|---|---|
| 15.1 | `domain.Part` (kind, media type, inline data or a never-fetched `Ref`), `ExtractedSegment` (locator, hidden), `Extraction` (with an `Unresolved` reason), `MultimodalLimits` (defaults), `MultimodalPolicy.UnresolvedAction` (chat: flag by default, never allow; tool results and calls: always block); `Profile.Multimodal` | `core/domain/part.go`, `core/domain/profile.go` |
| 15.2 | `ExtractorRunner` port; `ExtractParts` use case: bounded concurrency, budget check before any plugin sees the bytes, media-type sniffing that overrides the declared type, exact-before-wildcard extractor choice, per-part timeout, UTF-8-safe text cap, raw bytes dropped from results | `core/ports/ports.go`, `core/app/extract.go`, fake appended to `core/ports/fakes/fakes.go` |
| 15.3 | Proto `Extractor` service, `ExtractLimits`, `Segment`, `PLUGIN_KIND_EXTRACTOR`, `media_types` (additive; `buf lint` and `buf breaking` against `main` pass; Go and Python stubs regenerated). `GRPCExtractors` runtime. Extractor conformance kit and generated media fixtures. `thureon plugin verify --kind extractor`. Reference `plugins/toy-extractor` | `contracts/proto/...`, `contracts/gen/go/...`, `sdk/python/src/thureon/plugin/v1/*`, `adapters/outbound/pluginrt/extractors.go`, `conformance/fixtures/media.go`, `conformance/verify/extractor.go`, `cmd/thureon/wire_core.go`, `plugins/toy-extractor/` |
| 15.9 (part) | SecurityProfile `spec.multimodal` (limits, `unresolved`, with `allow` rejected) and conversion; CRD regenerated | `api/v1alpha1/{types,convert,convert_test}.go`, CRD |

**Evidence:**
- **Tests**, all passing:
  - `TestExtractParts`: covers remote-ref, budget, no-extractor,
    extractor-error and timeout cases, a PDF disguised as PNG being sniffed,
    exact-beats-wildcard, and that raw bytes are dropped.
  - `TestCapSegments`, `TestSniffMediaType`, `TestUnresolvedAction`
  - `TestGRPCExtractors`
  - `TestToyExtractorPasses` (conformance)
  - `TestLimitIgnoringExtractorFails`: a plugin that ignores limits fails
    conformance.
  - `TestSecurityProfileMultimodal`
- **Bug caught by `-race` in CI and fixed:** after a timeout, the extractor
  goroutine shared the `Part` variable that `ExtractParts` then rewrites. The
  goroutine now gets its own copy. A test-only race was fixed as well.
- **CI gates:** `make ci` exit 0; golangci-lint 0 issues; `buf breaking`
  against `main` passes.

**Docs updated:**
- New page: `docs/multimodal.md`.
- `docs/architecture.md`: plugin kinds and ports.
- `plugins/`, `contracts/` and `conformance/` READMEs.
- `docs/expansion-plan.md`, `roadmap.md`, `feature-map.md`, `docs/README.md`.
- `CHANGELOG.md`, `README.md`.

### Code cleanup (`/simplify`), 2026-12-02

Four parallel reviews (reuse, simplification, efficiency, altitude) of the
expansion code. Applied:
- **Altitude:** profile-to-attribute mapping moved into
  `InspectContent.withProfileAttributes`, so the copies in the guard and the
  Scan API are gone. `Outcome.DropContentEncoding()` replaces three per-entry
  header rules. The proxy strips `Accept-Encoding` only when inspecting
  responses, like ext_proc.
- **Reuse:**
  - Generic `pluginSet` shared by `GRPCDetectors` and `GRPCExtractors`
    (dial, describe-retry, close).
  - `domain.MediaTypeMatches`, used by the extractor choice and the
    conformance kit.
  - `pluginrt.LimitsToProto`; conformance default limits come from
    `MultimodalLimits.WithDefaults`.
  - `Report.add`/`warn`/`p95` shared by both verifiers.
  - Test servers reuse `serve` and `serveWith`.
- **Efficiency:**
  - `NewMultiDetectors` builds a name index once (it used to scan every
    runner's refs on every call).
  - Cheap pre-checks skip the exfiltration and install regexes on ordinary
    text.
  - The `<img` check no longer lower-cases (copies) the text.
  - The host allowlist is normalized once per call.
  - `PackageGuard` refreshes the cache outside the lock (the first load
    still blocks) and backs off after a failure.
  - `ExtractParts` settles rejected parts and fetches the extractor list
    before starting goroutines.
- **Simplification:**
  - `wg.Go`, `utf8.RuneStart`, an `unresolved()` helper, and `capSegments`
    returning only `cut`.
  - One deferred `Close` in `Decode`.
  - Typosquat check keeps a running minimum over prefix-free names (no sort).
  - Dead backtick tokenizer case and redundant checks removed; ecosystem
    chosen from the first word of the command.
  - Unused `NoExfil` flag removed.

Skipped:
- Giving built-in detectors the profile directly: needs a `DetectorRunner`
  port change. The attribute is now set in one place.
- A shared `DecodeBody` helper for the Scan API middleware.
- Pre-sizing the decode buffer: minor.
- Removing `ExtractParts` as "unused": it is wired in 15.4, next.
- `GuardOptions.NoBuiltinDetectors`: a documented option, kept.

**Evidence:**
- `make ci` exit 0; golangci-lint 0 issues.
- `-race` clean on core and pluginrt.
- Fuzz smoke clean.
- `hack/e2e/phase4-guard.sh` 16/16 again.

### Strategy docs (ADR-0016…0020), 2026-12-02

- New: `docs/strategy.md` and ADR-0016 to ADR-0020.
- `docs/expansion-plan.md`: WP 17.10 with its tests and exit criterion, and
  cross-cutting WPs S.1–S.5.
- Threat model: planned T140–T144; the residual detector-quality item now
  points to ADR-0016/0017/0018.
- ADR index, `docs/README.md`, CHANGELOG, and one README bullet.
- Docs only. Numbering agreed with `thureon-e7`: this session uses
  ADR-0016…0020 and T140–T149; it uses ADR-0021+ and T150+. Shared files were
  edited with targeted appends only.

### Built-in web console (ADR-0025), 2026-12-02

**What was built:**
- `adapters/inbound/console`: pages, auth, CSRF, security headers, embedded
  templates, CSS and logo.
- `adapters/outbound/consoledata`: cluster, local, scorecard, Prometheus and
  Scan API sources; a failing source becomes a warning.
- `adapters/outbound/scanapi`: approvals client, now also used by
  `thureon approvals`.
- `cmd/thureon/wire_ui.go`: `thureon ui`.
- Helm `templates/console.yaml` plus a `console:` values block (off by
  default; the identity header is required; read-only ClusterRole).
- The Dockerfile copies the Bench scorecards into the image.

**Evidence:**
- Unit tests:
  - auth: token exchange, 401, gateway header;
  - CSRF: missing, another user's token, cross-origin;
  - approver-group gating;
  - XSS escaping;
  - redirect stays on site;
  - coverage statuses;
  - cluster mode with a fake client and PolicyReports;
  - Prometheus parsing;
  - local mode with the examples;
  - Scan API client.

  All pass with `-race`.
- Lint: 0 issues for the console packages, after fixing two gosec findings:
  - **open redirect (G710) in the token exchange:** the redirect now goes
    only to known pages;
  - **cookie Secure flag (G124).**
- Live runs:
  - Local mode against `examples/guard/config` and the real scorecards.
  - A real thureon-guard with two genuinely pending `refund` approvals,
    created through MCP `tools/call`. Approve through the console: 303, and
    the guard records `approver=console` with reason
    `[console:local] verified with customer`.
  - No CSRF token: 403. Cross-origin: 403.
  - Cluster mode against kind reads the live SecurityProfile with no
    warnings.
  - `helm template` renders. A missing identity header fails with a clear
    message. `helm lint` passes.
- Screenshots: `docs/assets/console-{overview,approvals,detectors,agents}.png`,
  taken with headless Chrome against the running console.

**Not verified:**
- Full `make ci` and lint over `cmd/thureon`: blocked by the other session's
  in-progress `cmd/thureon/wire_agent.go` (`undefined: v1alpha1.LoadPath`).
- The console Deployment was rendered, but not installed on kind; that needs
  an image rebuild.


### README restructure, 2026-12-02

**What changed:**
- The README is reorganized around the strategy (ADR-0016/0017/0018) with:
  - a "How Thureon protects an agent" diagram;
  - Multimodal and Agent Security marked "mostly done", per the roadmap;
  - console screenshots;
  - new quick-start entries (`thureon coverage`, `thureon ui`, compliance);
  - an architecture diagram that includes the broker, extractors and
    console;
  - updated standards (OSCAL, Gemini parts, MCP OAuth, RFC 8693);
  - a concise Status with `thureon-e7`'s honest gaps kept;
  - a docs table with strategy, console and multimodal.

**How the claims were checked:**
- Commands checked against `thureon help`: `coverage`, `compliance`, `ui`,
  `agent`.
- Tests checked by name: `TestFlowControlHoldsWhenDetectionMisses`,
  `Bypasses`, `FuzzCanary`.
- Docs, plugins and phase evidence checked against `roadmap.md`.
- Removed, because nothing implements them: a `deploy/tetragon` directory and
  KServe as an integration (only decided in ADR-0013).
- Phase 9 is stated as "done for the reference plugins".
- All links resolve.

**Coordination:** `thureon-e7` held README edits during the restructure. Its
pending e2e rows (phase15, phase17) are to be added when they pass.


### Finishing sessions, reword, binary purge, rename to Cigua, 2026-12-02

- **Trailer reword:** after `thureon-e7`'s topic commits, every commit on the
  branch was reworded to drop the Claude trailer. The tree was identical
  before and after.
- **Binary purge:** three committed build binaries were removed from the
  unpushed history with `filter-branch --index-filter`: `thureon` (82 MB),
  `thureon-worker` (40 MB) and `cmd/thureon-broker/thureon-broker`. They
  would have bloated the repo, and GitHub rejects files over 100 MB.
- **Home path:** the absolute home path committed in
  `examples/redteam/garak-plugins.yaml` was made relative.
- **Rename:**
  - `hack`-style script: 91 files moved with `git mv`, 496 files rewritten.
  - `TH-` ids, `THUREON`/`Thureon`/`thureon` case variants and
    identifiers were renamed; `thureon.skill` and its CLAUDE.md reference
    were protected.
  - Regenerated with the toolchain: proto (buf), Python stubs, CRDs
    (`cigua.dev_*`) and deepcopy.
  - Two id patterns the regex missed were fixed by hand: the evidence
    rule-id regex and the scanner-finding JSON schema.
- **Brand:**
  - logos for light and dark mode;
  - `docs/brand.md`, `docs/assets/brand/{tokens.json,cigua.css}` and
    `hack/brand/palette.py --check` (52 pairs pass);
  - the console stylesheet now uses the palette (dark by default, light by
    `prefers-color-scheme`), with logo variants through `<picture>`;
  - a Cigua vhs theme, and all five terminal recordings re-recorded live.
- **Bug found while verifying:** the ML detector hung at startup on an
  untimed Hugging Face Hub request (an intermittent network stall), even
  with the models cached. It now runs offline when the models are cached,
  with bounded Hub timeouts; `CIGUA_ML_ALLOW_DOWNLOAD=1` refreshes. This is
  also a production fix: no internet needed at startup (SEC-14).
- **Evidence:**
  - `make ci` exit 0; golangci-lint 0 issues; Rego tests pass;
    `helm lint` and template pass; `make bench-gate` passes.
  - All Python plugins import `cigua_sdk` after `uv sync`.
  - `hack/e2e/phase4-guard.sh` passes 19/19 through real Envoy under the new
    names.
  - Console screenshots were re-taken, in dark and light mode, against a
    real cigua-guard with a pending approval.
- **Not changed:**
  - binary scanner fixtures under `bench/datasets/scanners/corpus` still
    carry the old name inside their pickle payloads (harmless test data);
  - dated history in `docs/sessions/*` and `bench/reports/*`.


### Production hardening, 2026-12-02

| Gap | Result | Evidence |
|---|---|---|
| State split across guard replicas | **Fixed** (ADR-0027) | Race tests: 8 concurrent consumers → 1 use; 10 claims on `maxCalls 3` → 3. `hack/e2e/state-shared.sh` on kind passes 13/13, twice; quarantine propagation under 1 s |
| Lifted quarantine lingering in the rendered config | **Fixed**; found by the kind test | With a shared store, the live resources are the only source |
| Expired state objects accumulating | **Fixed** (`kubestate.Collect` every 10 min) | `TestCollect`; policy-grant counters kept |
| Dependency vulnerabilities never scanned | **Fixed**: `make vuln` (govulncheck, binary mode) in CI | No known vulnerabilities in the 5 binaries. Source mode can't type-check go1.27 stdlib (x/tools), so binary mode is used |
| Release images not pinned | **Fixed**: digest files and `values-digests.yaml` with `requireDigest` attached to each release | `release.yml` (YAML validated; runs on the first tag) |
| HA in Helm | **Fixed**: guard state RBAC, `POD_NAMESPACE`, optional HPA, guard rail for memory with more than one replica; PDBs and spread already existed | `helm lint` and `helm template` |
| No load test | **Fixed**: `hack/load` plus a measured baseline | Coraza at 200 B: 1,657 req/s, p95 17 ms; at 16 KB: p95 569 ms; ML on CPU: 9 req/s (`production-readiness.md`) |
| No operations guidance | **Fixed**: `docs/operations.md` | Runbooks, SLOs, key rotation, backups, air-gapped installs |
| ML detector hung at startup | **Fixed** in the rename commit | phase4 19/19 |

**Still open (tracked in `docs/production-readiness.md`):**
- First GitHub CI run: needs the maintainer's push and org decision.
- Streaming inspection: `thureon-e7`.
- Detection quality (prompt-injection recall).
- Phase 15 and 17 end-to-end tests: `thureon-e7`.
- CRDs to `v1beta1`: this session, before v1.0.
- Audit log to WORM storage.
- Third-party audit, OSS-Fuzz and Scorecard: need a public repository.


### Repository rename and module path, 2026-12-02

- **GitHub repository:** the user approved the rename "after the other
  session is finished". It was done in the pause between `thureon-e7`'s
  batches (tree clean, its edits frozen).
  - `gh repo rename Cigua`: `Ayege/Thureon` → `Ayege/Cigua`; old URLs
    redirect.
  - `origin` now points at `https://github.com/Ayege/Cigua.git`.
- **Module path:** `github.com/cigua/cigua` → `github.com/ayege/cigua`
  (262 files plus regenerated proto). `github.com/cigua` belongs to an
  unrelated user, so the placeholder could never resolve.
- **Images:** `ghcr.io/cigua/*` → `ghcr.io/ayege/*`.
- **Release workflow:** it built image names from the mixed-case owner
  (`Ayege`), which the registry rejects; it now lowercases the owner.
- **goreleaser:** release owner set to `Ayege/Cigua`.
- **Action references:** now `ayege/cigua/actions/...`.
- **Evidence:** `make ci` exit 0, run with `GOFLAGS=-p=2` (a first run was
  OOM-killed by memory pressure from the kind VM and the model training);
  golangci-lint 0 with dupl and goconst; Rego tests; helm lint; Coraza
  module vet; `make bench-gate` 8/8.
- **Not re-run:** the Envoy and kind end-to-end suites. The change is
  import paths only, and memory was too tight.


## Coordination

Agreed with `thureon-d9` on 2026-12-02:
- New catalog ids go at the **end** of `detections.yaml`. Its TH-POS-012/013
  lines are left alone.
- Its threat rows are T17–T21; this work uses T100+.
- Shared files (README, CHANGELOG, roadmap, threat-model, architecture,
  feature-map, sessions/2026-12-01.md) contain uncommitted hunks from both
  sessions. **Commit only your own hunks**, and never use `git add -A`.
- This session does not edit its intel files, `catalog.go`, `ports.go` or
  `fakes.go`. It stays off `guard.go`, `protocol.go`, `httpapi`, `proxy` and
  `deploy/envoy|gateway`.
- Ports: its benchmark detectors use 50081/50082. The e2e suites use
  50061/50062.
- **Commit order dependency:** `TH-CODE-002` builds on the other session's
  uncommitted threat-intel code:
  - `core/domain/intel.go`, `catalog.AIPackages`
  - `adapters/outbound/store/advisories.go`
  - `ports.AdvisoryStore`, `fakes.Advisories`

  The Phase 10 additions can only be committed together with that work, or
  after it.
- **Combined tree verified** by `thureon-d9` on 2026-12-02: `make ci` exits 0,
  golangci-lint reports 0 issues, Rego 48/48.
- **Commit plan (D-17):** two commits on `feat/intel-and-expansion-phase10`,
  intel first, then expansion. No push without the user's approval.
- `160b580` (on `main` and `origin/main`, already pushed) already holds
  the other session's Phase 9/10 Bench work. Its remaining scope is Phase 12
  threat intel only. None of this session's work is in `160b580` (checked).
- The other session commits only after its user confirms in that session; a
  relayed delegation is not approval. Until then this session does not
  commit, because its work depends on the uncommitted intel code.

- Phase 15 paths are this session's (`core/domain` Content parts, the
  `core/ports` Extractor, `contracts/proto`, `conformance/`, guard
  `protocol.go`/`guard.go`, `plugins/*-extractor`). The other session stays
  off them. Any Extractor fake is **appended** to `core/ports/fakes/fakes.go`
  after its Advisories fake. Its next item (in-cluster intel sync) touches
  `deploy/helm`, the operator or worker, and its intel files; it will announce
  shared-doc or `core/ports` edits first.
- **Hand-off to `thureon-e7`** (2026-12-02, at the user's request in that
  session). It now owns:
  - 15.4 and 15.9 (guard wire formats, `ExtractParts` wiring);
  - 15.5–15.7 (extractor plugins);
  - 15.11 (Bench suite);
  - the 10.A5 registry cache;
  - Phase 20.

  It also rewrote guard `protocol.go`/`guard.go` (inspect-by-default,
  ADR-0015; see [2026-12-02-gap-closure.md](2026-12-02-gap-closure.md)).
  This session stays off `adapters/inbound/guard`, `core/app`,
  `plugins/*-extractor`, `bench/`, `catalog/` and `core/ports` until it
  reports done.

  This session's uncommitted 15.1–15.3 work and the cleanup are still in the
  tree. They were listed to `thureon-e7`, and the commit order is still to be
  agreed.
- `thureon-e7` confirmed it keeps and builds on the 15.1–15.3 and cleanup
  changes. **No commits for now:** its workers are mid-edit in `core/app`,
  `catalog`, `core/ports` and `api`. It reports to the user when the tree
  builds and passes. The user then decides: commit 15.1–15.3 separately
  first, or one combined change.
- `thureon-e7` reports Phases 15.4–15.7, 15.9, 15.11, 17.1–17.10 and 20
  built. The expansion-plan status lines now say "reported by thureon-e7"
  and point to the roadmap for evidence; this session did not verify them.
  It also flagged lint G118 in `wire_ui.go` (the shutdown context); fixed
  with `context.WithoutCancel`. `golangci-lint run ./...` now reports
  0 issues.

## Open items

| Item | Next step |
|---|---|
| Hallucinated, non-existent packages (no registry-name cache) | Worker-synced offline name cache behind a port; then a `TH-CODE-004` id or an extension of 003 |
| `TH-CODE-002` not exercised end to end | Seed an intel cache fixture in `phase4-guard.sh` |
| Envoy Gateway has no request decompressor | Document an `EnvoyPatchPolicy` example, or accept refusal of brotli and zstd |
| No Bench suite yet for the exfiltration and package rules | Add Bench cases (SEC-19) before tuning the scores |
| Commits | Intel committed as `14b0f20` (by the other session, confirmed by the user); expansion committed on top. `make ci` exit 0, lint 0 issues, Rego pass. **Push waits for the user** |
| **Next work package** | Handed to `thureon-e7` (see Coordination). Was: Phase 15.4: guard wire-format parsing of image, file and audio parts (OpenAI chat, Open Responses, Anthropic, MCP resources), wiring `ExtractParts` into the guard; then 15.5–15.7 (Tika, Tesseract, faster-whisper plugins) |
| Phase 15 not committed | Commit after 15.4, so the guard path lands with its contract |

No decisions are waiting for the user. Expansion plan §6 was resolved on
2026-12-02 (D-13). Pushing to the remote still needs the user's approval.
