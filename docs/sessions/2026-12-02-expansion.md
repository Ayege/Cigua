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

## Open items

| Item | Next step |
|---|---|
| Hallucinated, non-existent packages (no registry-name cache) | Worker-synced offline name cache behind a port; then a `TH-CODE-004` id or an extension of 003 |
| `TH-CODE-002` not exercised end to end | Seed an intel cache fixture in `phase4-guard.sh` |
| Envoy Gateway has no request decompressor | Document an `EnvoyPatchPolicy` example, or accept refusal of brotli and zstd |
| No Bench suite yet for the exfiltration and package rules | Add Bench cases (SEC-19) before tuning the scores |
| Commits | Intel committed as `14b0f20` (by the other session, confirmed by the user); expansion committed on top. `make ci` exit 0, lint 0 issues, Rego pass. **Push waits for the user** |
| **Next work package** | Phase 15 (multimodal): ADR-0013 and ADR-0014 accepted; start with 15.1–15.3 (domain `Part`, `Extractor` port and proto, conformance) |

No decisions are waiting for the user. Expansion plan §6 was resolved on
2026-12-02 (D-13). Pushing to the remote still needs the user's approval.
