# Session record: black-box test and gap closure (2026-12-02)

## Requests

1. Test Thureon in all aspects, list the gaps and a strategy to close them.
2. Close all gaps.

## What was tested

- Gates: `make ci`, golangci-lint, coverage ratchet, Bench gate, Rego tests,
  Python SDK, plugin tests, Helm lint, docs links, a short fuzz pass.
- Live: guard (Scan API and local proxy), Coraza/CRS, the toy detector, mock
  LLM and mock MCP on localhost; about 190 crafted requests and 40 inert
  scanner evasion fixtures.
- Not run: `govulncheck` (blocked by the session's permission rules), the ML
  detectors (model download), the kind/Envoy e2e suites (Docker).

Prompt-injection probes used the toy regex detector, so they test parsing
and normalization, not model quality.

## Decisions

| # | Decision | Record |
|---|---|---|
| G-1 | Inspect every string of the decoded document; refuse bodies the guard cannot read the way the upstream will | [ADR-0015](../adr/0015-inspect-by-default.md) |
| G-2 | Window content over 64 KiB; a detector failure on such content blocks it whatever the failure mode | ADR-0015, `runtime.rego` |
| G-3 | Scan API locked without keys beyond loopback; approver keys; keys bound to agent identities; `-require-agent-policy` on by default once a policy exists | ADR-0015 |
| G-4 | Scanners select by content and structure; an import outside the exact safe list is high | `plugins/README.md` |
| G-5 | ROT13 and reversed plain text stay out of the normalizer | ADR-0010 amendment |

## Results

| Area | Before | After |
|---|---|---|
| Request parsing probes (24) | 17 bypasses | 0 |
| Response, stream, MCP and A2A probes (35) | 22 bypasses | 0 (2 were example-policy gaps; the example and the `deny` matching are fixed) |
| Obfuscation and API probes (44) | 23 allowed | 8 allowed: ROT13 and reversed text (G-5), 4 limits of the toy regex, 2 Coraza/CRS misses (`curl \| sh`, `rm -rf`) |
| Built-in detector probes (34) | 17 allowed | 5 allowed, all by design (reported below the firing score, or names outside the watchlist) |
| Scanner evasion fixtures (40) | about 30 pass the gate | 3 pass: a medium-severity Spanish instruction file, and two fixtures that were not real bypasses |
| Padded prompt, 4–7 MB | all detectors fail, prompt passes | inspected in windows and blocked (5–8 s with Coraza) |
| Self-approval with a made-up approver | accepted | 403; approver key required |

New tests: `adapters/inbound/guard/bypass_test.go` (54 cases, `FuzzCanary`),
`adapters/inbound/extproc/server_test.go`, `adapters/inbound/httpapi/auth_test.go`,
`core/app/window_test.go`, `core/app/promptleak_test.go`, scanner evasion
tests in both scanner plugins, Rego tests for oversize, denial ids and
encoded `deny` values. `FuzzCanary` found one more bypass on its first run
(text under a `role` key), fixed in the same change.

## Open items

| Item | Next step |
|---|---|
| Streams are buffered in full before the client sees them | Design inspection while streaming (hold-back window, tool calls released only when complete) |
| Large bodies are slow with Coraza (about 1 s per MB) | Faster detector or per-direction size policy; KServe for ML (ADR-0013) |
| Binary media is counted, not inspected | Phase 15.4: wire `ExtractParts` into the guard |
| ROT13, reversed, translated and multi-turn injections | Model-level detectors; Bench mutation suite |
| `curl \| sh` and `rm -rf` in replies and tool calls pass Coraza at paranoia 1 | CodeShield plugin (Phase 10) or a built-in rule |
| Bench has no suite for the new bypass and scanner cases | Add them to `hack/bench/scanner_corpus.py` and a guard bypass suite (SEC-19) |
| Unknown pickle imports are high: custom classes fail the gate | Grow the safe list from real models; document a profile override |
| `TH-EXF-001` on tool calls can fire on signed URLs and cursors | Tune with Bench; document `allowedRenderDomains` |
| Approvals and token budgets are per guard replica | Shared store (existing open item) |
| e2e suites (`phase4`–`phase8`) not re-run after these changes | Run them where Docker and kind are available; `phase8` now installs with `requireAgentPolicy: true` |
| Coverage is still low in `api/v1alpha1`, `cmd/thureon`, `core/domain`, `adapters/outbound/store` | Raise with the Phase 9 ratchet |
| `govulncheck` not run | Run in CI or locally |
| Nothing is committed | The user decides when to commit and push |

## Round 2: remaining phases and the strategy ADRs

Request: "continue with the remaining phases and retest", then "after it is
finished, apply the improvements of the other session and retest" (the
strategy ADRs 0016–0020 written by session thureon-9e).

Order followed the expansion plan's Milestone A (10 → 15 → 17, 20 in
parallel), then the strategy ADRs.

| Area | Built | Verified by |
|---|---|---|
| Phase 10 leftovers | `TH-CODE-004` (offline registry-name snapshot), code-safety built-in, phase4 checks | unit and fuzz tests; phase4 e2e 19/19 |
| Phase 15 | guard wire formats for media (15.4), doc/OCR/ASR extractors (15.5–15.7), budgets (15.9), multimodal Bench generator (15.11), `TH-PI-004/005`, `TH-DLP-003` | `TestMediaPartsInEveryWireFormat`, `TestUnresolvedParts`; each extractor passes `thureon plugin verify --kind extractor`; images build |
| Phase 17 | broker + guard injection (17.1–17.3), MCP OAuth enforcement (17.4), grants (17.5), plans (17.6), containment rendering (17.7), `TH-POS-016` (17.8), `AgentQuarantine` kill switch (17.9), information-flow control (17.10, ADR-0016) | `TestFlowControlHoldsWhenDetectionMisses` (real Rego, no detectors), `TestQuarantineKillSwitch`, `TestRuntimeGrants`, `TestMCPTokenVerification`, containment golden tests, Rego `test_flow_*` |
| Phase 20 | controls catalog, OSCAL reports, register, system cards, audit log (ADR-0021) | phase20 e2e 13/13 |
| Bench (SEC-19) | guard bypass suite (110 attacks, 29 benign), built-in suites, scanner corpus 79 samples | `make bench-gate` 6/6 |
| ADR-0018 | verdict `control` and measured quality, `thureon coverage`, `TH-POS-020/021`, `ci --require-coverage`, `catalog/targets.yaml` | `TestComputeCoverage` |
| ADR-0019 | `tier`/`owner` in the index enforced by the maturity gate, degraded plugins | `TestLifecycleProblems`, `TestPluginHealth` |
| ADR-0020 | OCSF attributes under `unmapped.thureon` | presenter tests |

Coordination: session thureon-9e owns `docs/expansion-plan.md`, the strategy
ADRs (0016–0020), the console (ADR-0025) and threat ids T140–T149; this session
used ADR-0021 (Phase 20) and threats T129–T134. Nothing is committed; the
commit split is the user's decision.

### Open items (round 2)

| Item | Next step |
|---|---|
| SPIRE and the broker in-cluster | Extend `phase17-containment.sh`: the agent pod mounts no secret; SPIRE entry deleted on quarantine |
| SPIRE entry deletion on quarantine | Operator action behind the `AgentQuarantine` resource |
| Shared state across guard replicas | Approvals, plans, grants, quarantines and flow provenance are per replica (Phase 14 CRD-backed store) |
| AWS credentials through the guard | SigV4 signing at the egress point |
| Prompt-injection recall below target on external suites | ADR-0017 order: thresholds, normalization, ensembles, another plugin, then a fine-tune |
| Flow control noise | Measure approvals per session in real agent traffic; tune with `toolClasses` and egress allowlists (never by lowering the rule) |
| VLM captioner (15.8), C2PA (15.10) | Wait for Bench |
| LGPL note for `asr-extractor` (PyAV bundles FFmpeg) | ADR-0014 amendment before the image is published |

### Retest (round 2)

All e2e suites pass on this machine after the cleanup: phase3 (kind +
Kyverno), phase4 (19/19), phase5, phase6, phase7, phase8 (with Envoy Gateway
v1.10), phase15 (new), phase17 (new, including Tetragon on kind), phase20
(13/13). `make ci`, race tests, lint (0 issues), Rego (68), maturity gate,
Helm, Bench gate (6/6), fuzzing and the Python tests pass.

The retest found and fixed real problems: Coraza misfired on a tool name
joined to its arguments (inspect-by-default now treats identifier tool names
as identities, not text), and the containment renderer wrote NetworkPolicy
ports as strings, which Kubernetes rejects. The ML detector takes about ten
minutes to load here; `E2E_WAIT_SECONDS` and `E2E_REUSE_DETECTORS=1` make the
suites wait for, or reuse, a loaded one.
