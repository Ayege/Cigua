# ADR-0018: Coverage honesty: no silent gaps

- Status: Accepted
- Date: 2026-12-02

## Context

A security tool that looks complete but misses attacks is worse than none:
it gives false confidence. Cigua presents one clean view across many
detectors, and that view can hide that a route has no multimodal extractor,
that a detector scores below target, or that an agent relies only on
probabilistic detection.

## Decision

1. **Every verdict carries provenance:**
   - `control`: `flow`, `policy` or `approval` for deterministic controls;
     `detector` for probabilistic ones;
   - for detector decisions, the plugin version and its **measured recall
     and false-positive rate** on the matching Bench suite.

   The fields go into the OCSF finding (`unmapped.cigua.*`) and into the
   Scan API response.
2. **Coverage report per route and per agent.** `cigua coverage` and the
   console show, for every catalog id the profile enables:
   - `covered` (a detector at or above target);
   - `below-target` (with the measured numbers);
   - `not-covered` (no detector, or an unresolved part type such as images
     without an OCR extractor);
   - `deterministic` (a flow or policy control applies).
3. **Posture findings for gaps:**
   - `CG-POS-020`: a route or agent relies only on detection for a critical
     id, with no deterministic control.
   - `CG-POS-021`: an enabled id is not covered or is below target.

   These show up in PolicyReports and SIEM like any other finding.
4. **No green without evidence.** Dashboards, badges and compliance reports
   (ADR-0012) never show an id as protected unless it is `covered` or
   `deterministic`. The README and marketing state measured numbers, not
   feature lists.
5. **Gaps fail loudly in CI.** `cigua ci --require-coverage critical`
   fails a pipeline when a critical id is `not-covered` for the profile.

## Consequences

- Users see the real state of protection, including bad news.
- The report depends on Bench scorecards being current. A stale scorecard
  (older than the plugin version) counts as `below-target`.
- New fields in findings and the Scan API (additive).

## Alternatives considered

- **Documentation only:** users don't read it at decision time. Rejected.
- **Hiding detectors below target:** that leaves silent gaps. Rejected.

## Amendment (2026-12-07): settings that weaken protection

A covered id can still be weakened by configuration: an AgentPolicy in flow
mode `monitor`, a catch-all tool classed `read`, a session id the client
picks, tool directions that fail open, windowed streaming. These are
reported as one more posture id, `CG-POS-028`, with a severity per risk,
what happens, and the field that fixes it.

- The review is written once, in the core (`core/app/protection.go`), over
  domain types converted from the CRDs. `cigua coverage` and the console's
  agent and route pages call it; the console keeps no risk rules of its own.
- An opt-in feature that is off (session assessment) is at most low
  severity and worded "not assessed", never as a failure.
- Item 3 says posture findings show up in PolicyReports. For `CG-POS-020`,
  `CG-POS-021` and `CG-POS-028` this was not built yet: they came from
  `cigua coverage` and the console only (backlog B308; built by the
  amendment of 2026-12-10 below). Guard settings that
  live in flags (ext_proc mTLS, signed policy, the flow store backend) are
  not reviewed until the console can read them (B306, open decision O1).

## Amendment (2026-12-10): coverage findings in PolicyReports

Item 3 is now built (B308). On each inventory run (`--inventory-interval`)
the operator rates the policy objects the guards load, with the code
`cigua coverage` runs, and publishes the findings with the inventory's
posture findings in the same PolicyReports (`cigua-ai-posture`):

- It reads the SecurityProfiles, GatewayPolicies and AgentPolicies in the
  policy namespaces (ADR-0047) and the ScanPolicies that are `Ready`. A
  ScanPolicy that nothing enforces (`KyvernoNotInstalled`, or Kyverno not
  ready, ADR-0005) does not make `CG-SC-003` deterministic.
- It rates each SecurityProfile that loads, and the built-in profile when
  none named `default` does (the guard falls back to it). Detectors and
  extractors come from the guards' plugins file (the chart mounts
  `cigua-guard-plugins`, `--plugins`), what each covers from the plugin
  index in the image (`--plugin-index`), and quality from the Bench
  scorecards in the image (`--scorecards`).
- `CG-POS-020` and `CG-POS-021` results refer to the SecurityProfile and
  name it in the message; `CG-POS-028` results refer to the object with the
  weak setting. They land in the PolicyReport of the object's namespace.
  The built-in profile has no object, so its results land in the
  ClusterPolicyReport without a resource.
- The inputs are gathered once, in `internal/wiring.CoverageFiles`, for both
  `cigua coverage` and the operator; the ratings stay in the core
  (`app.ComputeCoverage`, `app.ReviewConfig`).
- A review that fails (a bad plugins file, unreadable scorecards, a failed
  read of the policy objects) does not stop the run (B456). The run still
  publishes the posture findings, with the findings of the last review
  that ran in place of the failed one, and the operator logs the error
  ("inventory run failed", "policy review: ...") and sets the gauge
  `cigua_policy_review_failed` to 1 until a review runs again; the chart's
  `CiguaPolicyReviewFailing` alert fires after 15 minutes of failed
  reviews (B510). Decision: keep the last
  review's findings rather than drop them, so a weakness never leaves a
  report because the review could not run; it may show a little longer
  after it is fixed, never shorter. After an operator restart, a review
  that has not run yet contributes nothing. Test:
  `TestFailedPolicyReviewStillPublishesPosture`.
- A report whose namespace has no finding left is emptied (no results, a
  zero summary) at the end of the run, so a fixed weakness stops showing as
  fail (B449). Emptied rather than deleted: the operator keeps no delete
  right on reports, and the namespace still shows as checked. Until a
  review has run since the operator started, a run cannot tell which
  reports hold review findings and clears none. Test:
  `TestReportsWithoutFindingsAreCleared`.

Residual: guard settings that live in flags are still not reviewed (B306).
The operator used to rate the plugins the guards are configured with, not
the plugins that answer; the 2026-12-17 amendment closes that (B452).

## Amendment (2026-12-17): coverage rates what decides, here and now

Coverage says an id is covered only when something that decides checks it,
for the direction asked about, at the moment asked about.

- Shadow detector plugins (ADR-0035) are left out of the coverage sources
  of `internal/wiring.CoverageFiles.Inputs`, as `app.DetectorSources` leaves
  them out for the guard, and the evidence bundle's detection evidence
  leaves them out too: a shadow never decides (B448). Tests:
  `TestCoverageInputsLeaveShadowDetectorsOut`,
  `TestDetectionLeavesShadowDetectorsOut`.
- An id is rated per direction it applies to (the catalog entry's, else all
  four), on the sources that handle it there: a pin, from `detector: auto` or
  named, holds only where its detector handles the direction and every
  detector counts elsewhere, as `app.pinned` counts them in the guard. The
  row is the weakest direction, names the detectors the others fall back to,
  and is `below-target` when a direction has no detector (B490). Test:
  `TestCoverageRatesEachDirection`.
- A plugin that is configured but not known to answer is rated
  `configured` (`app.CovConfigured`), never `covered`, and raises CG-POS-021.
  `CoverageFiles.Probe` asks each live Detector plugin to Describe itself
  (`pluginrt.ProbeDetector`, 3 s, in parallel): the operator always asks;
  `cigua coverage --probe` asks on request; a plugin that answers is rated
  on its Describe version, detection ids and directions, as the guard counts
  it, not on the ids the plugin index lists. A scanner of the plugins file
  cannot be asked and stays `configured`; the reference scanners that run in
  the CLI are `covered`. The operator reaches the plugins from its own pod: a
  plugin only the guards can reach (a network policy, mTLS the operator has
  no certificate for) shows as `configured`, which is the safe error (B452).
  Tests: `TestCoverageConfiguredOnlyIsNotCovered`,
  `TestCoverageInputsSeparateAnsweringFromConfigured`.

## Amendment (2026-12-17): the guards say which plugins answered (B575)

The operator cannot call the chart's detector plugins (`plugins.tls` gives it
no SVID, the plugins accept the guard and the Bench job, and the
`cigua-plugins` NetworkPolicy admits only those pods), so its review rated
every one of them `configured`. Who may call the plugins is not widened.
Instead the guards, which do call them, publish what answered:

- `GRPCDetectors.Answers` lists the plugins that answered Describe, with the
  ref and when. `Guard.PublishPluginStatus` patches them every minute into the
  ConfigMap `cigua-plugin-status` (`kubestate.PluginStatus`: one key per
  plugin, a JSON entry with version, ids, directions and `answeredAt`). It is
  on with `-plugin-status` and `--state=kubernetes`; a failure is logged and
  the entries age out. Every replica writes the same key of a plugin, and a
  guard publishes only answers younger than 15 minutes, so a replica that
  lost a plugin does not overwrite the entry of the replicas that reach it
  (a replica-local failure shows in that guard's detector health).
- `kubestate.PluginStatus.Read` returns only entries fresh within
  `--plugin-status-max-age` (default 15 minutes: the plugins are asked again
  every 5), not dated more than a minute ahead, within size bounds, with valid directions and at
  least one id. `CoverageFiles.Published` feeds them to `probe`: a plugin the
  probe could not reach is rated on its entry (version, ids and directions,
  as the guard counts it); a probe that answers always wins; an entry for a
  plugin not in the plugins file is never read.
- The guard's Role is `patch` on that one ConfigMap by name; the chart
  creates it (empty) and Helm does not own its keys. The operator reads it
  with the ConfigMap access it has.

An entry is a claim by a guard (T276): whoever can patch the ConfigMap can
make a plugin that does not answer read `covered` for the ids it names,
until the entry is 15 minutes old. That changes the review's rating, not what
a guard decides, and the same writer could change the guard's configuration
in the same namespace. With `guard.state: memory` nothing is published and
the plugins stay `configured`. Tests: `TestPluginStatus*`,
`TestReviewRatesAPluginFromWhatTheGuardsPublished`,
`TestReviewRatesFromAGuardsPublishedStatusUntilItIsStale`.

## Amendment (2026-12-20): coverage is per detection, not per file

This ADR rates detections. It says nothing about the files a scan reads, and
the project's tagline "no silent gaps" read as if it did. It was false for a
scan: a model file in a format no scanner reads (Core ML, TensorFlow Lite) or
a `.bin` file that is neither a pickle nor an archive gives no finding, and
`cigua scan` prints "No findings" and exits 0 without saying that it skipped
the file. The four misses of the fresh-file test of 2026-12-20 were of this
kind: the scanner had no reader for `keras_metadata.pb` (it has one since).
The README, the documentation home page and the strategy page no longer use
the phrase; they say what is rated and name the scan's gap. Listing the files
a scan did not read, with a finding that the gate can act on, is open work
(B673 in the [roadmap's feature backlog](../roadmap.md#feature-backlog)).

### Update (2026-12-22): a scan lists the files it did not read (B673)

Every command of the CLI that scans files with the scan engine (`scan`, `ci`,
`baseline`, `attest scan`, `skill evaluate`, `mcp`) now lists, as `CG-SC-011`
"Model file that no scanner read", each file of a known model format that no
scanner of the scan reads.

- **Which files.** A file counts when its name is of a format in
  `catalog/model-formats.yaml` (the last extension, in any case, without a
  compression suffix; a folder format such as a Core ML package counts as
  one unit). A README, a source file, `model.tflite.txt` and an empty file
  never count; neither do files in the folders the scanners skip (`.git`,
  `node_modules`, `.venv`, `venv`, `__pycache__`). Only names that mean a
  model are in the catalog: `.dat`, `.data` and `.p`, which the pickle scanner
  also opens by content, are not.
- **Who reads what.** A scanner declares its files in the plugins file:
  `reads: [{extensions: [.pkl, ...]}, {extensions: [.bin], content: [pickle,
  archive]}, {content: [archive]}]`. An extension alone claims every file of
  that name; with `content` it claims only the files that start like a
  pickle, an archive, a NumPy array, an HDF5 file, GGUF or safetensors, so a
  `.bin` or a `.ckpt` that is none of them is not read; a claim with `content`
  and no extension is for every name, as the pickle scanner opens a pickle,
  an archive or a stream by its first bytes whatever the file is called. A
  scanner that declares nothing reads nothing, except the reference pickle
  scanner. That list is the plugin's knowledge, kept in `plugins/pickle-scanner`
  and mirrored by hand in `pluginrt.PickleReads`, which the CLI picks by the
  name of the command (`cigua-pickle-scanner`) because the plugins file of a
  default install does not repeat it: a copy in the command, not the
  plugin's own declaration. A shared table of sample files
  (`plugins/pickle-scanner/testdata/reads.json`) is judged by the scanner
  (`test_scanner.py`) and by `PickleReads` (`reads_test.go`), so the two
  cannot drift apart unseen. The formats the scanner has no reader for, Core
  ML and TensorFlow Lite among them, are not in it. A zstd or compress (`.Z`)
  file is read by no scanner, whatever its name (a zstd frame starts with
  `(`, which is also a pickle opcode, and `pandas.read_pickle` opens a
  `.pkl.zst`), so it is listed with that reason and the pickle scanner reports
  it as not scanned.
- **Links.** The scanners read only regular files and do not follow a link. A
  link is listed, whatever is declared, when its own name or the name of what
  it resolves to is of a known format (judged with one `Stat`; a link that
  leads nowhere is judged by its name), and a link to a folder is listed when
  the walk does not reach that folder (it lies outside the folder scanned or
  in a folder the scanners skip), whatever it is called. A link whose target
  is in the tree is not listed: the target is judged under its own path.
- **Severity.** Low, so the default gate passes it. A profile that wants the
  scan to fail writes a severity for the id, as the strict example profile
  does: `{id: CG-SC-011, severity: medium}`. `severity` is a new field of a
  detection rule that the file gate (`policies/rego/cigua/ci.rego`,
  `counted`) reads; it only raises (a lower one changes nothing, so it can
  never pass a finding without saying so), `failOn` still decides what fails,
  a scan of a live endpoint and the guard ignore it, and a rule that is
  disabled or whose action is `flag` or `allow` takes the finding out of the
  gate as it does for any other id
  ([ADR-0075](0075-gate-honours-detection-rules.md)). The gate's lines name
  the severity that counted; the table and SARIF keep the scanner's.
- **Output.** One finding per file, up to 100 per scan and one more that
  counts the rest, in every output (table, SARIF, OCSF, the CI summary).
  Because the finding is in the table, "No findings." is printed only when
  every file of a known format was read.
- **Fails closed.** A folder the listing cannot read fails the scan, as an
  unreadable folder is a finding of the pickle scanner.
- **What is still not said.** A scan the worker runs on a remote copy, and
  admission, do not list (they hold no local files, and the plugin CRD has no
  `reads` yet); a format that is not in the catalog is invisible; the
  scanners' own skipped folders are not listed; a model inside an archive
  (`bundle.zip` holding `m.tflite`, an `.npz` holding `inner.mlmodel`) is read
  as an archive, and what its members are is not listed. A scanner's own report of a
  file it opened and could not read stays its own finding.

The same rule covers the hooks of coding assistants since 2026-12-28 (B675):
`agent-config-scanner` names, as `CG-SC-015` (low), the programs that a hook
runs and the scan did not read, with the reason. It is an id of its own, so that
a profile that raises `CG-SC-011`, as the strict one does, does not fail on every
hook that starts an installed formatter.

Tests: `core/domain/unread_test.go`, `catalog/modelformats_test.go`,
`adapters/outbound/unreadfiles`, `core/app/unread_test.go`,
`adapters/outbound/pluginrt/reads_test.go`, `cmd/cigua/unread_test.go` and
the Rego tests in `policies/rego/cigua/ci_test.rego` (`test_an_unread_file_*`,
`test_a_profile_that_raises_the_severity_*`).

## Amendment (2026-12-28): a suite of benign rows only

An over-blocking suite has no attack sample, so its recall and F1 are zero by
arithmetic and not by measurement. Such a card is the evidence of an id only
when no card of the detector has an attack sample, and it never makes an id
`covered`. When its false-positive rate is over the id's target, the id is
`below-target` whatever the other cards say, and the reason names the suite:
a measured false alarm is not hidden behind a suite that has fewer. A card of
another version than the one running says nothing. Tests:
`TestCoverageBenignOnlySuite`, `TestBenignOnlyScorecard`.

The same holds the other way round. A suite with attacks only has a
false-positive rate of zero that nobody measured, so it never carries an id to
`covered` on that rate: the rate is taken from a card that has benign samples
(external before internal), and without one the id is `below-target`. Tables,
verdict provenance, threshold sweeps and the Bench gate treat it as not
measured. Tests: `TestCoverageAttackOnlySuite`, `TestAttackOnlyScorecard`,
`TestSweepWithoutBenignSamples`, `TestScorecardOneKindOfSample`,
`TestPrintCoverageUnmeasuredRates` and `bench_test.rego`.
