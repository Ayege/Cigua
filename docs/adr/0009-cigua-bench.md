# ADR-0009: Cigua Bench methodology and dataset admission

- Status: Accepted
- Date: 2026-12-02

## Context

Cigua does not build detectors; it chooses, combines and enforces them
(design gap G1). Until Phase 9 there was no measurement: plugins passed the
conformance kit (does it work?) but nothing said how *well* they work, how
often they block legitimate traffic, or how fast they are under load. Upgrades
could silently degrade detection.

## Decision

1. **One harness, the production path.** `core/app.RunBench` sends labeled
   samples through the same `DetectorRunner` port and gRPC plugin runtime the
   guard uses. There is no separate evaluation client.
2. **Metrics per catalog id:** confusion matrix, precision, recall, F1, false
   positive rate on negatives, p50/p95/p99 latency, error count, a
   per-language breakdown, and recall under deterministic robustness mutations
   (base64, homoglyph, leetspeak, spacing, uppercase, zero-width).
3. **Scorecards contain no content.** They hold sample ids only, so they can be
   published even when a suite cannot. Format: `bench/scorecards/<detector>@<version>.<suite>.yaml`
   (`ScorecardStore` port, file adapter).
4. **The gate is Rego** (`cigua/bench/decision`): absolute targets per id,
   regression vs. a baseline (default: F1 −0.02, FPR +0.005), p95 budget
   (default 50 ms), error rate (default 1%). Same policy language as every
   other gate.
5. **Dataset admission.** A suite needs a name, a pinned revision, a source URL
   and a license. Public datasets are imported with `cigua bench import` and
   are **not committed** unless their license allows redistribution and a
   maintainer has checked it. Non-commercial datasets need a decision before
   use (maturity plan, decision 3). Only the Cigua-written seed suite
   (Apache-2.0) is embedded.
6. **No gating on the seed suite alone.** The baseline showed it overstates
   quality (recall 1.0 vs 0.37 on deepset), so absolute targets need at least
   one external suite per id.

## Consequences

- `detector: auto` and k-of-n ensembles (Phase 10) can be driven by stored
  scorecards.
- Mutations are a small, deterministic set in `core/app`; richer mutation
  engines (garak buffs) come in as plugins, not core code.
- Latency in scorecards depends on the host; published scorecards record the
  host, and CI gates regression only.
- External datasets are untrusted input (attack payloads by design): they are
  only sent to detector plugins, never executed or loaded as code.

## Amendment (2026-12-10): `detector: auto` (B260)

The consequence "`detector: auto` can be driven by stored scorecards" is
built. A SecurityProfile detection rule may set `detector: auto`:

- `app.SelectDetectors` pins the id to the detector with the best evidence
  among the live detectors that implement it and have a scorecard for it
  whose p95 fits the profile's per-detector timeout (`detectorTimeoutMs`,
  default 200 ms). Evidence is ranked as coverage ranks it (ADR-0018:
  covered, then measured, then external suites, then F1); the scorecard of
  the running version wins, as in coverage.
- An unmeasured detector never qualifies: its latency is unknown. When no
  detector qualifies the rule stays `auto` and every detector that
  implements the id counts, so a missing scorecard never removes
  detection.
- The guard resolves profiles from the detectors that run and its
  scorecards (see the 2026-12-17 amendment for when it resolves again). At
  inspection only the pinned detector's detections of the id count, and a
  detector whose enabled ids are all pinned to others does not run. A pin
  holds only for the directions the pinned detector handles; for any other
  direction every detector counts.
- `cigua coverage`, the console and the operator's policy review rate the
  id on the pinned detector (`app.ComputeCoverage` resolves the profile
  first), so a better detector that the budget leaves out does not make the
  id `covered`.
- `minDetectors` above 1 with `detector: auto` is refused (CRD CEL rule and
  `ToDomain`): a quorum needs several detectors.

The pinned detector is the only one for its id, so its failure or timeout
takes the route's failure mode, as any detector's does (T249).

## Amendment (2026-12-17): `detector: auto` follows what answers and what is measured (B489)

The choice of `detector: auto` is no longer fixed at load:

- A reload reads the Bench scorecards again, and they are part of the
  snapshot's fingerprint (with the configuration directory): a scorecard that
  appears, changes or goes away is a change, and the next reload resolves
  every profile against them. The quality index that annotates findings reads
  the scorecards of the snapshot in force.
- The guard resolves a snapshot's profiles again whenever a plugin has
  answered Describe since (`GRPCDetectors.Generation`), so a plugin that was
  down at start is a candidate from its first answer, not from the next
  reload. The profiles keep `auto` as loaded; `Guard.selection` caches the
  resolution per snapshot and generation.
- A request takes one snapshot and its selection once (`Engine.Routes`, as
  for B366), so a reload or a Describe answer during a request never mixes
  two choices. A scorecard directory that cannot be read (one file that
  does not parse is enough) is as none, and the guard logs it: `auto` stays
  `auto` and every detector counts.

Tests: `TestAutoIsResolvedAgainWhenAPluginDescribesLate`,
`TestAutoIsResolvedAgainWhenScorecardsChange`,
`TestAutoSelectionIsOnePerCall`.

A plugin that restarts as another version is described again (B576): when
its connection is ready after a failure and every 5 minutes
(`pluginSet.maintain`), at most once per 30 seconds for a plugin that has
answered. A changed answer replaces the ref and bumps the generation, so the
selection above is resolved again against the new version's ids and
scorecards. Describe answers are untrusted input (T275): an answer with no
detection id is rejected as at start, and an unchanged answer does not bump
the generation. Tests: `TestDetectorRestartedWithoutAnIdIsDescribedAgain`,
`TestDetectorRestartsAreDebounced`.

The guard says what the selection chose (B488): `internal/wiring.selectionReport`
logs `detector: auto resolved` with the choice per id when a snapshot loads or
reloads, and when a change of generation changes the choice, and sets
`cigua_detector_auto_selected{detection_id,detector}` (an id no measured
detector qualified for reads `unresolved`). Tests:
`TestAutoChoiceIsLoggedAndExported`, `TestAutoChoiceLabelsAreBounded`.
