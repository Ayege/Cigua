# ADR-0009: Thureon Bench methodology and dataset admission

- Status: Accepted
- Date: 2026-12-02

## Context

Thureon does not build detectors; it chooses, combines and enforces them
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
4. **The gate is Rego** (`thureon/bench/decision`): absolute targets per id,
   regression vs. a baseline (default: F1 −0.02, FPR +0.005), p95 budget
   (default 50 ms), error rate (default 1%). Same policy language as every
   other gate.
5. **Dataset admission.** A suite needs a name, a pinned revision, a source URL
   and a license. Public datasets are imported with `thureon bench import` and
   are **not committed** unless their license allows redistribution and a
   maintainer has checked it. Non-commercial datasets need a decision before
   use (maturity plan, decision 3). Only the Thureon-written seed suite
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
