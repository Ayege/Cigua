# ADR-0018: Coverage honesty: no silent gaps

- Status: Accepted
- Date: 2026-12-02

## Context

A security tool that looks complete but misses attacks is worse than none:
it gives false confidence. Thureon presents one clean view across many
detectors, and that view can hide that a route has no multimodal extractor,
that a detector scores below target, or that an agent relies only on
probabilistic detection.

## Decision

1. **Every verdict carries provenance:**
   - `control`: `flow`, `policy` or `approval` for deterministic controls;
     `detector` for probabilistic ones;
   - for detector decisions, the plugin version and its **measured recall
     and false-positive rate** on the matching Bench suite.

   The fields go into the OCSF finding (`unmapped.thureon.*`) and into the
   Scan API response.
2. **Coverage report per route and per agent.** `thureon coverage` and the
   console show, for every catalog id the profile enables:
   - `covered` (a detector at or above target);
   - `below-target` (with the measured numbers);
   - `not-covered` (no detector, or an unresolved part type such as images
     without an OCR extractor);
   - `deterministic` (a flow or policy control applies).
3. **Posture findings for gaps:**
   - `TH-POS-020`: a route or agent relies only on detection for a critical
     id, with no deterministic control.
   - `TH-POS-021`: an enabled id is not covered or is below target.

   These show up in PolicyReports and SIEM like any other finding.
4. **No green without evidence.** Dashboards, badges and compliance reports
   (ADR-0012) never show an id as protected unless it is `covered` or
   `deterministic`. The README and marketing state measured numbers, not
   feature lists.
5. **Gaps fail loudly in CI.** `thureon ci --require-coverage critical`
   fails a pipeline when a critical id is `not-covered` for the profile.

## Consequences

- Users see the real state of protection, including bad news.
- The report depends on Bench scorecards being current. A stale scorecard
  (older than the plugin version) counts as `below-target`.
- New fields in findings and the Scan API (additive).

## Alternatives considered

- **Documentation only:** users don't read it at decision time. Rejected.
- **Hiding detectors below target:** that leaves silent gaps. Rejected.
