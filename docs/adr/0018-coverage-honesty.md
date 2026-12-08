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
  `CG-POS-021` and `CG-POS-028` this is not built yet: they come from
  `cigua coverage` and the console only (backlog B308). Guard settings that
  live in flags (ext_proc mTLS, signed policy, the flow store backend) are
  not reviewed until the console can read them (B306, open decision O1).
