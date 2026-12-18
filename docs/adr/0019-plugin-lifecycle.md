# ADR-0019: Plugin lifecycle: support tiers, deprecation, quarantine

- Status: Accepted
- Date: 2026-12-02

## Context

An integration platform is expensive to maintain. Every upstream tool
Cigua wraps changes its API, breaks the adapter, or is abandoned (LLM
Guard, for example). Without rules, Cigua ends up maintaining dozens of
moving dependencies of uneven quality.

## Decision

1. **Support tiers in `plugins/index.yaml`:**

   | Tier | Meaning | Rules |
   |---|---|---|
   | `supported` | Maintained by Cigua maintainers | **At most 2 per detection category**, chosen by Bench score. Contract tests on every upstream release. Security fixes within the SEC-20 SLA |
   | `community` | Maintained by a named outside owner | Must pass admission and Bench. Labeled as community everywhere. No SLA |
   | `deprecated` | Scheduled for removal | Warning on load. Removed after one minor release |

2. **Deprecation triggers.** A plugin becomes `deprecated` when any of these
   holds:
   - no upstream release or commit for 6 months;
   - an unpatched upstream CVE past the SLA;
   - a Bench score below target for two consecutive releases, while a better
     plugin exists;
   - its owner leaves.
3. **Automatic quarantine:**
   - A plugin that fails conformance or its contract tests against a new
     upstream version is pinned to the last good version.
   - Dependabot PRs for it are blocked by the Bench gate (ADR-0009).
   - At runtime, a plugin that keeps failing is marked `degraded`. The
     route's failure mode applies, and ADR-0018 reports the gap. Since
     2026-12-07 (B181) failures count per cause, and failures the input
     picks (a timeout on content past the plugin's `maxInputBytes`, a
     refused input) never count, so a caller cannot degrade a plugin for
     everyone by padding requests. Since 2026-12-08 (B85) only a timeout at
     the detector's own deadline counts: the core marks it
     (`ports.WithDetectorDeadline`, cause `ports.ErrDetectorDeadline`), and
     a deadline of the caller's that ends first (a request deadline, or a
     `cigua bench` timeout, which sets no detector deadline) neither counts
     nor resets. Since 2026-12-17 (B345) calls that are not live traffic
     (bench, guard bench, red-team campaigns; `ports.WithoutHealth`) are
     outside health altogether, for every cause: they are not counted, do
     not reset the counts or restore a degraded plugin, and are not held back
     by one. Since 2026-12-10 (B226) timeouts degrade a plugin only when
     it is hung, not when it is slow: the fifth timeout starts a liveness
     check, a call with a few bytes and 10 s to answer (`AliveWithin`). An
     answer, an error status included, restarts the timeout count; no answer
     degrades the plugin. Load slows a plugin on small inputs too, any caller
     can add load, and a degraded plugin is skipped for every caller until a
     probe, so on a fail-open route a load spike would have switched
     detection off for everyone for up to 30 s after it ended. The cost: a
     hung plugin degrades up to 10 s later, and requests in that span wait
     the detector deadline, as before degradation.
4. **Thin adapters, pushed upstream:**
   - Adapters stay under about 300 lines and hold no detection logic.
   - Cigua offers each upstream project a native implementation of the
     gRPC contract.
   - ML detectors are served through the KServe Open Inference Protocol
     (ADR-0013), so one adapter covers many models.
5. **Ownership.** Every plugin has a `CODEOWNERS` entry and an `owner` field
   in `index.yaml`. A plugin without an owner is `deprecated`.

## Consequences

- The maintained surface is bounded: about 2 plugins times about 10
  categories.
- Users can tell maintained plugins from best-effort ones.
- Some popular but weak plugins will be community-only or removed.

## Alternatives considered

- **Wrap everything:** maximum coverage, but maintenance that can't be
  sustained. Rejected.
- **Only first-party detectors:** contradicts integrator-first, and ADR-0017
  covers fine-tunes as plugins instead.
