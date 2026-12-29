# ADR-0035: Detector lifecycle: feedback, scheduled checks, shadow mode, retraining

- Status: Accepted; part 4 (the retraining cycle) withdrawn by the
  [amendment of 2026-12-28](#amendment-2026-12-28-no-retraining-cycle)
- Date: 2026-12-03
- Deciders: Cigua maintainers
- Related: ADR-0017 (detection quality order), ADR-0018 (coverage honesty),
  ADR-0029 (decision log), ADR-0030 (alerting), completion plan G2

## Context

Detection quality changes after release. New attack wording appears, users
report misses and false alarms, and every plugin, model or dependency
upgrade can move recall or false positives. Bench scorecards (ADR-0017)
measure a detector once, at release. Nothing:

- turned a reviewed report into a test that every later release must pass;
- re-measured a running detector, or said when its quality dropped;
- let a candidate model see real traffic without deciding anything;
- tied retraining to those signals.

Training on live traffic is not an option. An attacker can steer what a
model learns by sending crafted prompts (poisoning). Prompts are user data,
and the guard's own verdicts are not ground truth.

## Decision

Four parts, each reusing an existing mechanism.

### 1. Reviewed feedback becomes regression tests (`cigua feedback`)

- `cigua feedback add` records a reported miss (`--label missed`) or false
  positive (`--label false-positive`) for one catalog id, with the content
  the reporter supplies. Decision events hold no content (ADR-0029), so the
  reporter gives a reproduction; `--decision` links the case to the decision.
- E-mail addresses, phone and card-like numbers, IP addresses, IBANs,
  private keys, API keys, tokens and labeled passwords are masked before
  the case is stored (`app.MaskPersonal`). The mask is best effort.
- `cigua feedback review ID` shows the case. A **different person** then
  accepts it, or rejects it with a reason. The reporter cannot review their
  own case. A review is stored only if the case did not change since it was
  read (a version check in the store, B50), so of two reviews made at the
  same time the second is refused.
- `cigua feedback export` writes the accepted cases as a Bench suite
  (default `bench/datasets/regressions/feedback.yaml`). A miss is a positive
  sample, a false positive a negative one, and sample ids are case ids.
- Cases live in a JSON Lines file (default `.cigua/feedback.jsonl`, mode
  0600), rewritten atomically on each change.
- Gate rule: every reviewed miss stays caught and every reviewed false
  positive stays quiet. In a gate: `--target ID:min_recall=1,max_fpr=0.000001`.
- `cigua-models` removes the regression suites from its training data
  (exact hash). A reviewed case therefore stays a test and is never a
  training row. The training side gets new templates for the pattern instead.

### 2. Scheduled quality checks (`cigua bench check`)

- `cigua bench check --config FILE` runs each check in the file: one
  detector (endpoint or built-in), one suite, an optional baseline scorecard,
  limits and absolute targets. It gates the new scorecard with the existing
  `cigua.bench` Rego rule.
- For every failed gate it records a `bench_regression` decision event. The
  event names the detector, the ids in the gate reasons and the check name
  (`profile` field). It goes to `--sink` (default `$K_SINK`) as a
  `dev.cigua.decision.v1` CloudEvent, which the store ingests like any
  decision.
- The `bench-regressions` saved view selects these events. An alert rule on
  that view (ADR-0030) pages or messages someone; no new alert path exists.
- Helm `bench.enabled` adds a CronJob (default 03:17 daily, distroless, no
  service-account token) with the checks in a ConfigMap and a NetworkPolicy.
  It egresses only to DNS, the namespace and `bench.egressTo`.
- The `cigua` image now ships `bench/datasets` under `/usr/share/cigua/datasets`,
  next to the published scorecards (`/usr/share/cigua/scorecards`).
- Site suites, such as the feedback regressions, come from
  `bench.suitesConfigMap`.

### 3. Shadow detectors

- A Detector entry in the plugins file, or a `CiguaPlugin`, may set
  `shadow: true`, and optionally `replaces: <live detector>`.
- A shadow detector never decides. After the live verdict, off the request
  path, the engine runs every applicable shadow detector. It then rebuilds
  the detections the decision rule would have seen: the live ones, minus
  those of the replaced detector, plus the shadow's. It asks the same Rego
  rule with the same profile, so thresholds, ensembles (`minDetectors`) and
  failure modes match production.
- When the action or the fired ids differ, it records a
  `shadow_disagreement` decision event with `detector` (the shadow),
  `action` (what the shadow would have done), `live_action`, the fired ids
  on both sides and the route. The `shadow-disagreements` view lists them.
- `cigua_shadow_evaluations_total{detector,outcome}` counts agree, disagree
  and error. The agreement rate is the promotion signal.
- Shadow evaluation outlives the request context but not shutdown: the guard
  waits for running shadows before it closes plugins and the store.
- Red-team campaign grading ignores shadow detectors.

### 4. Retraining cycle (`cigua-models`: `make cycle`)

`scripts/cycle.sh` runs these steps in order:

1. Rebuild the data: pinned sources and templates, with every Bench suite
   and the feedback regressions removed.
2. Train a candidate, or take an existing one with `CANDIDATE=`.
3. Choose each model's threshold on the dev suites only.
4. Produce official `cigua bench run` scorecards for the baseline and the
   candidate. The suites are the dev, held-out and multilingual suites plus
   the regressions.
5. Gate every suite against the baseline: F1 drop at most 0.02, FPR rise at
   most 0.005, and every feedback case right.

It writes `eval/cycle-<date>.md` and fails on any gate. A passing candidate
is **not** promoted. The report ends with the shadow-mode plugin entry to
deploy next. Promotion follows when the shadow-disagreements view shows no
new misses on real traffic.

## Consequences

- The loop is: report, review, regression test, retrain, gate, shadow,
  promote. A person reviews every case, and no step learns from traffic on
  its own.
- Cost:
  - Each shadow detector adds one detector call and one policy evaluation
    per inspection. Neither is on the latency path, but both add load: run
    shadows on a subset of guard replicas, or for a limited time.
  - Streaming window passes run shadows too.
- The feedback file holds masked reproductions of prompts. The mask can miss
  personal data, which is why review is mandatory. The file is 0600, and
  `.gitignore` lists `.cigua/feedback.jsonl`.
- Threats T162 to T165 cover:
  - poisoning through feedback;
  - personal data in feedback;
  - forged bench_regression events;
  - shadow-detector load.
- Shadow mode compares decisions only. It cannot tell which side was right.
  Disagreements are candidates for `cigua feedback`, reviewed like any other
  report.

## Amendment (2026-12-03): worker API, sampling, masking plugin

Closes backlog items B12 (API part), B14 to B18:

- **Feedback on the worker.** A store-mode worker serves `GET /v1/feedback`,
  `POST /v1/feedback` and `POST /v1/feedback/{id}/review`, with the cases
  in `<store-dir>/feedback.jsonl`. Query and approver keys may report and
  list; only approver keys receive case content, review (never their own
  report) and export. Application keys get 403. Reports and reviews are
  audited, and refused when the audit log is set and unavailable. Every
  `cigua feedback` command takes `--api URL`.
- **Masking plugin.** `cigua feedback add --mask-endpoint` and the worker's
  `-feedback-mask-endpoint` call an ml-detectors plugin after the pattern
  mask, with the attribute `mask_only=true`. The plugin then runs only
  Presidio, with names and places added, and returns the masked text. If
  the call fails, the case is refused rather than stored less masked.
- **Shadow sampling.** `shadowPercent` (1 to 100, plugins file and
  `CiguaPlugin`) limits a shadow detector to a random share of inspections.
  Streaming window passes never run shadows; the final pass does.
- **Route on the Scan API.** `POST /v1/scan` passes its `route` to the
  content attributes, so shadow events and findings from that path carry
  it.
- **Local bench events.** `cigua bench check --store DIR` records
  `bench_regression` events in a local store, beside or instead of the
  sink.
- **End-to-end test.** `hack/e2e/lifecycle.sh` covers all of the above
  without containers (16 checks).

Still open (see `docs/backlog.md`): a console page and a one-step "report
this decision" action (B12, B13). The Helm CronJob ran on kind on
2026-12-28 (`hack/e2e/phase8-helm.sh`).

## Amendment (2026-12-07): no sample store

Cigua keeps no prompt content in any detector-lifecycle store (B278). The
lifecycle uses reporter-supplied reproductions, as before, and ADR-0029
still holds. Opt-in capture with redaction and a 30-day limit can be a later
ADR if a user asks. B12 and B13: the console may write feedback reviews for
approver identities only, as it already does for approvals.

## Amendment (2026-12-10): review quorum against feedback poisoning

Closes the review part of B281. A reviewer who accepts a bad case was the
residual of T162, and one person could accept a flood of reports. Some
cases now need two different reviewers, neither of them the reporter:

- **High severity.** The detection id has a default severity of high or
  critical in `catalog/detections.yaml`. A wrong label there silences, or
  over-tightens, a control for the worst attacks.
- **Label-source anomaly.** The reporter filed `app.FeedbackBurst` (5) or
  more cases with the same label on the same id within
  `app.FeedbackBurstWindow` (7 days) of the case, rejected cases included.
  This is the mass false-positive attack: one source labels many attack
  variants benign so that the suite keeps the detector quiet on them.
- **Volume (2026-12-17, B494).** `app.FeedbackVolume` (10) or more cases
  with the same label on the same id from any reporters within the window,
  or `app.FeedbackReporterVolume` (20) or more with the label by the same
  reporter on any id, rejected cases included, as for the burst. The first
  catches a flood spread over reporter keys,
  the second one spread over ids; each key or id alone stays under the
  burst.
- **Label flip.** Another case, not rejected, has the same text (spacing
  aside), the same id and the other label.

The use case derives the quorum each time it reads the cases
(`FeedbackCase.Quorum`, never stored), so a burst counts for its first
cases too, and a catalog change applies at the next review. The first
accept goes in `approvals` and the case stays pending; the accept that
completes the quorum is the reviewer. The same reviewer cannot accept twice
(403). A rejection still needs one reviewer and a reason: it never reaches
the suite.

A case that contradicts an **accepted** case is refused on accept (409).
The suite cannot hold both samples: no detector keeps one caught and the
other quiet, so every later gate would fail. Accepted cases are final, so a
wrong accepted case is removed by hand from the feedback file.

The worker API returns `approvals` and `quorum` (`reviewers`, `reasons`,
`contradicts`) on listed and reviewed cases; `cigua feedback list` shows
an ACCEPTS column.

Limits: the burst counts one reporter name, so several keys (or several
names on a local file, where anyone who can write the file can do anything)
spread a flood below it; since 2026-12-17 (B494) the volume reasons catch a
flood past 10 cases on one id or 20 by one reporter, and a flood below
those stays one reviewer's work. The flip check compares exact text, so
a changed word escapes it. The label audit in a frozen embedding space,
judged by retraining, stays open as model work (B281).

## Amendment (2026-12-10): score drift

Closes B280. The Context said nothing re-measured a running detector;
`cigua bench check` does so on fixed suites, nightly. Between those runs,
and on traffic no suite holds, nothing showed a change in the scores.

- The guard observes every score a detector reports, fired or not, in the
  histogram `cigua_detection_score{detection_id,route}` (buckets 0.1 to
  0.99). Ids outside the catalog are `other`. Each route value is a
  histogram per id, so the route label is capped as on the other metrics
  and bounded to 32 values per process (`guard.MaxScoreRoutes`); further
  routes are `other` (T202).
- The chart's PrometheusRule (`prometheusRule.scoreDrift`, on with the
  rule) records the 1-hour mean per id and route and fires
  `CiguaDetectionScoreDrift` when it moves more than `maxShift` (0.1) from
  its 7-day average, for 30 minutes, with at least `minScores` (50) scores
  in the hour. A recording rule keeps the 7-day baseline cheap: the alert
  averages the recorded series instead of reading 7 days of buckets.
- The Grafana dashboard (and the Perses example) charts the mean per id
  and route and the p50 and p90 per id.

The mean is the signal because most detectors report only above a floor
(ml-detectors from 0.5): the histogram holds the reported tail, and its
rate is the report rate. A rolling baseline follows a slow change; the
nightly bench check against fixed scorecards is the control for that
(T250).

## Amendment (2026-12-10): calibration

Narrows B279. ADR-0017 says to tune thresholds before changing models, and
`cigua bench run --sweep` recommends a threshold per scorecard, which a
person copied into the profile by hand. `cigua bench calibrate --profile
FILE --scorecard FILE...` closes that step:

- `app.Calibrate` adds the counts of one detector's sweeps (one scorecard
  per suite) at each threshold and recommends again with `Sweep.Recommend`
  on the merged counts and `--max-fpr`, so a threshold is chosen on all the
  dev suites at once. Scorecards of two detectors are refused: a profile
  threshold applies to every detector that reports the id.
- An id keeps its threshold when its rule is disabled, when it needs a
  quorum (`minDetectors` above 1, which one detector's sweep cannot show),
  when the suites hold fewer than 20 positives or 1/`max-fpr` negatives,
  when no threshold meets the budget, or when it already has the
  recommended one.
- The command prints the review table and the rule lines before and
  after; `-o FILE` writes the calibrated profile
  (`SecurityProfile.WithThresholds`; the file loses its comments). An id
  without a rule gets one with the default action.
- Nothing applies itself. The person who applies the file reviews it, as
  for a retrained candidate. The sample minimums keep a small suite, such
  as the feedback regressions alone, from moving a threshold (T251).

Still open in B279: the Phase 12 exit e2e on a cluster (a labeled false
positive producing a calibrated profile change and a regression case).
Shadow promotion stays a manual decision, as decided above.

## Amendment (2026-12-17): score drift sees the report rate (B496)

The mean above sees only the reported tail: scores that fall below a
detector's floor show as fewer reports, not as a lower mean. The same group
records the reports per verdict of each id and route
(`detection_id_route:cigua_detection_score:reports_per_verdict1h`, the rate of
`cigua_detection_score_count` over that of `cigua_verdicts_total` on the
route) and `CiguaDetectionReportRateDrift` fires when it moves more than
`maxRateShift` (0.5, relative) from its 7-day average with at least
`minVerdicts` (200) verdicts on the route in the hour; a detector that stops
reporting reads as -100%. Routes past the 32 the score histogram keeps are
`other` there and have no verdict series to join, so they are not alerted.
Both rules of the group divide only by a rate above zero: an hour with no
score or no verdict records no sample, where 0/0 recorded NaN and made the
7-day average NaN, and the alert silent, for a week.
Test: `hack/chart-prometheus-rule-test.sh` (the rule text; promtool is not
run, B497).


## Amendment (2026-12-28): no retraining cycle

Decided by the maintainer: Cigua trains and ships no model of its own
([ADR-0017](0017-detector-strategy.md#amendment-2026-12-28-cigua-trains-no-model)),
so part 4 of the decision, the retraining cycle in `cigua-models`, is not
offered. Why: one maintainer, no training budget, and the measurements. With
the model, 15.5% of 168 short benign prompts and 61.1% of 339 NotInject
sentences were flagged, against 10.7% and 45.1% without it, and recall rose
clearly on deepset-pi only (0.48 to 0.83).

Parts 1 to 3 stay and do not depend on training:

- The loop is now: report, review, regression test, then a rule, a threshold
  or another third-party model, gate, shadow, promote.
- A reviewed case is still a test and never a training row, because nothing is
  trained. T162's residual about a model trained around a bad case is gone; a
  bad case still weakens the regression suite.
- A shadow detector is the way to try another model, an operator's own
  included, on real traffic before it decides anything.
- The label audit "judged by retraining" of the amendment of 2026-12-10 is
  dropped.
- **Versions.** A change in which models ml-detectors loads, or in how it
  combines them, is a new plugin version with its own scorecards, as before. A
  version that named a removed configuration (0.4.0) is not used again.
