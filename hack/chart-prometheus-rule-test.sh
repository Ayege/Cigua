#!/usr/bin/env bash
# The chart's PrometheusRule (B280, B450, B510, B505): none by default; with
# prometheusRule.enabled it renders the guard alerts (with session store
# errors, CiguaSessionStoreErrors, B505, and a playbook rate limit the flow
# store could not check, CiguaPlaybookLimitUnavailable, B500), the operator's alerts on
# posture findings it could not publish (CiguaPostureFindingsUnpublished) and
# on a policy review that keeps failing (CiguaPolicyReviewFailing, B510) and,
# unless prometheusRule.scoreDrift.enabled is false, the score-drift
# recording rule and alert (CiguaDetectionScoreDrift). Every metric a rule
# reads is one the binaries export (docs/reference/metrics.md, generated from
# the code by make reference); the score-drift limits come from the values
# and its Prometheus templates reach the rule unrendered. Needs helm and
# python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

# exported METRIC: METRIC is in the metrics reference; a histogram's series
# (_sum, _count, _bucket) count as its own.
exported() {
  grep -q "^| \`$1\` |" docs/reference/metrics.md ||
    { [[ $1 =~ ^(.*)_(sum|count|bucket)$ ]] && grep -q "^| \`${BASH_REMATCH[1]}\` | histogram |" docs/reference/metrics.md; }
}

check "no PrometheusRule by default" '[ -z "$(doc PrometheusRule cigua)" ]'
r=$(doc PrometheusRule cigua --set prometheusRule.enabled=true)
check "the guard alerts render" '[[ $r == *"alert: CiguaBlockedRateHigh"* && $r == *"alert: CiguaDetectorFailures"* && $r == *"alert: CiguaGoalHijackDetected"* ]]'
check "unpublished posture findings alert (B450)" '[[ $r == *"alert: CiguaPostureFindingsUnpublished"* && $r == *"expr: max(cigua_posture_findings_unpublished) > 0"* ]]'
check "session store errors alert (B505)" '[[ $r == *"alert: CiguaSessionStoreErrors"* && $r == *"expr: sum(rate(cigua_session_store_errors_total[5m])) > 0"* ]]'
check "the session bound reaches the guard (B505)" '[[ $(doc Deployment cigua-guard) == *"-session-max-per-agent=10000"* && $(doc Deployment cigua-guard --set guard.sessions.maxPerAgent=500) == *"-session-max-per-agent=500"* ]]'
check "playbook rate limit unavailable alert (B500)" '[[ $r == *"alert: CiguaPlaybookLimitUnavailable"* && $r == *'"'"'expr: sum(increase(cigua_flow_store_errors_total{op="playbook_admit"}[10m])) > 0'"'"'* ]]'
check "failing policy review alert (B510)" '[[ $r == *"alert: CiguaPolicyReviewFailing"* && $r == *"expr: max(cigua_policy_review_failed) > 0"* ]]'
missing=$(grep -o 'cigua_[a-z_]*' <<<"$r" | sort -u | while read -r m; do exported "$m" || echo "$m"; done)
check "every metric a rule reads is exported${missing:+ (missing: $missing)}" '[ -z "$missing" ]'
check "score drift: recording rule and alert" '[[ $r == *"record: detection_id_route:cigua_detection_score:mean1h"* && $r == *"alert: CiguaDetectionScoreDrift"* ]]'
check "score drift: default limits" '[[ $r == *"[7d])) > 0.1"* && $r == *"[1h])) >= 50"* && $r == *"for: 30m"* ]]'
check "report-rate drift: recording rule and alert (B496)" '[[ $r == *"record: detection_id_route:cigua_detection_score:reports_per_verdict1h"* && $r == *"alert: CiguaDetectionReportRateDrift"* && $r == *"cigua_verdicts_total"* ]]'
check "score and report-rate drift: an hour with no score or verdict records no sample, not 0/0" '[[ $r == *"(rate(cigua_detection_score_count[1h])) > 0)"* && $r == *"(rate(cigua_verdicts_total[1h])) > 0)"* ]]'
check "report-rate drift: default limits" '[[ $r == *"[7d]) - 1) > 0.5"* && $r == *"[1h])) >= 200"* ]]'
check "score drift: Prometheus templates kept" '[[ $r == *'"'"'{{ $labels.detection_id }}'"'"'* && $r == *'"'"'{{ $labels.route }}'"'"'* ]]'
r=$(doc PrometheusRule cigua --set prometheusRule.enabled=true --set prometheusRule.scoreDrift.maxShift=0.2 \
  --set prometheusRule.scoreDrift.minScores=200 --set prometheusRule.scoreDrift.for=1h)
r2=$(doc PrometheusRule cigua --set prometheusRule.enabled=true --set prometheusRule.scoreDrift.maxRateShift=0.25 \
  --set prometheusRule.scoreDrift.minVerdicts=1000)
check "report-rate drift: limits from the values" '[[ $r2 == *"[7d]) - 1) > 0.25"* && $r2 == *"[1h])) >= 1000"* ]]'
check "score drift: limits from the values" '[[ $r == *"[7d])) > 0.2"* && $r == *"[1h])) >= 200"* && $r == *"for: 1h"* ]]'
r=$(doc PrometheusRule cigua --set prometheusRule.enabled=true --set prometheusRule.scoreDrift.enabled=false)
check "score drift off keeps the other alerts" '[[ $r != *"cigua-score-drift"* && $r != *"CiguaDetectionReportRateDrift"* && $r == *"alert: CiguaBlockedRateHigh"* && $r == *"alert: CiguaPostureFindingsUnpublished"* ]]'
[ $fail -eq 0 ] || { echo "==> chart PrometheusRule: FAIL"; exit 1; }
echo "==> chart PrometheusRule: PASS"
