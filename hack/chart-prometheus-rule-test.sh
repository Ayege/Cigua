#!/usr/bin/env bash
# PrometheusRule (B280): prometheusRule.enabled renders the guard's alerts,
# with the score-drift recording rule and alert (CiguaDetectionScoreDrift)
# unless prometheusRule.scoreDrift.enabled is false; the alert's limits come
# from the values and its Prometheus templates reach the rule unrendered.
# Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

check "no PrometheusRule by default" '[ -z "$(doc PrometheusRule cigua)" ]'
r=$(doc PrometheusRule cigua --set prometheusRule.enabled=true)
check "the guard alerts render" '[[ $r == *"alert: CiguaBlockedRateHigh"* && $r == *"alert: CiguaDetectorFailures"* && $r == *"alert: CiguaGoalHijackDetected"* ]]'
check "score drift: recording rule and alert" '[[ $r == *"record: detection_id_route:cigua_detection_score:mean1h"* && $r == *"alert: CiguaDetectionScoreDrift"* ]]'
check "score drift: default limits" '[[ $r == *"[7d])) > 0.1"* && $r == *"[1h])) >= 50"* && $r == *"for: 30m"* ]]'
check "score drift: Prometheus templates kept" '[[ $r == *'"'"'{{ $labels.detection_id }}'"'"'* && $r == *'"'"'{{ $labels.route }}'"'"'* ]]'
r=$(doc PrometheusRule cigua --set prometheusRule.enabled=true --set prometheusRule.scoreDrift.maxShift=0.2 \
  --set prometheusRule.scoreDrift.minScores=200 --set prometheusRule.scoreDrift.for=1h)
check "score drift: limits from the values" '[[ $r == *"[7d])) > 0.2"* && $r == *"[1h])) >= 200"* && $r == *"for: 1h"* ]]'
r=$(doc PrometheusRule cigua --set prometheusRule.enabled=true --set prometheusRule.scoreDrift.enabled=false)
check "score drift off keeps the other alerts" '[[ $r != *"cigua-score-drift"* && $r == *"alert: CiguaBlockedRateHigh"* ]]'
[ $fail -eq 0 ] || { echo "==> chart PrometheusRule: FAIL"; exit 1; }
echo "==> chart PrometheusRule: PASS"
