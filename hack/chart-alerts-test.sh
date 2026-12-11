#!/usr/bin/env bash
# The chart's PrometheusRule (prometheusRule.enabled): off by default, every
# metric an alert reads is one the binaries export (docs/reference/metrics.md,
# generated from the code by make reference), and the alerts B450 added are
# there. Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

rule=$(doc PrometheusRule cigua --set prometheusRule.enabled=true)
check "no PrometheusRule by default" '[ -z "$(doc PrometheusRule cigua)" ]'
# A histogram's series (_sum, _count, _bucket) count as its own.
exported() { grep -q "^| \`$1\` |" docs/reference/metrics.md || { [[ $1 =~ ^(.*)_(sum|count|bucket)$ ]] && grep -q "^| \`${BASH_REMATCH[1]}\` | histogram |" docs/reference/metrics.md; }; }
missing=$(grep -o 'cigua_[a-z_]*' <<<"$rule" | sort -u | while read -r m; do exported "$m" || echo "$m"; done)
check "every metric an alert reads is exported${missing:+ (missing: $missing)}" '[ -z "$missing" ]'
check "unpublished posture findings alert (B450)" '[[ $rule == *"alert: CiguaPostureFindingsUnpublished"* && $rule == *"expr: max(cigua_posture_findings_unpublished) > 0"* ]]'
[ $fail -eq 0 ] || { echo "==> chart alerts: FAIL"; exit 1; }
echo "==> chart alerts: PASS"
