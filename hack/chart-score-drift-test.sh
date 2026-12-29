#!/usr/bin/env bash
# The chart's score-drift rules evaluated against synthetic series: renders the
# PrometheusRule at the default values and runs `promtool test rules` with
# hack/chart-score-drift-test.yaml. A move of the mean score or of the report
# rate fires; flat series, missing series, a counter reset and too little
# traffic fire nothing. Needs helm, python3 and promtool (PROMTOOL names
# another binary). Without promtool it says SKIP and passes, except in CI,
# where the helm job installs the pinned one and a missing promtool fails.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

PROMTOOL=${PROMTOOL:-promtool}
if ! command -v "$PROMTOOL" >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then echo "==> chart score drift: FAIL (no $PROMTOOL)"; exit 1; fi
  echo "==> chart score drift: SKIP (no promtool; CI runs it)"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The rule file is the object's spec, one level out.
doc PrometheusRule cigua --set prometheusRule.enabled=true |
  python3 -I -c 'import sys
spec = sys.stdin.read().split("\nspec:\n", 1)[1]
print("\n".join(l[2:] for l in spec.split("\n")))' >"$tmp/rules.yaml"
cp hack/chart-score-drift-test.yaml "$tmp/test.yaml"
(cd "$tmp" && "$PROMTOOL" test rules test.yaml) || { echo "==> chart score drift: FAIL"; exit 1; }
echo "==> chart score drift: PASS"
