#!/usr/bin/env bash
# Bench checks (B550): the chart's default check gates against a directory of
# scorecards, not a scorecard file named for one release, so a plugin upgrade
# does not keep gating against the old release's file. Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

checks=$(doc ConfigMap cigua-bench-checks --set bench.enabled=true)
check "the default check gates against the image's scorecard directory" '[[ $checks == *"baselineDir: /usr/share/cigua/scorecards"* ]]'
check "no check names a scorecard file of one release" '! grep -Eq "baseline: .*@[0-9]" <<<"$checks"'
check "the values name no scorecard file of one release for the default check" '! grep -Eq "^      baseline: .*@[0-9]" "$C/values.yaml"'
check "the image carries the scorecards the directory is read from" 'grep -q "COPY bench/scorecards /usr/share/cigua/scorecards" Dockerfile'
check "the repository has a seed scorecard for the default check's detector" 'ls bench/scorecards/coraza-crs@*.seed.yaml >/dev/null'
# A check may name its own file, as before; the chart passes it on.
one=$(doc ConfigMap cigua-bench-checks --set bench.enabled=true --set-json 'bench.checks=[{"name":"x","detector":"d","endpoint":"d:1","suite":"seed","baseline":"/f.yaml"}]')
check "a check with its own baseline file keeps it" '[[ $one == *"baseline: /f.yaml"* && $one != *baselineDir* ]]'

[ $fail -eq 0 ] || { echo "==> chart bench checks: FAIL"; exit 1; }
echo "==> chart bench checks: PASS"
