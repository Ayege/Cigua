#!/usr/bin/env bash
# The guard's shutdown (B352): the chart passes guard.drain to -drain-delay
# and -grace, sets terminationGracePeriodSeconds to their sum plus 25
# seconds (queued playbook actions and quarantine releases, B84, and closing
# the stores), and refuses negative values. Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

def=$(doc Deployment cigua-guard)
check "the guard drains for 5s by default" '[[ $def == *"- -drain-delay=5s"* ]]'
check "and lets calls finish for 10s" '[[ $def == *"- -grace=10s"* ]]'
check "the pod waits for the drain and the stores" '[[ $def == *"terminationGracePeriodSeconds: 40"* ]]'
set_=$(doc Deployment cigua-guard --set guard.drain.delaySeconds=10 --set guard.drain.graceSeconds=60)
check "guard.drain sets both flags" '[[ $set_ == *"- -drain-delay=10s"* && $set_ == *"- -grace=60s"* ]]'
check "and the pod's grace period" '[[ $set_ == *"terminationGracePeriodSeconds: 95"* ]]'
check "a zero delay refuses new calls at once" '[[ $(doc Deployment cigua-guard --set guard.drain.delaySeconds=0) == *"- -drain-delay=0s"* ]]'
check "a negative value fails" '! helm template t "$C" --set guard.drain.graceSeconds=-1 >/dev/null 2>&1'
[ $fail -eq 0 ] || { echo "==> chart drain: FAIL"; exit 1; }
echo "==> chart drain: PASS"
