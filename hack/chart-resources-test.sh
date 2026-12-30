#!/usr/bin/env bash
# Every Deployment the chart renders asks for CPU and memory, so none runs as
# BestEffort, the first to be evicted and the last to get CPU; and the guard's
# CRS detector has no CPU limit, which would slow every large document. Needs
# helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

# unrequested [helm args]: the Deployments and CronJobs of a render with a
# container list and no CPU or memory request.
unrequested() {
  helm template t "$C" "$@" | python3 -I -c '
import re, sys
for d in sys.stdin.read().split("\n---\n"):
    if not re.search(r"^kind: (Deployment|CronJob)$", d, re.M):
        continue
    name = re.search(r"^  name: (\S+)", d, re.M).group(1)
    asked = re.search(r"requests:\s*(\{[^}]*\}|(\n\s+(cpu|memory): \S+)+)", d)
    if not asked or "cpu" not in asked.group(0) or "memory" not in asked.group(0):
        print(name)'
}

check "a default render: every Deployment has requests" '[ -z "$(unrequested)" ]'
check "with the optional parts too" \
  '[ -z "$(unrequested --set bench.enabled=true --set console.enabled=true --set console.identityHeader=x-u --set broker.enabled=true --set store.enabled=true)" ]'
def=$(doc Deployment cigua-coraza)
check "coraza asks for 100m and 128Mi" '[[ $def == *"cpu: 100m"* && $def == *"memory: 128Mi"* ]]'
check "coraza has no limit by default" '[[ $def != *"limits:"* ]]'
set_=$(doc Deployment cigua-coraza --set coraza.resources.requests.cpu=2 --set coraza.resources.limits.memory=1Gi)
check "coraza.resources sets them" '[[ $set_ == *"cpu: 2"* && $set_ == *"memory: 1Gi"* ]]'
[ $fail -eq 0 ] || { echo "==> chart resources: FAIL"; exit 1; }
echo "==> chart resources: PASS"
