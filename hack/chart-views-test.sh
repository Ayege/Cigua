#!/usr/bin/env bash
# User saved views (B253): the views value renders one cigua-views ConfigMap
# that the console and the store both mount and load with -views-file, and
# nothing when it is empty. Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
C=deploy/helm/cigua
V='views=[{"name":"team-refunds","collection":"decisions","query":"tool:refund since:7d","columns":["agent","tool","action"]}]'

# doc KIND NAME [helm args]: the rendered object, or nothing.
doc() {
  local kind=$1 name=$2
  shift 2
  helm template t "$C" "$@" | python3 -I -c '
import sys
kind, name = sys.argv[1], sys.argv[2]
for d in sys.stdin.read().split("\n---\n"):
    if ("\nkind: %s\n" % kind) in ("\n" + d) and ("\n  name: %s\n" % name) in d:
        print(d)' "$kind" "$name"
}

fail=0
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }
both=(--set console.enabled=true --set store.enabled=true)

cm=$(doc ConfigMap cigua-views "${both[@]}" --set-json "$V")
check "views render the cigua-views ConfigMap" '[[ $cm == *"views.yaml: |"* && $cm == *"name: team-refunds"* && $cm == *"query: tool:refund since:7d"* ]]'
con=$(doc Deployment cigua-console "${both[@]}" --set-json "$V")
check "the console loads the file" '[[ $con == *"--views-file=/etc/cigua/views/views.yaml"* && $con == *"configMap: {name: cigua-views}"* && $con == *"mountPath: /etc/cigua/views"* ]]'
check "the console rolls when the views change" '[[ $con == *"checksum/views:"* ]]'
st=$(doc StatefulSet cigua-store "${both[@]}" --set-json "$V")
check "the store loads the same file" '[[ $st == *"-views-file=/etc/cigua/views/views.yaml"* && $st == *"configMap: {name: cigua-views}"* && $st == *"checksum/views:"* ]]'
con=$(doc Deployment cigua-console "${both[@]}" --set-json "$V" --set intel.enabled=true)
check "views and the intel cache mount side by side" '[[ $con == *"name: views, mountPath"* && $con == *"name: intel, mountPath"* ]]'
check "no ConfigMap without views" '[ -z "$(doc ConfigMap cigua-views "${both[@]}")" ]'
con=$(doc Deployment cigua-console "${both[@]}")
check "no flag without views" '[[ $con != *"views-file"* && $con != *"checksum/views"* ]]'
check "no ConfigMap when neither the console nor the store runs" '[ -z "$(doc ConfigMap cigua-views --set-json "$V")" ]'
st=$(doc StatefulSet cigua-store --set store.enabled=true --set-json "$V")
check "store alone still gets the views" '[[ $st == *"-views-file="* ]] && [ -n "$(doc ConfigMap cigua-views --set store.enabled=true --set-json "$V")" ]'
[ $fail -eq 0 ] || { echo "==> chart saved views: FAIL"; exit 1; }
echo "==> chart saved views: PASS"
