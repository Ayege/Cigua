#!/usr/bin/env bash
# Sink headers (B46): guard.sinkHeaders, worker.sinkHeaders and
# bench.sinkHeaders send each header from a Secret key to their own sink
# only (K_SINK, CIGUA_SINK_HEADER_<n>, CIGUA_SINK_HEADERS_ENV), never to the
# store, and the chart refuses headers without their sink. Needs helm and
# python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
C=deploy/helm/cigua
SIEM=https://cigua-siem.cigua.svc:8088/events
AUTH='{"Authorization":{"secret":"cigua-siem","key":"authorization"}}'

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
# refused WANT [helm args]: the render fails with WANT in the error.
refused() {
  local want=$1 out
  shift
  ! out=$(helm template t "$C" "$@" 2>&1) && [[ $out == *"$want"* ]]
}

fail=0
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }
header='name: CIGUA_SINK_HEADER_0
              valueFrom: {secretKeyRef: {name: cigua-siem, key: "authorization"}}'
named='{name: CIGUA_SINK_HEADERS_ENV, value: "Authorization=CIGUA_SINK_HEADER_0"}'

echo "==> guard"
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM --set-json "guard.sinkHeaders=$AUTH")
check "the header comes from its Secret key" '[[ $g == *"{name: K_SINK, value: \"$SIEM\"}"* && $g == *"$header"* && $g == *"$named"* ]]'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM)
check "no header variables without sinkHeaders" '[[ $g == *"K_SINK"* && $g != *"CIGUA_SINK_"* ]]'
g=$(doc Deployment cigua-guard --set store.enabled=true)
check "the store sink carries no headers" '[[ $g == *"cigua-store.default.svc"* && $g != *"CIGUA_SINK_"* ]]'
check "headers without guard.sink are refused" 'refused "guard.sinkHeaders is set without guard.sink" --set store.enabled=true --set-json "guard.sinkHeaders=$AUTH"'
check "a header without a key is refused" 'refused "guard.sinkHeaders.Authorization needs secret and key" --set guard.sink=$SIEM --set guard.sinkHeaders.Authorization.secret=cigua-siem'

echo "==> worker"
w=$(doc Deployment cigua-worker --set worker.sink=$SIEM --set-json "worker.sinkHeaders=$AUTH")
check "worker.sinkHeaders reach the worker" '[[ $w == *"{name: K_SINK, value: \"$SIEM\"}"* && $w == *"CIGUA_SINK_HEADER_0"* && $w == *"$named"* ]]'
check "worker headers without worker.sink are refused" 'refused "worker.sinkHeaders is set without worker.sink" --set-json "worker.sinkHeaders=$AUTH"'

echo "==> bench"
b=$(doc CronJob cigua-bench --set bench.enabled=true --set guard.sink=$SIEM --set-json "guard.sinkHeaders=$AUTH")
check "without bench.sink the job uses guard.sink and its headers" '[[ $b == *"{name: K_SINK, value: \"$SIEM\"}"* && $b == *"$named"* ]]'
b=$(doc CronJob cigua-bench --set bench.enabled=true --set bench.sink=http://other.svc/ --set guard.sink=$SIEM --set-json "guard.sinkHeaders=$AUTH")
check "guard headers never go to another bench.sink" '[[ $b == *"http://other.svc/"* && $b != *"CIGUA_SINK_"* ]]'
b=$(doc CronJob cigua-bench --set bench.enabled=true --set bench.sink=$SIEM --set-json "bench.sinkHeaders=$AUTH")
check "bench.sinkHeaders go to bench.sink" '[[ $b == *"{name: K_SINK, value: \"$SIEM\"}"* && $b == *"$named"* ]]'
check "bench headers without bench.sink are refused" 'refused "bench.sinkHeaders is set without bench.sink" --set bench.enabled=true --set guard.sink=$SIEM --set-json "bench.sinkHeaders=$AUTH"'

[ $fail -eq 0 ] || { echo "==> chart sink: FAIL"; exit 1; }
echo "==> chart sink: PASS"
