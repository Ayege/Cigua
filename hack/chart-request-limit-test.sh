#!/usr/bin/env bash
# The request limit (B317, B434): the guard renders -max-request-bytes from
# guard.maxRequestBytes, the shipped gateway configs let Envoy buffer a
# request body of exactly the chart's default (deploy/envoy
# request_body_buffer_limit, deploy/gateway BackendTrafficPolicy
# requestBuffer.limit), and the install notes warn when the value is larger
# than what those configs let through. Needs helm.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
notes_chart "$tmp"

def=$(helm template t "$C" | sed -n 's/.*-max-request-bytes=\([0-9]*\).*/\1/p')
check "the guard gets guard.maxRequestBytes" '[[ $def == 33554432 && $(helm template t "$C" --set guard.maxRequestBytes=1048576) == *"-max-request-bytes=1048576"* ]]'
envoy=$(sed -n 's/^ *request_body_buffer_limit: *\([0-9]*\)$/\1/p' deploy/envoy/envoy-extproc.yaml)
check "standalone Envoy buffers the chart's default" '[[ $envoy == "$def" ]]'
eg=$(sed -n '/^  requestBuffer:/,/^  [a-z]/s/^    limit: *\([0-9]*\)$/\1/p' deploy/gateway/envoy-gateway/gateway.yaml)
check "Envoy Gateway buffers the chart's default" '[[ $eg == "$def" ]]'
check "Envoy Gateway raises the limit only" '[[ $(sed -n "/^  requestBuffer:/,/^  [a-z]/p" deploy/gateway/envoy-gateway/gateway.yaml) == *"mode: LimitOnly"* ]]'
check "no warning at the default" '[[ $(notes) != *"guard.maxRequestBytes is"* ]]'
check "no warning below it" '[[ $(notes --set guard.maxRequestBytes=1048576) != *"guard.maxRequestBytes is"* ]]'
check "a larger value warns with the value" '[[ $(notes --set guard.maxRequestBytes=67108864) == *"guard.maxRequestBytes is 67108864, more than the 33554432"* ]]'
check "no warning without the guard" '[[ $(notes --set guard.enabled=false --set guard.maxRequestBytes=67108864) != *"guard.maxRequestBytes is"* ]]'
[ $fail -eq 0 ] || { echo "==> chart request limit: FAIL"; exit 1; }
echo "==> chart request limit: PASS"
