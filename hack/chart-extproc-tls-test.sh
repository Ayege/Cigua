#!/usr/bin/env bash
# The guard's ext_proc transport in the chart (ADR-0042, B188): plaintext
# that trusts no peer by default, mTLS with the gateway id when
# guard.extprocTLS.enabled, and no render when it is enabled without one.
# Needs helm.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
C=deploy/helm/cigua
gid=spiffe://cluster.local/ns/cigua-system/gateway/ai-gateway

guard() { helm template t "$C" -s templates/guard.yaml "$@"; }
fail=0
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }

g=$(guard)
check "default: plaintext that trusts no peer" '[[ $g == *"- -insecure-extproc-plaintext"* && $g != *"-gateway-id"* ]]'
check "default: gRPC readiness probe and h2c" '[[ $g == *"readinessProbe: {grpc: {port: 9002}"* && $g == *"appProtocol: kubernetes.io/h2c"* ]]'
check "default: no certificate mounted" '[[ $g != *"-svid-cert"* && $g != *"name: svid"* ]]'
check "default: gateway headers not trusted" '[[ $g != *"-trust-gateway-headers"* ]]'

g=$(guard --set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=$gid)
check "TLS: the gateway id and the guard's certificate" '[[ $g == *"- -gateway-id=$gid"* && $g == *"- -svid-cert=/var/run/cigua/svid/tls.crt"* && $g == *"- -svid-bundle=/var/run/cigua/svid/ca.crt"* ]]'
check "TLS: no plaintext flag" '[[ $g != *"-insecure-extproc-plaintext"* ]]'
check "TLS: the SVID volume of broker.tls by default" '[[ $g == *"name: svid"* && $g == *"driver: spiffe.csi.cert-manager.io"* ]]'
check "TLS: TCP readiness probe, no h2c" '[[ $g == *"readinessProbe: {tcpSocket: {port: 9002}"* && $g != *"kubernetes.io/h2c"* ]]'

# plugins.tls=false: the plugins' own SVID volume (ADR-0046) is a CSI volume
# too, and this check is about the ext_proc certificate alone.
g=$(guard --set plugins.tls=false --set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=$gid --set-json 'guard.extprocTLS.volume={"secret":{"secretName":"cigua-guard-tls"}}')
check "TLS: a volume of its own replaces the CSI volume" '[[ $g == *"secretName: cigua-guard-tls"* && $g != *"spiffe.csi.cert-manager.io"* ]]'

g=$(guard --set guard.extprocTLS.enabled=true --set guard.extprocTLS.gatewayID=$gid --set broker.enabled=true)
check "TLS with the broker: one set of certificate flags" '[ "$(grep -c -- "- -svid-cert=" <<<"$g")" = 1 ] && [ "$(grep -c "name: svid$" <<<"$g")" = 1 ] && [[ $g == *"- -broker-id="* ]]'

g=$(guard --set broker.enabled=true)
check "broker without TLS keeps its certificate flags" '[[ $g == *"- -svid-cert="* && $g == *"- -insecure-extproc-plaintext"* ]]'

g=$(guard --set guard.trustGatewayHeaders=true)
check "trustGatewayHeaders adds the flag" '[[ $g == *"- -trust-gateway-headers"* ]]'

check "TLS without a gateway id refused with an instruction" \
  '! out=$(helm template t "$C" --set guard.extprocTLS.enabled=true 2>&1) && [[ $out == *"needs guard.extprocTLS.gatewayID"* ]]'
[ $fail -eq 0 ] || { echo "==> chart guard ext_proc TLS: FAIL"; exit 1; }
echo "==> chart guard ext_proc TLS: PASS"
