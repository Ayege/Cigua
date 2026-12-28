#!/usr/bin/env bash
# Sink headers and CA: guard.sinkHeaders, worker.sinkHeaders
# and bench.sinkHeaders send each header from a Secret key to their own sink
# only (K_SINK, CIGUA_SINK_HEADER_<n>, CIGUA_SINK_HEADERS_ENV), never to the
# store; *.sinkCA mounts the CA bundle of an https sink (CIGUA_SINK_CA_FILE).
# The chart refuses headers or a CA without their sink. *.sinkClientCert
# (mTLS on the collector's receiver) mounts a Secret's tls.crt and
# tls.key and names them (CIGUA_SINK_CERT_FILE, CIGUA_SINK_KEY_FILE). Needs helm and
# python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh
SIEM=https://cigua-siem.cigua.svc:8088/events
AUTH='{"Authorization":{"secret":"cigua-siem","key":"authorization"}}'
CA='{"configMap":"cigua-siem-ca","key":"ca.pem"}'

header='name: CIGUA_SINK_HEADER_0
              valueFrom: {secretKeyRef: {name: cigua-siem, key: "authorization"}}'
named='{name: CIGUA_SINK_HEADERS_ENV, value: "Authorization=CIGUA_SINK_HEADER_0"}'
caenv='{name: CIGUA_SINK_CA_FILE, value: /var/run/cigua/sink-ca/ca.crt}'
camount='{name: sink-ca, mountPath: /var/run/cigua/sink-ca, readOnly: true}'
cavol='{name: sink-ca, configMap: {name: cigua-siem-ca, items: [{key: "ca.pem", path: ca.crt}]}}'

echo "==> guard"
g=$(doc Deployment cigua-guard)
check "a default install writes its decisions to the log" '[[ $g == *"-decision-log=stdout"* ]]'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM --set-json "guard.sinkHeaders=$AUTH")
check "the header comes from its Secret key" '[[ $g == *"{name: K_SINK, value: \"$SIEM\"}"* && $g == *"$header"* && $g == *"$named"* ]]'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM)
check "no header variables without sinkHeaders" '[[ $g == *"K_SINK"* && $g != *"CIGUA_SINK_"* ]]'
g=$(doc Deployment cigua-guard --set store.enabled=true)
check "the store sink carries no headers" '[[ $g == *"cigua-store.default.svc"* && $g != *"CIGUA_SINK_"* ]]'
check "headers without guard.sink are refused" 'refused "guard.sinkHeaders is set without guard.sink" --set store.enabled=true --set-json "guard.sinkHeaders=$AUTH"'
check "a header without a key is refused" 'refused "guard.sinkHeaders.Authorization needs secret and key" --set guard.sink=$SIEM --set guard.sinkHeaders.Authorization.secret=cigua-siem'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA")
check "guard.sinkCA is mounted and named" '[[ $g == *"$caenv"* && $g == *"$camount"* && $g == *"$cavol"* ]]'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM --set guard.sinkCA.secret=cigua-siem-ca)
check "a CA from a Secret, key ca.crt by default" '[[ $g == *"{name: sink-ca, secret: {secretName: cigua-siem-ca, items: [{key: \"ca.crt\", path: ca.crt}]}}"* ]]'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM)
check "no CA without sinkCA" '[[ $g != *"sink-ca"* ]]'
check "a CA without guard.sink is refused" 'refused "guard.sinkCA is set without guard.sink" --set store.enabled=true --set-json "guard.sinkCA=$CA"'
check "a CA for an http sink is refused" 'refused "guard.sinkCA needs an https guard.sink" --set guard.sink=http://cigua-siem.cigua.svc:8088/ --set-json "guard.sinkCA=$CA"'
check "a CA with both secret and configMap is refused" 'refused "guard.sinkCA needs one of secret and configMap" --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA" --set guard.sinkCA.secret=x'
check "a CA with neither is refused" 'refused "guard.sinkCA needs one of secret and configMap" --set guard.sink=$SIEM --set guard.sinkCA.key=ca.crt'

echo "==> worker"
w=$(doc Deployment cigua-worker --set worker.sink=$SIEM --set-json "worker.sinkHeaders=$AUTH")
check "worker.sinkHeaders reach the worker" '[[ $w == *"{name: K_SINK, value: \"$SIEM\"}"* && $w == *"CIGUA_SINK_HEADER_0"* && $w == *"$named"* ]]'
check "worker headers without worker.sink are refused" 'refused "worker.sinkHeaders is set without worker.sink" --set-json "worker.sinkHeaders=$AUTH"'
w=$(doc Deployment cigua-worker --set worker.sink=$SIEM --set-json "worker.sinkCA=$CA")
check "worker.sinkCA reaches the worker" '[[ $w == *"$caenv"* && $w == *"$camount"* && $w == *"$cavol"* ]]'

echo "==> bench"
b=$(doc CronJob cigua-bench --set bench.enabled=true --set guard.sink=$SIEM --set-json "guard.sinkHeaders=$AUTH")
check "without bench.sink the job uses guard.sink and its headers" '[[ $b == *"{name: K_SINK, value: \"$SIEM\"}"* && $b == *"$named"* ]]'
b=$(doc CronJob cigua-bench --set bench.enabled=true --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA")
check "without bench.sink the job trusts guard.sinkCA" '[[ $b == *"$caenv"* && $b == *"$camount"* && $b == *"$cavol"* ]]'
b=$(doc CronJob cigua-bench --set bench.enabled=true --set bench.sink=http://other.svc/ --set guard.sink=$SIEM --set-json "guard.sinkHeaders=$AUTH" --set-json "guard.sinkCA=$CA")
check "guard headers and CA never go to another bench.sink" '[[ $b == *"http://other.svc/"* && $b != *"CIGUA_SINK_"* && $b != *"sink-ca"* ]]'
b=$(doc CronJob cigua-bench --set bench.enabled=true --set bench.sink=$SIEM --set-json "bench.sinkHeaders=$AUTH")
check "bench.sinkHeaders go to bench.sink" '[[ $b == *"{name: K_SINK, value: \"$SIEM\"}"* && $b == *"$named"* ]]'
check "bench headers without bench.sink are refused" 'refused "bench.sinkHeaders is set without bench.sink" --set bench.enabled=true --set guard.sink=$SIEM --set-json "bench.sinkHeaders=$AUTH"'


echo "==> client certificate (B370)"
cert='{"secret":"cigua-siem-client"}'
certenv='{name: CIGUA_SINK_CERT_FILE, value: /var/run/cigua/sink-client/tls.crt}'
keyenv='{name: CIGUA_SINK_KEY_FILE, value: /var/run/cigua/sink-client/tls.key}'
certmount='{name: sink-client, mountPath: /var/run/cigua/sink-client, readOnly: true}'
certvol='{name: sink-client, secret: {secretName: cigua-siem-client, items: [{key: tls.crt, path: tls.crt}, {key: tls.key, path: tls.key}]}}'
all='[[ $X == *"$certenv"* && $X == *"$keyenv"* && $X == *"$certmount"* && $X == *"$certvol"* && $X == *"$caenv"* ]]'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA" --set-json "guard.sinkClientCert=$cert")
check "guard.sinkClientCert is mounted read-only and named" "X=\$g; $all"
w=$(doc Deployment cigua-worker --set worker.sink=$SIEM --set-json "worker.sinkCA=$CA" --set-json "worker.sinkClientCert=$cert")
check "worker.sinkClientCert reaches the worker" "X=\$w; $all"
b=$(doc CronJob cigua-bench --set bench.enabled=true --set bench.sink=$SIEM --set-json "bench.sinkCA=$CA" --set-json "bench.sinkClientCert=$cert")
check "bench.sinkClientCert reaches the job" "X=\$b; $all"
b=$(doc CronJob cigua-bench --set bench.enabled=true --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA" --set-json "guard.sinkClientCert=$cert")
check "without bench.sink the job uses guard's certificate" "X=\$b; $all"
b=$(doc CronJob cigua-bench --set bench.enabled=true --set bench.sink=http://other.svc/ --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA" --set-json "guard.sinkClientCert=$cert")
check "guard's certificate never goes to another bench.sink" '[[ $b == *"http://other.svc/"* && $b != *"sink-client"* && $b != *"CIGUA_SINK_CERT_FILE"* ]]'
g=$(doc Deployment cigua-guard --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA")
check "no client certificate without sinkClientCert" '[[ $g != *"sink-client"* && $g != *"CIGUA_SINK_CERT_FILE"* ]]'
g=$(doc Deployment cigua-guard --set store.enabled=true)
check "the store sink carries no client certificate" '[[ $g != *"sink-client"* ]]'
check "a client certificate without the CA is refused" 'refused "guard.sinkClientCert needs guard.sinkCA" --set guard.sink=$SIEM --set-json "guard.sinkClientCert=$cert"'
check "a client certificate without a secret is refused" 'refused "guard.sinkClientCert needs secret" --set guard.sink=$SIEM --set-json "guard.sinkCA=$CA" --set guard.sinkClientCert.x=y'
check "worker: a client certificate without the CA is refused" 'refused "worker.sinkClientCert needs worker.sinkCA" --set worker.sink=$SIEM --set-json "worker.sinkClientCert=$cert"'
[ $fail -eq 0 ] || { echo "==> chart sink: FAIL"; exit 1; }
echo "==> chart sink: PASS"
