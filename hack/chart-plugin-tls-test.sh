#!/usr/bin/env bash
# Plugin mTLS in the chart (ADR-0046 decision 1): by default the guard, the
# Bench job and the store reach plugins over mTLS and pin each plugin's
# SPIFFE id, plugins require the callers' certificates, every service
# account that mounts csi-driver-spiffe may create CertificateRequests, and
# the guard's egress reaches only DNS, the API server, the plugins and the
# Cigua services it uses. plugins.tls=false is the development opt-out.
# Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh
NS=cigua-system
TD=cluster.local
id() { echo "spiffe://$TD/ns/$NS/sa/$1"; }

has() { [[ $1 == *"$2"* ]]; }

# Defaults: mTLS with csi-driver-spiffe.
plugins=$(doc ConfigMap cigua-guard-plugins)
guard=$(doc Deployment cigua-guard)
coraza=$(doc Deployment cigua-coraza)
check "the guard's plugins file names its certificate" 'has "$plugins" "tls: {cert: /var/run/cigua/plugin-svid/tls.crt, key: /var/run/cigua/plugin-svid/tls.key, bundle: /var/run/cigua/plugin-svid/ca.crt}"'
check "coraza is reached over mTLS with its SPIFFE id pinned" 'has "$plugins" "endpoint: \"cigua-coraza:50061\", tls: true, identity: [\"$(id cigua-coraza)\"]"'
check "the guard mounts its SVID from csi-driver-spiffe" 'has "$guard" "mountPath: /var/run/cigua/plugin-svid" && has "$guard" "driver: spiffe.csi.cert-manager.io"'
check "coraza runs as its own service account" 'has "$coraza" "serviceAccountName: cigua-coraza"'
check "coraza serves TLS from its SVID" 'has "$coraza" "name: CIGUA_TLS_CERT" && has "$coraza" "value: /var/run/cigua/plugin-svid/tls.crt"'
check "coraza accepts only the guard" 'has "$coraza" "{name: CIGUA_TLS_CLIENTS, value: \"$(id cigua-guard)\"}"'
check "coraza readiness is a TCP check (kubelet gRPC probes present no client certificate)" 'has "$coraza" "readinessProbe: {tcpSocket: {port: grpc}" && ! has "$coraza" "grpc: {port"'
rbac=$(doc RoleBinding cigua-svid)
role=$(doc Role cigua-svid)
check "service accounts with a csi-driver-spiffe volume may create CertificateRequests" \
  'has "$role" "resources: [certificaterequests]" && has "$role" "verbs: [create]" && has "$rbac" "name: cigua-guard," && has "$rbac" "name: cigua-coraza,"'

# Guard egress.
np=$(doc NetworkPolicy cigua-guard)
check "the guard has an egress policy" 'has "$np" "policyTypes: [Ingress, Egress]"'
check "guard egress reaches the plugin pods" 'has "$np" "- to: [{podSelector: {matchExpressions: [{key: cigua.dev/plugin, operator: In, values: [detector, extractor]}]}}]"'
check "guard egress allows DNS and the API server (state=kubernetes)" 'has "$np" "port: 53, protocol: UDP" && has "$np" "port: 6443, protocol: TCP"'
check "guard egress is not open to every pod" '! has "$np" "podSelector: {}"'
np=$(doc NetworkPolicy cigua-guard --set guard.state=memory --set guard.replicas=1)
check "no API server egress with state=memory" '! has "$np" "port: 6443"'
np=$(doc NetworkPolicy cigua-guard --set store.enabled=true --set broker.enabled=true)
check "guard egress reaches the store and the broker when enabled" 'has "$np" "app.kubernetes.io/name: cigua-store" && has "$np" "app.kubernetes.io/name: cigua-broker"'

# Bench: its own SVID, tls in checks.yaml, admitted by the plugins policy.
bench=(--set bench.enabled=true)
checks=$(doc ConfigMap cigua-bench-checks "${bench[@]}")
cron=$(doc CronJob cigua-bench "${bench[@]}")
pnp=$(doc NetworkPolicy cigua-plugins "${bench[@]}")
coraza=$(doc Deployment cigua-coraza "${bench[@]}")
check "bench checks carry the job's certificate and the plugin's identity" 'has "$checks" "cert: /var/run/cigua/plugin-svid/tls.crt" && has "$checks" "$(id cigua-coraza)" && has "$checks" "tls: true"'
check "the bench job mounts its SVID as cigua-bench" 'has "$cron" "serviceAccountName: cigua-bench" && has "$cron" "mountPath: /var/run/cigua/plugin-svid"'
check "the plugins policy admits the bench job" 'has "$pnp" "app.kubernetes.io/name: cigua-bench"'
check "coraza accepts the guard and the bench job" 'has "$coraza" "value: \"$(id cigua-guard),$(id cigua-bench)\""'

# Extractors and the store's masking plugin.
x=$(doc Deployment cigua-doc-extractor --set extractors.doc-extractor.enabled=true)
plugins=$(doc ConfigMap cigua-guard-plugins --set extractors.doc-extractor.enabled=true)
check "an extractor serves TLS as its own service account" 'has "$x" "serviceAccountName: cigua-doc-extractor" && has "$x" "name: CIGUA_TLS_KEY"'
check "the guard pins the extractor" 'has "$plugins" "endpoint: \"cigua-doc-extractor:50071\", tls: true, identity: [\"$(id cigua-doc-extractor)\"]"'
store=$(doc StatefulSet cigua-store --set store.enabled=true --set store.feedback.maskEndpoint=ml.ai.svc:50051)
check "the store reaches its masking plugin over mTLS" \
  'has "$store" "-feedback-mask-tls" && has "$store" "-feedback-mask-identity=$(id ml)" && has "$store" "serviceAccountName: cigua-store"'

# Overrides: a cert-manager Certificate Secret with a DNS name.
ov='plugins.overrides={"cigua-coraza":{"identity":["cigua-coraza.cigua-system.svc"],"volume":{"secret":{"secretName":"coraza-tls"}}}}'
plugins=$(doc ConfigMap cigua-guard-plugins --set-json "$ov")
coraza=$(doc Deployment cigua-coraza --set-json "$ov")
check "an override names the identity the guard pins" 'has "$plugins" "identity: [\"cigua-coraza.cigua-system.svc\"]"'
check "an override names the plugin's volume" 'has "$coraza" "secretName: coraza-tls"'
check "a Secret volume needs no CertificateRequest permission" '! has "$(doc RoleBinding cigua-svid --set-json "$ov")" "name: cigua-coraza,"'

# Development opt-out.
off=(--set plugins.tls=false)
plugins=$(doc ConfigMap cigua-guard-plugins "${off[@]}")
coraza=$(doc Deployment cigua-coraza "${off[@]}")
guard=$(doc Deployment cigua-guard "${off[@]}")
check "plugins.tls=false: plaintext is stated per plugin" 'has "$plugins" "endpoint: \"cigua-coraza:50061\", plaintext: true}" && ! has "$plugins" "tls:"'
check "plugins.tls=false: no SVID, gRPC readiness" '! has "$coraza" "CIGUA_TLS" && has "$coraza" "readinessProbe: {grpc: {port: 50061}}" && ! has "$guard" "plugin-svid"'
check "plugins.tls=false: no CertificateRequest permission" '[ -z "$(doc RoleBinding cigua-svid "${off[@]}")" ]'

# The guard reads its plugins file at start: without a restart a detector or
# extractor that an upgrade adds would inspect nothing.
tmpl() { doc Deployment cigua-guard "$@" | sed -n '/^  template:/,$p'; }
two='guard.detectors=[{"name":"coraza-crs","endpoint":"cigua-coraza:50061"},{"name":"extra","endpoint":"extra:50051","identity":"spiffe://cluster.local/ns/x/sa/extra"}]'
check "a changed detector list rolls the guard" '[ -n "$(tmpl --set-json "$two")" ] && [ "$(tmpl)" != "$(tmpl --set-json "$two")" ]'
check "an extractor that is switched on rolls it" '[ "$(tmpl)" != "$(tmpl --set extractors.doc-extractor.enabled=true)" ]'
check "an unchanged plugins file does not" '[ "$(tmpl)" = "$(tmpl --set worker.replicas=2 --set extractors.doc-extractor.port=1234)" ]'
[ $fail -eq 0 ] || { echo "==> chart plugin mTLS: FAIL"; exit 1; }
echo "==> chart plugin mTLS: PASS"
