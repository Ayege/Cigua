#!/usr/bin/env bash
# The guard's flow store (ADR-0041): memory by default with no flags, the
# jetstream flags, mounts and NATS egress when chosen, refusals without a
# URL or an HMAC key Secret, the multi-replica warning only for memory, and
# the plan registry's TTL and bounds. Needs helm.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
notes_chart "$tmp"

js=(--set guard.flowStore.backend=jetstream --set guard.flowStore.url=nats://nats.nats.svc:4222 --set guard.flowStore.hmacKeySecret=flow-keys)

def=$(helm template t "$C")
check "memory by default: no flow-store flag" '[[ $def != *"-flow-store"* ]]'
check "memory by default: no NATS egress" '[[ $def != *"port: 4222"* ]]'
out=$(helm template t "$C" "${js[@]}" --set guard.flowStore.credentialsSecret=nats-creds)
check "jetstream flags" '[[ $out == *"-flow-store=jetstream"* && $out == *"-flow-store-url=nats://nats.nats.svc:4222"* && $out == *"-flow-store-replicas=3"* && $out == *"-flow-store-keys=/var/run/cigua/flow-keys"* ]]'
check "HMAC key and credentials Secrets mounted" '[[ $out == *"secretName: flow-keys"* && $out == *"secretName: nats-creds"* && $out == *"-flow-store-creds=/var/run/cigua/flow-store"* ]]'
check "NATS egress on 4222" '[[ $out == *"port: 4222"* ]]'
check "no credentials flag without credentialsSecret" '[[ $(helm template t "$C" "${js[@]}") != *"-flow-store-creds"* ]]'
check "jetstream without url refused" \
  '! o=$(helm template t "$C" --set guard.flowStore.backend=jetstream --set guard.flowStore.hmacKeySecret=k 2>&1) && [[ $o == *"needs guard.flowStore.url"* ]]'
check "jetstream without hmacKeySecret refused" \
  '! o=$(helm template t "$C" --set guard.flowStore.backend=jetstream --set guard.flowStore.url=nats://n:4222 2>&1) && [[ $o == *"hmacKeySecret"* ]]'
check "unknown backend refused" '! o=$(helm template t "$C" --set guard.flowStore.backend=redis 2>&1) && [[ $o == *"use memory or jetstream"* ]]'
check "two replicas on memory warn" '[[ $(notes) == *"guard.flowRouting is not"* ]]'
check "two replicas on jetstream do not warn" '[[ $(notes "${js[@]}") != *"guard.flowRouting is not"* ]]'
check "plan defaults" '[[ $def == *"-plan-ttl=8h"* && $def == *"-plan-max=10000"* && $def == *"-plan-max-per-agent=1000"* ]]'
plans=$(helm template t "$C" --set guard.plans.ttl=2h --set guard.plans.max=50000 --set guard.plans.maxPerAgent=20)
check "plan values" '[[ $plans == *"-plan-ttl=2h"* && $plans == *"-plan-max=50000"* && $plans == *"-plan-max-per-agent=20"* ]]'
check "reasoning defaults" '[[ $def == *"-reasoning-max-items=200000"* && $def == *"-reasoning-max-per-agent=20000"* && $def == *"-reasoning-ttl=24h"* ]]'
rs=$(helm template t "$C" --set guard.reasoning.maxItems=500000 --set guard.reasoning.maxPerAgent=80000 --set guard.reasoning.ttl=48h)
check "reasoning values" '[[ $rs == *"-reasoning-max-items=500000"* && $rs == *"-reasoning-max-per-agent=80000"* && $rs == *"-reasoning-ttl=48h"* ]]'
check "reasoning bounds reach every replica with jetstream" '[[ $(helm template t "$C" "${js[@]}" --set guard.reasoning.maxPerAgent=80000) == *"-reasoning-max-per-agent=80000"* ]]'
for v in maxItems maxPerAgent; do
  for n in -1 0; do
    check "reasoning $v=$n refused" '! o=$(helm template t "$C" --set guard.reasoning.'$v'='$n' 2>&1) && [[ $o == *"guard.reasoning.maxItems and guard.reasoning.maxPerAgent must be positive"* ]]'
  done
done
# A guard whose NATS cluster has only just formed asks it for the buckets for
# up to 60 s before it listens; liveness must not kill it meanwhile.
check "the guard has 90 s to start" '[[ $def == *"startupProbe: {httpGet: {path: /healthz, port: http}, periodSeconds: 2, failureThreshold: 45}"* ]]'
[ $fail -eq 0 ] || { echo "==> chart flow store: FAIL"; exit 1; }
echo "==> chart flow store: PASS"
