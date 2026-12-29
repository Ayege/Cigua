#!/usr/bin/env bash
# The guard's flow store (ADR-0041): memory for one replica with no flags; for
# more, jetstream when chosen or when a NATS address is given, and a refusal
# otherwise unless per-replica state is accepted; the jetstream flags, mounts
# and NATS egress; refusals without a URL or an HMAC key Secret; the install
# note on an accepted split; and the plan registry's TTL and bounds. Needs helm.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh
unset -f helm # this script tests what the chart does with nothing chosen
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
notes_chart "$tmp"

nats=(--set guard.flowStore.url=nats://nats.nats.svc:4222 --set guard.flowStore.hmacKeySecret=flow-keys)
js=(--set guard.flowStore.backend=jetstream "${nats[@]}")
one=(--set guard.replicas=1)

def=$(helm template t "$C" "${one[@]}")
check "one replica: no flow-store flag" '[[ $def != *"-flow-store"* ]]'
check "one replica: no NATS egress" '[[ $def != *"port: 4222"* ]]'
o=$(helm template t "$C" "${one[@]}" "${nats[@]}")
check "one replica with a NATS address keeps the memory store" '[[ $o != *"-flow-store"* && $o != *"port: 4222"* ]]'

# Several replicas never run on per-replica state by default: what one marks
# or taints, another does not see.
why="guard.flowStore.url and guard.flowStore.hmacKeySecret"
split="guard.flowRouting=accept-split"
check "several replicas with no flow store are refused" 'refused "$why"'
check "...and the message names the override" 'refused "$split"'
check "explicit memory with several replicas is refused" 'refused "$why" --set guard.flowStore.backend=memory'
check "autoscaling with no flow store is refused" 'refused "$why" "${one[@]}" --set guard.autoscaling.enabled=true'
auto=$(helm template t "$C" "${nats[@]}")
check "several replicas with a NATS address use jetstream" '[[ $auto == *"-flow-store=jetstream"* && $auto == *"-flow-store-url=nats://nats.nats.svc:4222"* && $auto == *"secretName: flow-keys"* && $auto == *"port: 4222"* ]]'
check "autoscaling with a NATS address uses jetstream" '[[ $(helm template t "$C" "${one[@]}" --set guard.autoscaling.enabled=true "${nats[@]}") == *"-flow-store=jetstream"* ]]'
check "a NATS address without an HMAC key Secret is refused" 'refused "hmacKeySecret" --set guard.flowStore.url=nats://n:4222'
for v in accept-split session-affine; do
  o=$(helm template t "$C" --set guard.flowRouting=$v)
  check "several replicas with flowRouting=$v render on memory" '[[ $o == *"kind: Deployment"* && $o != *"-flow-store"* ]]'
done
check "autoscaling with accept-split renders" 'helm template t "$C" --set guard.autoscaling.enabled=true --set $split >/dev/null'
check "a misspelled flowRouting is refused" 'refused "session-affine or accept-split" --set guard.flowRouting=accept_split'
check "no guard: nothing to choose" 'helm template t "$C" --set guard.enabled=false >/dev/null'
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
warn="per replica"
check "an accepted split is noted at install" '[[ $(notes --set guard.flowRouting=accept-split) == *"$warn"* ]]'
check "session-affine is not noted" '[[ $(notes --set guard.flowRouting=session-affine) != *"$warn"* ]]'
check "one replica is not noted" '[[ $(notes "${one[@]}" --set guard.flowRouting=accept-split) != *"$warn"* ]]'
check "two replicas on jetstream are not noted" '[[ $(notes "${js[@]}" --set guard.flowRouting=accept-split) != *"$warn"* && $(notes "${nats[@]}" --set guard.flowRouting=accept-split) != *"$warn"* ]]'
check "plan defaults" '[[ $def == *"-plan-ttl=8h"* && $def == *"-plan-max=10000"* && $def == *"-plan-max-per-agent=1000"* ]]'
plans=$(helm template t "$C" "${one[@]}" --set guard.plans.ttl=2h --set guard.plans.max=50000 --set guard.plans.maxPerAgent=20)
check "plan values" '[[ $plans == *"-plan-ttl=2h"* && $plans == *"-plan-max=50000"* && $plans == *"-plan-max-per-agent=20"* ]]'
check "reasoning defaults" '[[ $def == *"-reasoning-max-items=200000"* && $def == *"-reasoning-max-per-agent=20000"* && $def == *"-reasoning-ttl=24h"* ]]'
rs=$(helm template t "$C" "${one[@]}" --set guard.reasoning.maxItems=500000 --set guard.reasoning.maxPerAgent=80000 --set guard.reasoning.ttl=48h)
check "reasoning values" '[[ $rs == *"-reasoning-max-items=500000"* && $rs == *"-reasoning-max-per-agent=80000"* && $rs == *"-reasoning-ttl=48h"* ]]'
check "reasoning bounds reach every replica with jetstream" '[[ $(helm template t "$C" "${js[@]}" --set guard.reasoning.maxPerAgent=80000) == *"-reasoning-max-per-agent=80000"* ]]'
for v in maxItems maxPerAgent; do
  for n in -1 0; do
    check "reasoning $v=$n refused" '! o=$(helm template t "$C" "${one[@]}" --set guard.reasoning.'$v'='$n' 2>&1) && [[ $o == *"guard.reasoning.maxItems and guard.reasoning.maxPerAgent must be positive"* ]]'
  done
done
# A guard whose NATS cluster has only just formed asks it for the buckets for
# up to 60 s before it listens; liveness must not kill it meanwhile.
check "the guard has 90 s to start" '[[ $def == *"startupProbe: {httpGet: {path: /healthz, port: http}, periodSeconds: 2, failureThreshold: 45}"* ]]'
[ $fail -eq 0 ] || { echo "==> chart flow store: FAIL"; exit 1; }
echo "==> chart flow store: PASS"
