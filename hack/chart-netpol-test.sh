#!/usr/bin/env bash
# The guard's NetworkPolicy (T9): ext_proc only from the gateway's
# proxies, the Scan API narrowed when scanAPIFrom is set, and no render with
# an empty extprocFrom, and the Istio ambient allowances (HBONE 15008
# and the kubelet's probe address, off by default). Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

# rule PORT [helm args]: the ingress rule that names PORT in the policy named
# $POLICY (default cigua-guard); "open" when that rule has no from:, "none"
# when no rule names it, "no policy" when the chart renders no such policy.
rule() {
  local port=$1
  shift
  helm template t "$C" -s templates/policies.yaml "$@" | python3 -I -c '
import sys
port = sys.argv[1]
docs = [d for d in sys.stdin.read().split("\n---\n") if "kind: NetworkPolicy" in d and ("\n  name: %s\n" % sys.argv[2]) in d]
if not docs:
    print("no policy"); sys.exit()
rules, cur = [], None
for line in docs[0].split("\n  ingress:\n", 1)[1].splitlines():
    if line.startswith("    - "):
        cur = [line]; rules.append(cur)
    elif cur is not None and line.startswith("      "):
        cur.append(line)
    else:
        cur = None
hits = ["\n".join(r) for r in rules if "port: %s," % port in "\n".join(r)]
print(" | ".join("open" if "from:" not in h else h for h in hits) or "none")' "$port" "${POLICY:-cigua-guard}"
}

gw='guard.networkPolicy.extprocFrom=[{"podSelector":{"matchLabels":{"app":"my-envoy"}}}]'
apps='guard.networkPolicy.scanAPIFrom=[{"namespaceSelector":{"matchLabels":{"team":"apps"}}}]'

r=$(rule 9002)
check "ext_proc only from envoy-gateway-system by default" '[[ $r == *envoy-gateway-system* && $r != *open* ]]'
r=$(rule 9002 --set-json "$gw")
check "extprocFrom replaces the default" '[[ $r == *my-envoy* && $r != *envoy-gateway-system* && $r != *open* ]]'
check "Scan API open to the cluster by default (keys decide)" '[ "$(rule 8080)" = open ]'
r=$(rule 8080 --set-json "$apps")
check "scanAPIFrom narrows the Scan API and keeps the console" '[[ $r == *cigua-console*team* && $r != *open* ]]'

# Metrics (9090) show whether policy runs unsigned, why reloads are refused
# and which detector fails: only the scraper may read them.
mon='guard.networkPolicy.metricsFrom=[{"podSelector":{"matchLabels":{"app":"prom"}}}]'
bk=(--set broker.enabled=true)
r=$(rule 9090)
check "metrics only from the monitoring namespace by default" '[[ $r == *"kubernetes.io/metadata.name: monitoring"* && $r != *open* ]]'
check "the Scan API stays open beside the limited metrics" '[ "$(rule 8080)" = open ]'
r=$(rule 9090 --set-json "$mon")
check "metricsFrom replaces the default peers" '[[ $r == *"app: prom"* && $r != *monitoring* && $r != *open* ]]'
check "metricsFromAnySource restores the open rule" '[ "$(rule 9090 --set guard.networkPolicy.metricsFromAnySource=true)" = open ]'
check "metricsFromAnySource wins over metricsFrom" '[ "$(rule 9090 --set guard.networkPolicy.metricsFromAnySource=true --set-json "$mon")" = open ]'
check "an empty metricsFrom is refused, not read as any source" \
  'refused "metricsFrom is empty" --set-json "guard.networkPolicy.metricsFrom=[]"'
check "a quoted opt-out is refused, not read as true" \
  'refused "metricsFromAnySource must be true or false" --set-string guard.networkPolicy.metricsFromAnySource=false'
check "a metricsFrom that is not a list is refused" \
  'refused "metricsFrom must be a list" --set-json "guard.networkPolicy.metricsFrom={\"namespaceSelector\":{}}"'
check "an empty metricsFrom is refused for the broker too" \
  'refused "metricsFrom is empty" "${bk[@]}" --set guard.enabled=false --set-json "guard.networkPolicy.metricsFrom=[]"'
check "an empty metricsFrom is fine with networkPolicies off" \
  '! refused "metricsFrom is empty" --set networkPolicies.enabled=false --set-json "guard.networkPolicy.metricsFrom=[]"'
check "no metrics rule with networkPolicies.enabled=false" '[ "$(rule 9090 --set networkPolicies.enabled=false)" = "no policy" ]'
check "broker metrics only from the monitoring namespace by default" '[[ $(POLICY=cigua-broker rule 9090 "${bk[@]}") == *"kubernetes.io/metadata.name: monitoring"* ]]'
check "broker metrics follow metricsFrom" '[[ $(POLICY=cigua-broker rule 9090 "${bk[@]}" --set-json "$mon") == *"app: prom"* ]]'
check "broker metrics open with metricsFromAnySource" '[ "$(POLICY=cigua-broker rule 9090 "${bk[@]}" --set guard.networkPolicy.metricsFromAnySource=true)" = open ]'
check "broker mTLS port still only from the guard" '[[ $(POLICY=cigua-broker rule 8443 "${bk[@]}") == *cigua-guard* ]]'
check "no policy with networkPolicies.enabled=false" '[ "$(rule 9002 --set networkPolicies.enabled=false)" = "no policy" ]'
check "empty extprocFrom refused with an instruction" \
  '! out=$(helm template t "$C" --set-json "guard.networkPolicy.extprocFrom=[]" 2>&1) && [[ $out == *"extprocFrom is empty"* ]]'

# Istio ambient. ztunnel carries pod-to-pod traffic as HBONE on 15008
# and sends kubelet probes from 169.254.7.127; off, no policy names either.
all=(--set store.enabled=true --set broker.enabled=true --set worker.enabled=true --set worker.scannerJobs.enabled=true
  --set worker.scanners[0].name=trivy --set worker.scanners[0].image=reg/trivy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  --set console.enabled=true --set console.identityHeader=x-user --set bench.enabled=true)
off=$(helm template t "$C" "${all[@]}")
check "ambient is off by default: no HBONE port, no probe address" '[[ $off != *15008* && $off != *169.254.7.127* ]]'
# Without scanAPIFrom, or with metricsFromAnySource, the guard would admit
# HBONE from any meshed pod, ext_proc included: the chart refuses that unless
# the override says so.
amb=(--set networkPolicies.ambient=true)
open=networkPolicies.ambientOpensGuardToAnyMeshPod
check "ambient without scanAPIFrom is refused, naming the exposure and the fix" \
  'refused "any meshed pod reaches ext_proc (9002)" "${amb[@]}" && refused "set guard.networkPolicy.scanAPIFrom" "${amb[@]}" && refused "$open=true" "${amb[@]}"'
check "ambient with scanAPIFrom and metricsFromAnySource is refused too" \
  'refused "any meshed pod reaches ext_proc (9002)" "${amb[@]}" --set-json "$apps" --set guard.networkPolicy.metricsFromAnySource=true'
check "ambient with scanAPIFrom renders" '! refused "ext_proc (9002)" "${amb[@]}" --set-json "$apps" && [ -n "$(doc NetworkPolicy cigua-guard "${amb[@]}" --set-json "$apps")" ]'
check "ambient renders with the override" '[ -n "$(doc NetworkPolicy cigua-guard "${amb[@]}" --set $open=true)" ]'
check "the override is a boolean, not a string" 'refused "must be true or false" "${amb[@]}" --set-string $open=true'
check "no refusal without ambient, without the guard or without policies" \
  '[ -n "$(doc NetworkPolicy cigua-guard)" ] && ! refused "ext_proc (9002)" "${amb[@]}" --set guard.enabled=false && ! refused "ext_proc (9002)" "${amb[@]}" --set networkPolicies.enabled=false'
on=("${amb[@]}" --set $open=true)
probe='- from: [{ipBlock: {cidr: 169.254.7.127/32}}]'
anyhbone='    - ports: [{port: 15008, protocol: TCP}]'
# The guard has a port open to any peer (the Scan API) unless scanAPIFrom is
# set, so HBONE comes from any peer; the others admit HBONE only from the
# peers of their own rules, so that a meshed pod cannot reach the console
# (which trusts the gateway's identity header), a plugin or the store
# (audit). The broker's own peers are the guard and the metrics scraper,
# unless metricsFromAnySource opens 9090. The guard's checks read its
# ingress only: its egress has a 15008 rule of the same text.
d=$(doc NetworkPolicy cigua-guard "${all[@]}" "${on[@]}")
d=${d#*$'\n'  ingress:}
check "ambient: cigua-guard admits HBONE and the kubelet probe address" '[[ $d == *"$anyhbone"* && $d == *"$probe"* ]]'
# With scanAPIFrom no guard port is open to any peer, so HBONE (which
# reaches every port, metrics included) comes only from the guard's peers.
d=$(doc NetworkPolicy cigua-guard "${all[@]}" "${on[@]}" --set-json "$apps")
d=${d#*$'\n'  ingress:}
check "ambient: with scanAPIFrom the guard admits HBONE from its own peers only" \
  '[[ $d == *"      ports: [{port: 15008, protocol: TCP}]"* && $d != *"$anyhbone"* && $d == *"$probe"* && $(grep -c "name: monitoring" <<<"$d") == 2 && $(grep -c "name: envoy-gateway-system" <<<"$d") == 2 ]]'
d=$(doc NetworkPolicy cigua-guard "${all[@]}" "${on[@]}" --set-json "$apps" --set guard.networkPolicy.metricsFromAnySource=true)
d=${d#*$'\n'  ingress:}
check "ambient: with scanAPIFrom and metricsFromAnySource the guard admits HBONE from any peer" '[[ $d == *"$anyhbone"* ]]'
d=$(doc NetworkPolicy cigua-broker "${all[@]}" "${on[@]}")
check "ambient: cigua-broker admits HBONE from the guard and the scraper only, and the probe address" \
  '[[ $d == *"      ports: [{port: 15008, protocol: TCP}]"* && $d != *"$anyhbone"* && $d == *"$probe"* && $(grep -c "name: monitoring" <<<"$d") == 2 ]]'
d=$(doc NetworkPolicy cigua-broker "${all[@]}" "${on[@]}" --set guard.networkPolicy.metricsFromAnySource=true)
check "ambient: cigua-broker admits HBONE from any peer with metricsFromAnySource" '[[ $d == *"$anyhbone"* && $d == *"$probe"* ]]'
for np in cigua-plugins cigua-store cigua-worker cigua-console; do
  d=$(doc NetworkPolicy "$np" "${all[@]}" "${on[@]}")
  check "ambient: $np admits HBONE from its own peers only, and the probe address" '[[ $d == *"      ports: [{port: 15008, protocol: TCP}]"* && $d != *"$anyhbone"* && $d == *"$probe"* ]]'
done
d=$(doc NetworkPolicy cigua-console "${all[@]}" "${on[@]}" --set-json 'console.allowFrom=[{"podSelector":{"matchLabels":{"app":"my-gw"}}}]')
check "ambient: the console's HBONE rule names console.allowFrom" '[[ $d == *"app: my-gw"* && $(grep -c "app: my-gw" <<<"$d") == 2 ]]'
d=$(doc NetworkPolicy cigua-guard "${on[@]}")
eg=${d#*$'\n'  egress:}
eg=${eg%%$'\n'  ingress:*}
check "ambient: the guard may send HBONE" '[[ $eg == *"port: 15008"* ]]'
check "no ambient egress rule by default" '[[ $(doc NetworkPolicy cigua-guard) != *15008* ]]'
check "ambient: the rest of the guard policy is kept" '[[ $d == *"port: 9002"* && $d == *"port: 9090"* && $d == *"port: 53,"* ]]'
check "ambient: scanner pods stay closed (no ingress, no egress)" \
  '[[ $(doc NetworkPolicy cigua-scanners "${all[@]}" "${on[@]}") != *15008* ]]'
check "ambient: the probe address is one host, not a range" '[[ $(helm template t "$C" "${all[@]}" "${on[@]}" | grep -o "169\.254[0-9./]*" | sort -u) == "169.254.7.127/32" ]]'
check "ambient=false renders as the default" '[[ $(helm template t "$C" "${all[@]}" --set networkPolicies.ambient=false) == "$off" ]]'
check "ambient adds nothing with networkPolicies off" '[[ $(helm template t "$C" "${all[@]}" "${on[@]}" --set networkPolicies.enabled=false) != *15008* ]]'
[ $fail -eq 0 ] || { echo "==> chart guard NetworkPolicy: FAIL"; exit 1; }
echo "==> chart guard NetworkPolicy: PASS"
