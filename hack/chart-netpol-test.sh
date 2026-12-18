#!/usr/bin/env bash
# The guard's NetworkPolicy (B188, T9): ext_proc only from the gateway's
# proxies, the Scan API narrowed when scanAPIFrom is set, and no render with
# an empty extprocFrom, and the Istio ambient allowances (B428: HBONE 15008
# and the kubelet's probe address, off by default). Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

# rule PORT [helm args]: the guard ingress rule that names PORT; "open" when
# that rule has no from:, "none" when no rule names it, "no policy" when the
# chart renders no cigua-guard NetworkPolicy.
rule() {
  local port=$1
  shift
  helm template t "$C" -s templates/policies.yaml "$@" | python3 -I -c '
import sys
port = sys.argv[1]
docs = [d for d in sys.stdin.read().split("\n---\n") if "kind: NetworkPolicy" in d and "\n  name: cigua-guard\n" in d]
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
print(" | ".join("open" if "from:" not in h else h for h in hits) or "none")' "$port"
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
check "metrics open for scraping" '[ "$(rule 9090)" = open ]'
check "no policy with networkPolicies.enabled=false" '[ "$(rule 9002 --set networkPolicies.enabled=false)" = "no policy" ]'
check "empty extprocFrom refused with an instruction" \
  '! out=$(helm template t "$C" --set-json "guard.networkPolicy.extprocFrom=[]" 2>&1) && [[ $out == *"extprocFrom is empty"* ]]'

# B428: Istio ambient. ztunnel carries pod-to-pod traffic as HBONE on 15008
# and sends kubelet probes from 169.254.7.127; off, no policy names either.
all=(--set store.enabled=true --set broker.enabled=true --set worker.enabled=true --set worker.scannerJobs.enabled=true
  --set worker.scanners[0].name=trivy --set worker.scanners[0].image=reg/trivy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  --set console.enabled=true --set console.identityHeader=x-user --set bench.enabled=true)
off=$(helm template t "$C" "${all[@]}")
check "ambient is off by default: no HBONE port, no probe address" '[[ $off != *15008* && $off != *169.254.7.127* ]]'
on=(--set networkPolicies.ambient=true)
probe='- from: [{ipBlock: {cidr: 169.254.7.127/32}}]'
anyhbone='    - ports: [{port: 15008, protocol: TCP}]'
# The guard and the broker have ports open to any peer (Scan API, metrics),
# so HBONE comes from any peer; the others admit HBONE only from the peers of
# their own rules, so that a meshed pod cannot reach the console (which
# trusts the gateway's identity header), a plugin or the store (audit).
for np in cigua-guard cigua-broker; do
  d=$(doc NetworkPolicy "$np" "${all[@]}" "${on[@]}")
  check "ambient: $np admits HBONE and the kubelet probe address" '[[ $d == *"$anyhbone"* && $d == *"$probe"* ]]'
done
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
