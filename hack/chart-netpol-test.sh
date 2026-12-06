#!/usr/bin/env bash
# The guard's NetworkPolicy (B188, T9): ext_proc only from the gateway's
# proxies, the Scan API narrowed when scanAPIFrom is set, and no render with
# an empty extprocFrom. Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
C=deploy/helm/cigua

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

fail=0
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }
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
[ $fail -eq 0 ] || { echo "==> chart guard NetworkPolicy: FAIL"; exit 1; }
echo "==> chart guard NetworkPolicy: PASS"
