#!/usr/bin/env bash
# Shared guard state (ADR-0027) on kind: two cigua-guard replicas with
# --state=kubernetes must behave as one guard.
#   1. an approval requested through pod A is decided through pod B;
#   2. the approved call is allowed exactly once across both pods;
#   3. a quarantine created through pod A blocks the agent at pod B in < 5 s;
#   4. a runtime grant with maxCalls 2 allows exactly 2 calls across both pods.
# Needs: docker, kind, helm, kubectl. Creates the kind cluster if missing and
# leaves it; it is reached through a kubeconfig in a temp dir, and the current
# kubectl context is not touched.
# The chart's operator ClusterRole is cluster-wide, so a cluster holds one
# release of it: the one phase8-helm.sh left is uninstalled first, and this
# run's own release and namespace go when it passes (they stay after a failure).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
. "$ROOT/hack/lib/chart.sh"
CLUSTER=${CLUSTER:-cigua-e2e}
CTX=kind-$CLUSTER
NS=cigua-state-e2e
PFS=()
WORK=$(mktemp -d)
cleanup() { for p in ${PFS[@]+"${PFS[@]}"}; do kill "$p" 2>/dev/null || true; done; kind_kept; rm -rf "$WORK"; }
trap cleanup EXIT
k() { kubectl --context "$CTX" "$@"; }

log "kind cluster $CLUSTER"
kind_reuse

log "build and load the cigua image"
docker build -q --target cigua -t "${IMG}cigua:dev" . >/dev/null
kind load docker-image "${IMG}cigua:dev" --name "$CLUSTER" >/dev/null

# phase8's release, told by the images no published install runs.
left=$(helm --kube-context "$CTX" get values cigua -n cigua-system -o json 2>/dev/null || true)
if [[ $left == *'"pullPolicy":"Never"'* && $left == *'"tag":"dev"'* ]]; then
  log "uninstall the release phase8-helm.sh left in cigua-system"
  helm --kube-context "$CTX" uninstall cigua -n cigua-system --wait >/dev/null
fi

log "install: operator + 2 guards with shared state (no detectors needed)"
k create namespace "$NS" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n "$NS" create secret generic guard-keys --from-literal=keys="app=app-token@spiffe://acme.dev/*" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n "$NS" create secret generic guard-approvers --from-literal=keys="oncall=approver-token" --dry-run=client -o yaml | k apply -f - >/dev/null
helm --kube-context "$CTX" upgrade --install cigua deploy/helm/cigua -n "$NS" --wait --timeout 5m \
  --set image.repository="${IMG_REPO}cigua" --set image.tag=dev --set image.pullPolicy=Never \
  --set worker.enabled=false --set coraza.enabled=false --set guard.detectors=null --set plugins.tls=false \
  --set guard.replicas=2 --set guard.state=kubernetes \
  --set guard.apiKeysSecret=guard-keys --set guard.approverKeysSecret=guard-approvers >/dev/null
cat <<'YAML' | k -n "$NS" apply -f - >/dev/null
apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: billing-agents}
spec:
  agents: ["spiffe://acme.dev/ns/support/*"]
  allow: [{server: "*", tool: "lookup_*"}]
  requireApproval: [{server: "*", tool: "refund"}]
  defaultAction: block
---
apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: deploy-agents}
spec:
  agents: ["spiffe://acme.dev/ns/deploy/*"]
  allow: [{server: "*", tool: "deploy"}]
  requireGrant: true
  defaultAction: block
YAML
k -n "$NS" rollout status deploy/cigua-guard --timeout=180s >/dev/null
# Start from clean state so re-runs are independent.
k -n "$NS" delete toolapprovals,agentgrants,grantusages,agentquarantines --all >/dev/null 2>&1 || true
PODS=($(k -n "$NS" get pods -l app.kubernetes.io/name=cigua-guard -o jsonpath='{.items[*].metadata.name}'))
[ ${#PODS[@]} -eq 2 ] || { echo "expected 2 guard pods, got ${#PODS[@]}"; exit 1; }
k -n "$NS" port-forward "pod/${PODS[0]}" 18181:8080 >/dev/null 2>&1 & PFS+=($!)
k -n "$NS" port-forward "pod/${PODS[1]}" 18182:8080 >/dev/null 2>&1 & PFS+=($!)
A=http://127.0.0.1:18181 B=http://127.0.0.1:18182
for u in $A $B; do for _ in $(seq 30); do curl -s -o /dev/null "$u/healthz" && break; sleep 1; done; done

AGENT=spiffe://acme.dev/ns/support/sa/bot
mcp() { # $1 guard, $2 tool, $3 args json, $4 agent (default $AGENT)
  python3 - "$2" "$3" "${4:-$AGENT}" <<'PY' | curl -s -H "Authorization: Bearer app-token" -d @- "$1/v1/scan/message"
import json,sys
print(json.dumps({"path":"/mcp","direction":"request","agent":sys.argv[3],"peer":"billing",
  "body":json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":sys.argv[1],"arguments":json.loads(sys.argv[2])}})}))
PY
}
action() { python3 -c 'import json,sys; print(json.load(sys.stdin)["action"])'; }
# Wait until the operator-rendered AgentPolicy is live in both pods.
for _ in $(seq 60); do
  a=$(mcp $A refund '{"order":"warmup"}' | action); b=$(mcp $B refund '{"order":"warmup"}' | action)
  [ "$a" = require_approval ] && [ "$b" = require_approval ] && break; sleep 2
done

log "1-2. approval: requested on A, decided on B, used once across A and B"
ARGS='{"order":"A-10377","amount_usd":1250}'
out=$(mcp $A refund "$ARGS"); check "held on pod A" "echo '$out' | grep -q require_approval"
pending=$(curl -s -H "Authorization: Bearer approver-token" "$B/v1/approvals?status=pending")
ID=$(python3 -c 'import json,sys; a=[x for x in json.load(sys.stdin)["approvals"] if x["arguments"].get("order")=="A-10377"]; print(a[0]["id"] if a else "")' <<<"$pending")
check "pod B sees the approval requested on pod A" "[ -n '$ID' ]"
check "stored as a ToolApproval resource" "k -n $NS get toolapprovals $ID >/dev/null 2>&1"
check "approved through pod B" "curl -s -H 'Authorization: Bearer approver-token' -d '{\"reason\":\"verified\"}' $B/v1/approvals/$ID/approve | grep -q approved"
r1=$(mcp $A refund "$ARGS" | action); r2=$(mcp $B refund "$ARGS" | action)
check "the approved call is allowed once (A: $r1, B: $r2)" "[ \"\$(printf '%s\n%s\n' $r1 $r2 | grep -c allow)\" = 1 ]"

log "3. quarantine on A blocks the agent at B within 5 s"
check "quarantined through pod A" "curl -s -H 'Authorization: Bearer approver-token' -d '{\"agent\":\"$AGENT\",\"reason\":\"e2e\"}' $A/v1/quarantine | grep -q $AGENT"
t0=$(date +%s); blocked=no
for _ in $(seq 25); do [ "$(mcp $B lookup_order '{"order":"1"}' | action)" = block ] && { blocked=yes; break; }; sleep 0.2; done
dt=$(( $(date +%s) - t0 ))
check "pod B blocks the agent (after ${dt}s)" "[ $blocked = yes ] && [ $dt -le 5 ]"
ENC=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$AGENT")
check "lifted through pod B" "curl -s -o /dev/null -w '%{http_code}' -X DELETE -H 'Authorization: Bearer approver-token' '$B/v1/quarantine?agent=$ENC' | grep -q 200"
unblocked=no
for _ in $(seq 25); do [ "$(mcp $A lookup_order '{"order":"1"}' | action)" = allow ] && { unblocked=yes; break; }; sleep 0.2; done
check "pod A serves the agent again after the lift on pod B" "[ $unblocked = yes ]"

log "4. runtime grant maxCalls 2 holds across A and B"
CI=spiffe://acme.dev/ns/deploy/sa/ci
check "deploy without a grant is blocked" "[ \"\$(mcp $B deploy '{\"env\":\"prod\"}' $CI | action)\" = block ]"
check "grant created through pod A" "curl -s -H 'Authorization: Bearer approver-token' -d '{\"agent\":\"$CI\",\"tools\":[\"*/deploy\"],\"ttl\":\"10m\",\"max_calls\":2}' $A/v1/grants | grep -q '\"id\"'"
allowed=0
for g in $A $B $A $B; do [ "$(mcp $g deploy '{"env":"prod"}' $CI | action)" = allow ] && allowed=$((allowed+1)); done
check "maxCalls 2 holds across both pods (allowed $allowed of 4)" "[ $allowed -eq 2 ]"
check "GrantUsage counter recorded" "k -n $NS get grantusages -o jsonpath='{.items[*].spec.calls}' | grep -q ."

[ $fail -eq 0 ] || exit 1
helm --kube-context "$CTX" uninstall cigua -n "$NS" --wait >/dev/null
k delete namespace "$NS" --wait=false >/dev/null
log "Shared guard state across replicas: PASS"
