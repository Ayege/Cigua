#!/usr/bin/env bash
# The operator on a cluster without Kyverno and Argo Workflows, which are both
# optional for it: it must not stop when their CRDs are missing, and it must
# pick them up when they arrive.
#   - the operator stays up past WAIT_UP seconds (default 150: longer than the
#     two minutes after which a manager with an unserved watch stops);
#   - a ScanPolicy says KyvernoNotInstalled and a RedTeamCampaign
#     ArgoNotInstalled;
#   - once Kyverno is installed the ScanPolicy becomes Ready (KyvernoReady),
#     and its generated policy comes back when it is deleted or edited;
#   - once Argo's CRDs are applied the campaign's CronWorkflow is created, and
#     comes back when it is deleted, at the campaign's next resync (5 minutes);
#   - all of it without a restart of the operator.
# Needs: docker, kind, kubectl, helm, curl, openssl, python3. The cluster gets
# its own kubeconfig in a temp dir and is deleted at the end (KEEP_CLUSTER=1
# keeps it); the current kubectl context is not touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/chart.sh"
CLUSTER=${CLUSTER:-cigua-optional}
KIND_NODE_IMAGE=${KIND_NODE_IMAGE:-}
KYVERNO_CHART_VERSION=${KYVERNO_CHART_VERSION:-3.10.0}
ARGO_VERSION=${ARGO_VERSION:-v4.1.7}
WAIT_UP=${WAIT_UP:-150}
# How long to wait for one change of state; the operator retries a missing
# kind once a minute.
STATE_TIMEOUT=${STATE_TIMEOUT:-300}
NS=cigua-system
WORK=$(mktemp -d)
cleanup() {
  [ -n "${KEEP_CLUSTER:-}" ] && { echo "kept $CLUSTER: KUBECONFIG=$WORK/kubeconfig"; return; }
  if [ -f "$WORK/kubeconfig" ]; then kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
k() { kubectl -n "$NS" "$@"; }
# until_is WANT COMMAND...: waits until COMMAND prints WANT.
until_is() {
  local want=$1 got="" end=$((SECONDS + STATE_TIMEOUT))
  shift
  while [ $SECONDS -lt $end ]; do
    got=$("$@" 2>/dev/null || true)
    [ "$got" = "$want" ] && return 0
    sleep 2
  done
  echo "       want $want, got ${got:-nothing} after ${STATE_TIMEOUT}s"
  return 1
}
reason() { k get "$1" "$2" -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}'; }
uid() { k get "$1" "$2" -o jsonpath='{.metadata.uid}'; }
restarts() { k get pods -l app.kubernetes.io/name=cigua-operator -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{end}'; }
# comes_back KIND NAME [SECONDS]: deletes the object and waits for another with
# its name.
comes_back() {
  local old now="" end=$((SECONDS + ${3:-$STATE_TIMEOUT}))
  old=$(uid "$1" "$2") && k delete "$1" "$2" --wait=false >/dev/null || return 1
  while [ $SECONDS -lt $end ]; do
    now=$(uid "$1" "$2" 2>/dev/null || true)
    [ -n "$now" ] && [ "$now" != "$old" ] && return 0
    sleep 1
  done
  return 1
}

log "kind cluster $CLUSTER, the chart's operator only"
export KUBECONFIG="$WORK/kubeconfig"
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait 180s >/dev/null
kubectl version -o json | python3 -c 'import json,sys; print("  Kubernetes", json.load(sys.stdin)["serverVersion"]["gitVersion"])'
docker build -q --target cigua -t cigua:dev . >/dev/null
kind load docker-image cigua:dev --name "$CLUSTER" >/dev/null
# shellcheck disable=SC2046 # one word per flag
helm install cigua "$C" -n $NS --create-namespace --wait --timeout 10m $(chart_values dev) \
  --set guard.enabled=false --set worker.enabled=false --set coraza.enabled=false >/dev/null
check "no Kyverno and no Argo in the cluster" '! kubectl get crd -o name | grep -q "kyverno.io\|argoproj.io"'

openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl ec -pubout -out "$WORK/pub" 2>/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: cigua.dev/v1beta1
kind: ScanPolicy
metadata: {name: modelcars}
spec:
  imageReferences: ["registry.example/models/*"]
  requireSignature: true
  publicKeys:
    - |
$(sed 's/^/      /' "$WORK/pub")
  namespaces: [models]
  mode: Enforce
---
apiVersion: cigua.dev/v1beta1
kind: RedTeamCampaign
metadata: {name: nightly, namespace: $NS}
spec: {target: "http://llm.example/v1", model: m, schedule: "0 2 * * *"}
EOF

log "without them"
check "the ScanPolicy says KyvernoNotInstalled" 'until_is KyvernoNotInstalled reason scanpolicy modelcars'
check "the campaign says ArgoNotInstalled" 'until_is ArgoNotInstalled reason redteamcampaign nightly'
up=$(k get pods -l app.kubernetes.io/name=cigua-operator -o jsonpath='{.items[0].status.startTime}' |
  python3 -c 'import datetime,sys; print(int((datetime.datetime.now(datetime.timezone.utc)-datetime.datetime.fromisoformat(sys.stdin.read().replace("Z","+00:00"))).total_seconds()))')
[ "$up" -ge "$WAIT_UP" ] || sleep $((WAIT_UP - up))
check "the operator is up after ${WAIT_UP}s, without a restart" '[ "$(restarts)" = 0 ] && k rollout status deploy/cigua-operator --timeout=10s >/dev/null'

log "Kyverno (chart $KYVERNO_CHART_VERSION) arrives"
helm install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$KYVERNO_CHART_VERSION" -n kyverno --create-namespace \
  --wait --timeout 15m --set admissionController.replicas=1 >/dev/null
check "the ScanPolicy becomes Ready (KyvernoReady)" 'until_is KyvernoReady reason scanpolicy modelcars'
check "it names its generated policy" '[ "$(k get scanpolicy modelcars -o jsonpath="{.status.generatedPolicy}")" = cigua-modelcars ]'
check "the generated policy comes back when it is deleted" 'comes_back imagevalidatingpolicy cigua-modelcars'
kubectl patch imagevalidatingpolicy cigua-modelcars --type=merge -p '{"spec":{"validationActions":["Audit"]}}' >/dev/null
check "an edited one is put back" 'until_is "[\"Deny\"]" kubectl get imagevalidatingpolicy cigua-modelcars -o jsonpath="{.spec.validationActions}"'

log "Argo Workflows' CRDs ($ARGO_VERSION) arrive"
curl -fsSL "https://github.com/argoproj/argo-workflows/releases/download/$ARGO_VERSION/install.yaml" |
  python3 -I -c '
import sys
for d in sys.stdin.read().split("\n---\n"):
    if "\nkind: CustomResourceDefinition\n" in "\n" + d:
        print("---\n" + d)' | kubectl apply --server-side -f - >/dev/null
check "the campaign becomes Ready" 'until_is Reconciled reason redteamcampaign nightly'
# The operator watches a campaign's runs, not its CronWorkflow.
check "its CronWorkflow comes back at the resync when it is deleted" 'comes_back cronworkflow cigua-rt-nightly $((STATE_TIMEOUT + 300))'
check "the operator never restarted" '[ "$(restarts)" = 0 ]'

[ $fail -eq 0 ] || { k logs deploy/cigua-operator --tail=30; echo "==> operator without Kyverno or Argo: FAIL"; exit 1; }
echo "==> operator without Kyverno or Argo: PASS"
