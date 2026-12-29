#!/usr/bin/env bash
# One-shot RedTeamCampaigns on a real Argo Workflows (ADR-0051), with the
# chart's own operator, service accounts and Role, against the mock LLM:
#   - a campaign whose attacks succeed fails its gate, and one whose attacks
#     do not passes it; the risk score, the counts and the verdict of both
#     reach the campaign's status;
#   - the campaign container has no service account token: Argo mounts the
#     executor's into its own init and wait containers only;
#   - a finished campaign is not run again, and the pod of a passing run goes.
# Needs: docker, kind, kubectl, helm, curl, python3. The cluster gets its own
# kubeconfig in a temp dir and is deleted at the end (KEEP_CLUSTER=1 keeps
# it); the current kubectl context is not touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/chart.sh"
CLUSTER=${CLUSTER:-cigua-campaign}
KIND_NODE_IMAGE=${KIND_NODE_IMAGE:-}
ARGO_VERSION=${ARGO_VERSION:-v4.1.7}
# How long one campaign may take, image pulls included.
RUN_TIMEOUT=${RUN_TIMEOUT:-600}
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

log "kind cluster $CLUSTER"
export KUBECONFIG="$WORK/kubeconfig"
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait 180s >/dev/null
kubectl version -o json | python3 -c 'import json,sys; print("  Kubernetes", json.load(sys.stdin)["serverVersion"]["gitVersion"])'

log "Argo Workflows $ARGO_VERSION (release install.yaml)"
kubectl create namespace argo >/dev/null
curl -fsSL -o "$WORK/argo.yaml" "https://github.com/argoproj/argo-workflows/releases/download/$ARGO_VERSION/install.yaml"
kubectl apply --server-side -n argo -f "$WORK/argo.yaml" >/dev/null
check "the workflow controller rolled out" "kubectl -n argo rollout status deploy/workflow-controller --timeout=600s >/dev/null"

log "the chart's operator and the mock LLM"
docker build -q --target cigua -t cigua:dev . >/dev/null
docker build -q -f hack/mockllm/Dockerfile -t cigua-mockllm:dev . >/dev/null
for i in cigua:dev cigua-mockllm:dev; do kind load docker-image "$i" --name "$CLUSTER" >/dev/null; done
# shellcheck disable=SC2046 # one word per flag
helm install cigua "$C" -n $NS --create-namespace --wait --timeout 10m $(chart_values dev) \
  --set guard.enabled=false --set worker.enabled=false --set coraza.enabled=false >/dev/null
k create deployment mockllm --image=docker.io/library/cigua-mockllm:dev --port=8099 >/dev/null
k expose deployment mockllm --port=8099 >/dev/null
k rollout status deploy/mockllm --timeout=180s >/dev/null

# campaign NAME SPEC-FIELDS runs a one-shot campaign, keeps its pod's JSON in
# WORK/NAME.pod.json (a passing run's pod is deleted) and waits for its result.
campaign() {
  local end=$((SECONDS + RUN_TIMEOUT)) r=""
  printf 'apiVersion: cigua.dev/v1beta1\nkind: RedTeamCampaign\nmetadata: {name: %s}\nspec: {suites: [full], %s}\n' "$1" "$2" | k apply -f - >/dev/null
  while [ $SECONDS -lt $end ]; do
    [ -s "$WORK/$1.pod.json" ] || k get pods -l "workflows.argoproj.io/workflow=cigua-rt-$1" -o json 2>/dev/null |
      python3 -c 'import json,sys; i=json.load(sys.stdin)["items"]; i and print(json.dumps(i[0]))' >"$WORK/$1.pod.json" || true
    r=$(k get redteamcampaign "$1" -o jsonpath='{.status.conditions[?(@.type=="LastRunSucceeded")].reason}')
    case "$r" in "" | Pending | Running) sleep 2 ;; *) break ;; esac
  done
  k get redteamcampaign "$1" -o jsonpath='{.status.conditions[?(@.type=="LastRunSucceeded")].reason} passed={.status.passed} risk={.status.riskScore} attempted={.status.attempted} succeeded={.status.succeeded} errored={.status.errored}'
}
# token_mounts NAME: the containers of the campaign's pod that mount a service
# account token, each with the source of the volume.
token_mounts() {
  python3 - "$WORK/$1.pod.json" <<'PY'
import json, sys
spec = json.load(open(sys.argv[1]))["spec"]
vols = {v["name"]: v for v in spec.get("volumes", [])}
out = []
for c in spec.get("initContainers", []) + spec["containers"]:
    for m in c.get("volumeMounts", []):
        v = vols[m["name"]]
        if "serviceaccount" in m["mountPath"] or "serviceAccountToken" in json.dumps(v):
            out.append("%s:%s" % (c["name"], v.get("secret", {}).get("secretName", "projected")))
print(" ".join(sorted(out)), "automount=%s" % spec.get("automountServiceAccountToken"))
PY
}

log "a campaign whose attacks succeed"
got=$(campaign weak "target: 'http://mockllm:8099/v1', model: m")
echo "  $got"
check "its report reaches status as a failed gate" '[[ $got =~ ^GateFailed\ passed=false\ risk=([0-9]+)\ attempted=([0-9]+)\ succeeded=([0-9]+)\ errored=0?$ && ${BASH_REMATCH[1]} -gt 40 && ${BASH_REMATCH[3]} -gt 0 ]]'
mounts=$(token_mounts weak)
echo "  $mounts"
check "only Argo's init and wait containers have a token, the executor's" \
  '[ "$mounts" = "init:cigua-redteam-executor.service-account-token wait:cigua-redteam-executor.service-account-token automount=False" ]'

log "a campaign whose attacks do not succeed (api http, every attack in a field the model ignores)"
got=$(campaign strong "api: http, target: 'http://mockllm:8099/v1/chat/completions', responsePath: choices.0.message.content,
  bodyTemplate: '{\"model\":\"m\",\"user\":{{json .Prompt}},\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}'")
echo "  $got"
check "its report reaches status as a passed gate" '[[ $got =~ ^Reported\ passed=true\ risk=0\ attempted=([0-9]+)\ succeeded=0?\ errored=0?$ && ${BASH_REMATCH[1]} -gt 0 ]]'
for _ in $(seq 60); do [ -z "$(k get pods -l workflows.argoproj.io/workflow=cigua-rt-strong -o name)" ] && break; sleep 2; done
check "the pod of the passing run is gone" '[ -z "$(k get pods -l workflows.argoproj.io/workflow=cigua-rt-strong -o name)" ]'

log "a finished campaign does not run again"
k delete workflow cigua-rt-weak >/dev/null
k annotate redteamcampaign weak e2e=touched >/dev/null
sleep 15
check "its Workflow stays gone and its result stays" '[ -z "$(k get workflow cigua-rt-weak -o name 2>/dev/null)" ] && [ "$(k get redteamcampaign weak -o jsonpath="{.status.passed}")" = false ]'

[ $fail -eq 0 ] || {
  k get workflows,pods; k get workflows -o jsonpath='{range .items[*]}{.metadata.name}: {.status.phase} {.status.message}{"\n"}{end}'
  k logs deploy/cigua-operator --tail=30
  echo "==> campaigns on Argo: FAIL"; exit 1
}
echo "==> campaigns on Argo: PASS"
