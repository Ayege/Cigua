#!/usr/bin/env bash
# Scanner Jobs on a real cluster (ADR-0046 amendment): scan.requested events
# go to the chart's worker, which runs each scanner as a sandboxed Job.
#   - an OCI artifact by digest reaches the scanner as a read-only image
#     volume; the scanner's findings come back from the pod's log and are
#     searchable in the store (picklescan on a malicious pickle);
#   - the scanner runs as uid 65532 without a token, on a read-only root and
#     target, and reaches nothing on the network; an endpoint scan reaches
#     its endpoint and nothing else;
#   - a scanner that fails is recorded as scan_failed, and its last message is
#     in the worker's log only: decisions hold no content;
#   - the Job goes when the scan ends, and by its TTL when the worker died.
# Needs: docker, kind, kubectl, helm, curl, go, python3; a node image with
# Kubernetes 1.35 or later and containerd 2.1 or later (kind's default since
# 0.31). The cluster gets its own kubeconfig in a temp dir; it and the
# registry container this script starts are deleted at the end
# (KEEP_CLUSTER=1 keeps both); the current kubectl context is not touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/chart.sh"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
CLUSTER=${CLUSTER:-cigua-scanjobs}
KIND_NODE_IMAGE=${KIND_NODE_IMAGE:-}
# The registry the nodes pull the scanners and artifacts from.
REG=$CLUSTER-registry
REG_PORT=${REG_PORT:-5011}
API_PORT=${API_PORT:-18291}
NS=cigua-system
SCANS=scans
WORK=$(mktemp -d)
PF=""
made_registry=""
cleanup() {
  [ -z "$PF" ] || kill "$PF" 2>/dev/null || true
  [ -n "${KEEP_CLUSTER:-}" ] && { echo "kept $CLUSTER and $REG: KUBECONFIG=$WORK/kubeconfig"; return; }
  if [ -f "$WORK/kubeconfig" ]; then kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" >/dev/null 2>&1 || true; fi
  [ -z "$made_registry" ] || docker rm -f -v "$REG" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
k() { kubectl -n "$NS" "$@"; }

log "kind cluster $CLUSTER with its own registry"
export KUBECONFIG="$WORK/kubeconfig"
docker run -d -p "127.0.0.1:$REG_PORT:5000" --name "$REG" registry:2 >/dev/null
made_registry=1
cat <<'KIND' | kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait 180s --config=- >/dev/null
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry]
    config_path = "/etc/containerd/certs.d"
KIND
NODE=$CLUSTER-control-plane
docker network connect kind "$REG"
docker exec "$NODE" mkdir -p "/etc/containerd/certs.d/$REG:5000"
printf '[host."http://%s:5000"]\n' "$REG" | docker exec -i "$NODE" cp /dev/stdin "/etc/containerd/certs.d/$REG:5000/hosts.toml"
kubectl version -o json | python3 -c 'import json,sys; print("  Kubernetes", json.load(sys.stdin)["serverVersion"]["gitVersion"])'
docker exec "$NODE" containerd --version | sed 's/^/  /'

log "images: two scanners, two artifacts"
push() { # NAME CONTEXT [build args]: the image by digest, as the nodes name it
  local name=$1 ctx=$2 ref
  shift 2
  docker build -q -t "localhost:$REG_PORT/$name:e2e" "$@" "$ctx" >/dev/null
  docker push -q "localhost:$REG_PORT/$name:e2e" >/dev/null
  ref=$(docker inspect --format '{{index .RepoDigests 0}}' "localhost:$REG_PORT/$name:e2e")
  docker rmi "localhost:$REG_PORT/$name:e2e" >/dev/null 2>&1 || true
  echo "$REG:5000/$name@${ref##*@}"
}
PICKLESCAN=$(push picklescan plugins/upstream-scanners -f plugins/upstream-scanners/Dockerfile.picklescan)
# The probe reports what its sandbox allows as a finding. CIGUA_CONFIG names an
# address no scan may reach (closed) and holds the run's mode.
mkdir -p "$WORK/probe" "$WORK/evil/models" "$WORK/clean/models"
cat >"$WORK/probe/probe.sh" <<'SH'
#!/bin/sh
conf() { echo "$CIGUA_CONFIG" | sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
reach() { wget -q -T 4 -O /dev/null "$1" 2>/dev/null && echo reached || echo blocked; }
yes() { if "$@" 2>/dev/null; then echo yes; else echo no; fi; }
echo "probe starts"
# kindnet, unlike what Kubernetes asks of a CNI, applies a NetworkPolicy a
# moment after the pod starts. The sandbox is judged once it does.
sleep 10
case $(conf mode) in
  fail) echo "the probe gives up on purpose"; exit 3 ;;
  slow) sleep 25 ;;
esac
token=$(yes test -e /var/run/secrets/kubernetes.io/serviceaccount/token)
root=$(yes touch /probe-was-here)
tmp=$(yes touch /tmp/ok)
target=$(yes touch /target/x)
endpoint=none
case $CIGUA_TARGET in http://*) endpoint=$(reach "$CIGUA_TARGET") ;; esac
closed=$(reach "$(conf closed)")
echo "{\"detection_id\":\"CG-SC-001\",\"severity\":\"high\",\"message\":\"uid=$(id -u) token=$token root-writable=$root tmp-writable=$tmp target-writable=$target files=$(ls /target/models 2>/dev/null | tr '\n' ',') endpoint=$endpoint closed=$closed\",\"location\":\"/target/models/config.json\"}"
SH
printf 'FROM busybox:1.37\nCOPY probe.sh /probe.sh\nUSER 65532\nENTRYPOINT ["/bin/sh", "/probe.sh"]\n' >"$WORK/probe/Dockerfile"
PROBE=$(push probe "$WORK/probe")
echo '{"architecture":"tiny"}' | tee "$WORK/evil/models/config.json" >"$WORK/clean/models/config.json"
printf 'cos\nsystem\n(S%secho pwned%s\ntR.' "'" "'" >"$WORK/evil/models/model.pkl"
for v in evil clean; do printf 'FROM scratch\nCOPY models /models\n' >"$WORK/$v/Dockerfile"; done
EVIL=$(push model-evil "$WORK/evil")
CLEAN=$(push model-clean "$WORK/clean")

log "the chart: worker with scanner Jobs, and the store"
docker build -q --target worker -t cigua-worker:dev . >/dev/null
kind load docker-image cigua-worker:dev --name "$CLUSTER" >/dev/null
for n in "$NS" "$SCANS" ai; do kubectl create namespace "$n" >/dev/null; done
k create secret generic query --from-literal=keys=e2e=qtok >/dev/null
# Two open web servers: scans may reach endpoint and not closed.
for n in endpoint closed; do
  kubectl -n ai create deployment "$n" --image=busybox:1.37 -- sh -c 'echo ok >/tmp/index.html; exec httpd -f -p 8080 -h /tmp' >/dev/null
  kubectl -n ai expose deployment "$n" --port=8080 >/dev/null
done
# shellcheck disable=SC2046 # one word per flag
helm install cigua "$C" -n $NS --wait --timeout 10m $(chart_values dev) \
  --set operator.enabled=false --set guard.enabled=false --set coraza.enabled=false \
  --set store.enabled=true --set store.queryKeysSecret=query --set worker.sink=http://cigua-store \
  --set-json 'store.allowFrom=[{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"cigua-worker"}}}]' \
  --set worker.scannerJobs.enabled=true --set worker.scannerJobs.namespace=$SCANS \
  --set-json 'worker.scannerJobs.endpointEgressTo=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ai"}},"podSelector":{"matchLabels":{"app":"endpoint"}}}]' \
  --set-json "worker.scanners=[{\"name\":\"picklescan\",\"image\":\"$PICKLESCAN\",\"kinds\":[\"model\"],\"timeoutSeconds\":300},{\"name\":\"probe\",\"image\":\"$PROBE\",\"kinds\":[\"probe\"],\"timeoutSeconds\":120}]" >/dev/null
for n in endpoint closed; do kubectl -n ai rollout status "deploy/$n" --timeout=180s >/dev/null; done
CLOSED=http://$(kubectl -n ai get svc closed -o jsonpath='{.spec.clusterIP}'):8080/index.html

# event KIND REF [MODE]: a scan.requested event from a pod of the release
# namespace, which waits for the scan and prints the worker's status.
event() {
  local n=$RANDOM$RANDOM # a counter would not survive the caller's $(...)
  local data="{\"kind\":\"$1\",\"ref\":\"$2\",\"config\":{\"closed\":\"$CLOSED\",\"mode\":\"${3:-}\"}}"
  k run "event-$n" --restart=Never --image="${CURL_IMAGE:-curlimages/curl:8.11.1}" --command -- \
    curl -s -m 600 -w '%{http_code}' -H 'ce-specversion: 1.0' -H "ce-id: e2e-$n" -H 'ce-source: e2e' -H 'ce-type: dev.cigua.scan.requested.v1' \
    -H 'content-type: application/json' -d "$data" http://cigua-worker/ >/dev/null
  [ -z "${NOWAIT:-}" ] || return 0
  for _ in $(seq 330); do
    case $(k get pod "event-$n" -o jsonpath='{.status.phase}') in Succeeded | Failed) break ;; esac
    sleep 2
  done
  k logs "event-$n"
}
# accepted ARGS...: the worker answers the event with 202; if not, what it said.
accepted() { local got; got=$(event "$@"); [ "$got" = 202 ] || { echo "       $got"; false; }; }
go build -o "$WORK/cigua" ./cmd/cigua
k port-forward svc/cigua-store "$API_PORT:80" >/dev/null 2>&1 & PF=$!
for _ in $(seq 30); do curl -s -o /dev/null "http://127.0.0.1:$API_PORT/healthz" && break; sleep 1; done
search() { CIGUA_QUERY_KEY=qtok "$WORK/cigua" "$1" --api "http://127.0.0.1:$API_PORT" --format json 2>&1; }

log "1 an artifact by digest, scanned by picklescan"
check "the worker answers 202 when the scan ends" 'accepted model "oci://$EVIL"'
out=$(search findings)
check "the finding in the pickle is in the store and names the artifact" '[[ $out == *CG-SC-001* && $out == *"oci://$EVIL/models/model.pkl"* ]] || { echo "$out" | head -c 1500; false; }'

log "2 what a scanner may do"
kubectl -n $SCANS run control --restart=Never --image=busybox:1.37 -- wget -q -T 30 -O /dev/null "$CLOSED" >/dev/null
kubectl -n $SCANS wait --for=jsonpath='{.status.phase}'=Succeeded pod/control --timeout=120s >/dev/null &&
  control=reached || control=blocked
check "a pod that is no scanner reaches the closed address" '[ $control = reached ]'
check "an artifact scan ends" 'accepted probe "oci://$CLEAN"'
want="uid=65532 token=no root-writable=no tmp-writable=yes target-writable=no files=config.json, endpoint=none closed=blocked"
out=$(search findings)
check "artifact scan: $want" '[[ $out == *"$want"* ]] || { grep -o "uid=[^\"]*" <<<"$out"; false; }'
check "an endpoint scan ends" 'accepted probe "http://$(kubectl -n ai get svc endpoint -o jsonpath="{.spec.clusterIP}"):8080/index.html"'
want="files= endpoint=reached closed=blocked"
out=$(search findings)
check "endpoint scan: $want" '[[ $out == *"$want"* ]] || { grep -o "uid=[^\"]*" <<<"$out"; false; }'
check "no Job is left when its scan ends" '[ -z "$(kubectl -n $SCANS get jobs -o name)" ]'

log "3 a scanner that fails"
check "the worker answers 202 (the failure is recorded, not retried)" 'accepted probe "oci://$CLEAN" fail'
out=$(search decisions)
check "a scan_failed decision names the artifact and the scanner, not what it wrote" \
  '[[ $out == *scan_failed* && $out == *"$CLEAN did not complete"* && $out == *"scanner probe failed"* && $out != *"on purpose"* ]] || { head -c 1500 <<<"$out"; false; }'
check "the worker's log has the scanner's last message" '[[ $(k logs deploy/cigua-worker) == *"the probe gives up on purpose"* ]]'
check "its Job is gone too" '[ -z "$(kubectl -n $SCANS get jobs -o name)" ]'

log "4 the worker dies during a scan"
NOWAIT=1 event probe "oci://$CLEAN" slow
for _ in $(seq 60); do job=$(kubectl -n $SCANS get jobs -o name); [ -n "$job" ] && break; sleep 1; done
check "a Job runs" '[ -n "$job" ]'
check "the Job has a TTL of 10 minutes" '[ "$(kubectl -n $SCANS get "$job" -o jsonpath="{.spec.ttlSecondsAfterFinished}")" = 600 ]'
docker exec "$NODE" pkill -KILL -f -- "-scanner-namespace=$SCANS" # the store is the same binary
check "the Job outlives the worker and completes" 'kubectl -n $SCANS wait --for=condition=Complete "$job" --timeout=180s >/dev/null'
# The TTL is shortened here only to not wait the 10 minutes.
kubectl -n $SCANS patch "$job" --type=merge -p '{"spec":{"ttlSecondsAfterFinished":5}}' >/dev/null
check "its TTL removes it, with its pod" 'kubectl -n $SCANS wait --for=delete "$job" --timeout=120s >/dev/null && [ -z "$(kubectl -n $SCANS get pods -l app.kubernetes.io/name=cigua-scanner -o name)" ]'

[ $fail -eq 0 ] || { k logs deploy/cigua-worker --tail=30; kubectl -n $SCANS get jobs,pods; echo "==> scanner Jobs: FAIL"; exit 1; }
echo "==> scanner Jobs: PASS"
