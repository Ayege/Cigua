#!/usr/bin/env bash
# What the shared flow store (ADR-0041) costs in throughput and latency when
# the guard, NATS and the load generator run on separate nodes: one guard
# replica with built-in detectors only, driven by hack/load with the Scan API,
# first with the memory store, then with a NATS server holding one copy of
# each bucket, then with a three-server cluster holding three, its flow stream
# led from the NATS node. Each store is measured with the requests spread over
# 500 agents (500 flow-state keys) and from one agent without a session id
# (one key that every request records into).
#
#   E2E_KUBECONFIG=file IMAGE=registry/cigua TAG=dev hack/e2e/flow-load.sh
#
# The cluster is one you made (three nodes or more; the script labels none and
# pins pods by node name) and can pull IMAGE:TAG. It installs the releases
# cigua (namespace cigua-system) and nats (namespaces nats1 and nats3),
# Secrets and a load pod, and removes none of them: tear the cluster down. A
# second run, with another TAG, reuses them. STORES (default "memory one
# three"), AGENTS ("500 1"), CLIENTS ("1 16 64") and SECONDS_PER_ROW (30)
# size the run.
#
# Needs: go, helm, kubectl, curl, python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
export KUBECONFIG=${E2E_KUBECONFIG:?E2E_KUBECONFIG names the kubeconfig of the cluster to measure}
IMAGE=${IMAGE:?IMAGE names the cigua image the cluster can pull}
TAG=${TAG:-dev}
STORES=${STORES:-memory one three}
AGENTS=${AGENTS:-500 1}
CLIENTS=${CLIENTS:-1 16 64}
SECONDS_PER_ROW=${SECONDS_PER_ROW:-30}
NATS_CHART_VERSION=${NATS_CHART_VERSION:-2.15.4}
NS=cigua-system
WORK=$(mktemp -d)
PF=
cleanup() {
  [ -z "$PF" ] || kill "$PF" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
k() { kubectl -n "$NS" "$@"; }

read -r GUARD_NODE NATS_NODE LOAD_NODE <<<"$(kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name} {end}' | cut -d' ' -f1-3)"
[ -n "$LOAD_NODE" ] || { echo "three nodes are needed" >&2; exit 1; }
log "nodes"
kubectl get nodes -L node.kubernetes.io/instance-type,topology.kubernetes.io/zone --no-headers
echo "  guard: $GUARD_NODE"
echo "  NATS (one copy) and the leader of the flow stream (three): $NATS_NODE"
echo "  load generator: $LOAD_NODE"

log "the load generator on its node"
arch=$(kubectl get node "$LOAD_NODE" -o jsonpath='{.status.nodeInfo.architecture}')
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$WORK/load" ./hack/load
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
k get pod load >/dev/null 2>&1 || k run load --image=public.ecr.aws/docker/library/busybox:1.37 --restart=Never \
  --overrides="{\"spec\":{\"nodeName\":\"$LOAD_NODE\"}}" --command -- sleep 86400 >/dev/null
k wait --for=condition=Ready pod/load --timeout=180s >/dev/null
k cp "$WORK/load" load:/tmp/load >/dev/null

log "NATS: one server, and a cluster of three"
cat >"$WORK/nats1.yaml" <<EOF
config: {jetstream: {enabled: true, fileStore: {pvc: {enabled: false}}}}
podTemplate: {merge: {spec: {nodeName: $NATS_NODE}}}
EOF
cat >"$WORK/nats3.yaml" <<'EOF'
config: {cluster: {enabled: true, replicas: 3}, jetstream: {enabled: true, fileStore: {pvc: {enabled: false}}}}
podTemplate: {topologySpreadConstraints: {kubernetes.io/hostname: {maxSkew: 1, whenUnsatisfiable: DoNotSchedule}}}
EOF
for r in nats1 nats3; do
  helm upgrade --install nats nats --repo https://nats-io.github.io/k8s/helm/charts/ --version "$NATS_CHART_VERSION" \
    -n "$r" --create-namespace --wait --timeout 10m -f "$WORK/$r.yaml" >/dev/null
  kubectl -n "$r" rollout status deploy/nats-box --timeout=180s >/dev/null
done
kubectl -n nats3 get pods -o wide --no-headers | awk '{print "  " $1, $3, $7}'

log "the chart: one guard on its node, built-in detectors only"
k get secret flow-keys >/dev/null 2>&1 ||
  k create secret generic flow-keys --from-literal=current="$(python3 -I -c 'import secrets; print(secrets.token_hex(32))')" >/dev/null
k get secret guard-keys >/dev/null 2>&1 ||
  k create secret generic guard-keys --from-literal=keys="load=$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')@spiffe://load.test/*" >/dev/null
# The guard reads its keys at start, so a second run uses the first one's.
TOKEN=$(k get secret guard-keys -o jsonpath='{.data.keys}' |
  python3 -I -c 'import base64,sys; print(base64.b64decode(sys.stdin.read()).decode().split("=",1)[1].split("@")[0])')
chart() { # extra helm args
  helm upgrade --install cigua deploy/helm/cigua -n "$NS" --wait --timeout 10m \
    --set image.repository="$IMAGE" --set image.tag="$TAG" \
    --set worker.enabled=false --set coraza.enabled=false --set guard.detectors=null --set plugins.tls=false \
    --set guard.replicas=1 --set guard.apiKeysSecret=guard-keys "$@" >/dev/null
}
# pin keeps the guard on its node; a patch that changes nothing rolls nothing.
pin() {
  k patch deploy cigua-guard -p "{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"kubernetes.io/hostname\":\"$GUARD_NODE\"}}}}}" >/dev/null
  k rollout status deploy/cigua-guard --timeout=300s >/dev/null
}

# cpu NODE: the node's CPU use now, in millicores, as its kubelet reports it.
cpu() {
  kubectl get --raw "/api/v1/nodes/$1/proxy/stats/summary" |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)["node"]["cpu"]["usageNanoCores"]//1000000)'
}
# store_errors: the flow store operations the guard counts as failed. A
# failed record of user input still answers 200, so the status line alone does
# not show it.
store_errors() {
  k port-forward deploy/cigua-guard 19790:9090 >/dev/null 2>&1 &
  PF=$!
  : >"$WORK/metrics"
  for _ in $(seq 30); do curl -sf -o "$WORK/metrics" http://127.0.0.1:19790/metrics && break; sleep 0.5; done
  kill "$PF" 2>/dev/null || true
  wait "$PF" 2>/dev/null || true
  PF=
  grep -q '^cigua_' "$WORK/metrics" || { echo "the guard's metrics were not read" >&2; return 1; }
  awk '/^cigua_flow_store_errors_total/ {n += $NF} END {print n + 0}' "$WORK/metrics"
}
load() { k exec load -- /tmp/load -url http://cigua-guard:8080/v1/scan -scan -token "$TOKEN" "$@"; }
# row STORE AGENTS CLIENTS: one measured row, after a 5 s warm-up.
row() {
  local pid cpus before after
  load -agents "$2" -c "$3" -d 5s >/dev/null
  before=$(store_errors)
  load -agents "$2" -c "$3" -d "${SECONDS_PER_ROW}s" >"$WORK/row.txt" &
  pid=$!
  sleep $((SECONDS_PER_ROW - 8))
  cpus="guard node $(cpu "$GUARD_NODE")m, NATS node $(cpu "$NATS_NODE")m, load node $(cpu "$LOAD_NODE")m"
  wait "$pid"
  after=$(store_errors)
  printf '  %-22s %3s agents %3s clients | %s | %s | %s | failed store operations %s | CPU: %s\n' "$1" "$2" "$3" \
    "$(sed -n 's/^requests *[0-9]* (\(.*\)), \(.*\)/\1, \2/p' "$WORK/row.txt")" \
    "$(sed -n 's/^latency *//p' "$WORK/row.txt")" "$(sed -n 's/^status *//p' "$WORK/row.txt")" $((after - before)) "$cpus"
}
measure() { # STORE
  local a c
  for a in $AGENTS; do
    for c in $CLIENTS; do row "$1" "$a" "$c"; done
  done
}
leader() {
  kubectl -n nats3 exec deploy/nats-box -- nats stream info KV_cigua-flow --json |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)["cluster"]["leader"])'
}
jetstream() { # NAMESPACE REPLICAS
  chart --set guard.flowStore.backend=jetstream --set guard.flowStore.url="nats://nats.$1.svc:4222" \
    --set guard.flowStore.replicas="$2" --set guard.flowStore.hmacKeySecret=flow-keys
  pin
}

for store in $STORES; do
  case $store in
    memory)
      log "memory flow store"
      chart --set guard.flowStore.backend=memory
      pin
      measure memory
      ;;
    one)
      log "jetstream, one server, one copy"
      jetstream nats1 1
      measure "jetstream 1 replica"
      ;;
    three)
      log "jetstream, three servers, three copies"
      jetstream nats3 3
      want=$(kubectl -n nats3 get pods -l app.kubernetes.io/component=nats --field-selector spec.nodeName="$NATS_NODE" -o jsonpath='{.items[0].metadata.name}')
      for _ in $(seq 20); do
        [ "$(leader)" = "$want" ] && break
        kubectl -n nats3 exec deploy/nats-box -- nats stream cluster step-down KV_cigua-flow >/dev/null
        sleep 3
      done
      check "the flow stream is led from the NATS node" "$want" "$(leader)"
      measure "jetstream 3 replicas"
      ;;
    *) echo "STORES names memory, one or three, not $store" >&2; exit 2 ;;
  esac
done

[ "$fail" -eq 0 ] || exit 1
log "done"
