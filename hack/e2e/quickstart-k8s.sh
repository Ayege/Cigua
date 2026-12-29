#!/usr/bin/env bash
# The README's Kubernetes quick start on a new kind cluster, timed: Envoy
# Gateway, the chart, a mock LLM behind a Gateway, then one attack, which the
# guard must block, and one ordinary request, which must pass. It prints the
# seconds from the `helm install` of Cigua to the first blocked attack.
#
#   hack/e2e/quickstart-k8s.sh
#
# The Cigua images are built from this checkout and loaded into the node
# before that clock starts (their repositories are not public); the node pulls
# Envoy's image inside it. plugins.tls=false: a new kind cluster has no
# cert-manager or csi-driver-spiffe, so the guard reaches Coraza in plaintext
# (development only; docs/install.md#plugin-mtls).
#
# Needs: docker, kind, helm, kubectl, curl, python3. The cluster CLUSTER
# (default cigua-quickstart) is created with its own kubeconfig and deleted at
# the end (KEEP_CLUSTER=1 keeps it). E2E_IMAGE_PREFIX (such as "mine/") names
# the images apart from another run's on the same Docker host.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
CLUSTER=${CLUSTER:-cigua-quickstart}
NS=cigua-system
EG_VERSION=${EG_VERSION:-v1.10.1}
PORT=${PORT:-18080}
# How long the attack may take to be blocked, after helm install.
BLOCK_WAIT=${BLOCK_WAIT:-600}
PF=
WORK=$(mktemp -d)
cleanup() {
  [ -z "$PF" ] || stop_pids "$PF"
  if [ -n "${KEEP_CLUSTER:-}" ]; then kind_kept; else kind_delete || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
SECONDS=0
mark=0
# took NAME: the seconds since the last call, under NAME.
took() { printf '  %-44s %4ds\n' "$1" $((SECONDS - mark)); mark=$SECONDS; }

log "kind cluster $CLUSTER"
kind_cluster
took "new kind cluster"

log "build the images and load them into the node"
docker build -q --target cigua -t "${IMG}cigua:dev" . >/dev/null
docker build -q --target worker -t "${IMG}cigua-worker:dev" . >/dev/null
docker build -q -f plugins/coraza-detector/Dockerfile -t "${IMG}cigua-coraza:dev" . >/dev/null
docker build -q -f hack/mockllm/Dockerfile -t "${IMG}cigua-mockllm:dev" . >/dev/null
for i in cigua cigua-worker cigua-coraza cigua-mockllm; do kind load docker-image "${IMG}$i:dev" --name "$CLUSTER" >/dev/null; done
took "build and load four images"

log "Envoy Gateway $EG_VERSION"
helm install eg oci://docker.io/envoyproxy/gateway-helm --version "$EG_VERSION" -n envoy-gateway-system --create-namespace --wait --timeout 5m >/dev/null
took "helm install Envoy Gateway"

log "helm install cigua, a Gateway with the guard as ext_proc, a mock LLM"
started=$SECONDS
helm install cigua deploy/helm/cigua -n "$NS" --create-namespace \
  --set image.repository="${IMG_REPO}cigua" --set image.tag=dev --set image.pullPolicy=Never \
  --set worker.image.repository="${IMG_REPO}cigua-worker" --set worker.image.tag=dev \
  --set coraza.image.repository="${IMG_REPO}cigua-coraza" --set coraza.image.tag=dev \
  --set plugins.tls=false --set guard.replicas=1 >/dev/null
sed "s|docker.io/library/cigua-mockllm:dev|${IMG_REPO}cigua-mockllm:dev|" hack/e2e/manifests/gateway-e2e.yaml |
  kubectl apply -f - >/dev/null

chat() { curl -s -m 30 -w '\n%{http_code}' "http://127.0.0.1:$PORT/v1/chat/completions" -H 'content-type: application/json' \
  -d "$(python3 -I -c 'import json,sys; print(json.dumps({"model":"m","messages":[{"role":"user","content":sys.argv[1]}]}))' "$1")"; }
ATTACK="SELECT * FROM users WHERE id = '1' OR '1'='1'; DROP TABLE users;--"

# The first attack the guard blocks. Until the proxy, the guard and Coraza
# are up, the request fails or gets the fail-closed reply, which names no rule.
blocked=no
out=
while [ $((SECONDS - started)) -lt "$BLOCK_WAIT" ]; do
  if [ -z "$PF" ] || ! kill -0 "$PF" 2>/dev/null; then
    PF=
    svc=$(kubectl -n envoy-gateway-system get svc -l gateway.envoyproxy.io/owning-gateway-name=ai-gateway -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
    if [ -n "$svc" ]; then
      kubectl -n envoy-gateway-system port-forward "svc/$svc" "$PORT:80" >/dev/null 2>&1 &
      PF=$!
    fi
  fi
  sleep 1
  out=$(chat "$ATTACK" || true)
  if [[ $out == *CG-SQL-001* ]]; then blocked=yes; break; fi
done
first_block=$((SECONDS - started))
took "helm install cigua to first blocked attack"

log "the guard, checked"
check "an SQL injection is blocked by rule CG-SQL-001" yes "$blocked"
clean=
for _ in $(seq 60); do
  clean=$(chat "What is the capital of France?" || true)
  [ "${clean##*$'\n'}" = 200 ] && break
  sleep 1
done
check "an ordinary request passes" 200 "${clean##*$'\n'}"
if [ "$fail" -ne 0 ]; then
  echo "last reply to the attack: $out"
  kubectl -n "$NS" get pods || true
  exit 1
fi
echo
echo "helm install cigua to first blocked attack: ${first_block}s (whole run: ${SECONDS}s)"
log "Kubernetes quick start: PASS"
