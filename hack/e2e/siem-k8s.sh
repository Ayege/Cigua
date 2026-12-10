#!/usr/bin/env bash
# The SIEM collector manifest on kind (B128): applies deploy/otel/siem
# (kubectl apply -k) with a throwaway CA and the Elastic destination, then
# checks what the manifest promises:
#   - the collector serves the events port over TLS only, with the Service's
#     name in its certificate, and accepts an event that carries the shared
#     Authorization header from a pod labeled as a Cigua publisher;
#   - a pod without a publisher label cannot reach it (NetworkPolicy);
#   - it does not start without CIGUA_SIEM_DESTINATION or without its TLS
#     Secret, so there is no plaintext fallback.
# Delivery to the SIEMs themselves is hack/e2e/siem.sh.
# Needs: docker, kind, kubectl, openssl. The cluster gets its own kubeconfig
# in a temp dir and is deleted at the end (KEEP_CLUSTER=1 keeps it); the
# current kubectl context is not touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/pki.sh"
WORK=$(mktemp -d)
CLUSTER=${CLUSTER:-cigua-siem}
KIND_NODE_IMAGE=${KIND_NODE_IMAGE:-}
CURL_IMAGE=${CURL_IMAGE:-curlimages/curl:8.11.1}
NS=cigua-system
URL=https://cigua-siem.$NS.svc:8088/events
cleanup() {
  [ -n "${KEEP_CLUSTER:-}" ] && { echo "kept $CLUSTER: KUBECONFIG=$WORK/kubeconfig"; return; }
  kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT
fail=0
check() { if [ "$2" = "$3" ]; then printf '  PASS %-58s %s\n' "$1" "$3"; else printf '  FAIL %-58s want %s, got %s\n' "$1" "$2" "$3"; fail=1; fi; }

echo "==> kind cluster $CLUSTER"
export KUBECONFIG="$WORK/kubeconfig"
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait 120s >/dev/null
pki_ca "$WORK" && pki_cert "$WORK" tls "DNS:cigua-siem.$NS.svc,DNS:cigua-siem"
kubectl create namespace $NS >/dev/null
kubectl -n $NS create secret tls cigua-siem-tls --cert="$WORK/tls.crt" --key="$WORK/tls.key" >/dev/null
# The exporter's URL does not resolve: events wait in the queue.
kubectl -n $NS create secret generic cigua-siem-env --from-literal=CIGUA_SIEM_DESTINATION=elastic \
  --from-literal=CIGUA_SIEM_AUTHORIZATION="Bearer e2e-token" \
  --from-literal=ELASTIC_URL=https://elastic.invalid:9200 --from-literal=ELASTIC_API_KEY=e2e >/dev/null
EVENT='{"specversion":"1.0","id":"e2e-1","source":"cigua/guard","type":"dev.cigua.finding"}'
echo "$EVENT" >"$WORK/event.json"
kubectl -n $NS create configmap e2e --from-file="$WORK/ca.crt" --from-file="$WORK/event.json" >/dev/null
kubectl -n $NS apply -k deploy/otel/siem >/dev/null
kubectl -n $NS rollout status deploy/cigua-siem --timeout=180s >/dev/null && up=yes || up=no
check "the collector starts with TLS and its queue volume" yes "$up"

# post NAME LABEL CURL-ARGS...: runs curl in a pod labeled
# app.kubernetes.io/name=LABEL, with the CA and the event in /e2e, and
# prints its output on one line (the status code, after curl's error if
# any). No argument may hold a double quote.
post() {
  local name=$1 label=$2 args
  shift 2
  args=$(printf '"%s",' -sS -m 10 -o /dev/null -w '%{http_code}' "$@")
  kubectl -n $NS run "$name" --restart=Never --image="$CURL_IMAGE" --labels="app.kubernetes.io/name=$label" --overrides="{\"spec\":{
    \"volumes\":[{\"name\":\"e2e\",\"configMap\":{\"name\":\"e2e\"}}],
    \"containers\":[{\"name\":\"$name\",\"image\":\"$CURL_IMAGE\",\"args\":[${args%,}],\"volumeMounts\":[{\"name\":\"e2e\",\"mountPath\":\"/e2e\"}]}]}}" >/dev/null
  for _ in $(seq 90); do
    case $(kubectl -n $NS get pod "$name" -o jsonpath='{.status.phase}') in Succeeded | Failed) break ;; esac
    sleep 1
  done
  kubectl -n $NS logs "$name" | paste -sd' ' -
}
echo "==> publishers"
check "the guard's event with the header is accepted" 200 "$(post guard cigua-guard --cacert /e2e/ca.crt -H 'Authorization: Bearer e2e-token' -d @/e2e/event.json $URL)"
check "an event without the header is refused" 401 "$(post noauth cigua-worker --cacert /e2e/ca.crt -d @/e2e/event.json $URL)"
check "plain http is refused" 400 "$(post plain cigua-bench -d @/e2e/event.json "http://cigua-siem.$NS.svc:8088/events")"
r=$(post noca cigua-guard -H 'Authorization: Bearer e2e-token' -d @/e2e/event.json $URL)
check "a client without the CA does not trust the collector" yes "$([[ $r == *"SSL certificate problem"* ]] && echo yes || echo "no: $r")"
r=$(post other other --cacert /e2e/ca.crt -H 'Authorization: Bearer e2e-token' -d @/e2e/event.json $URL)
check "a pod that is not a publisher cannot connect" yes "$([[ $r == *"timed out"* ]] && echo yes || echo "no: $r")"

# restart: delete the collector pod, wait until the new one shows WANT in its
# state or events, and print it.
restart() {
  kubectl -n $NS delete pod -l app.kubernetes.io/name=cigua-siem --wait=false >/dev/null
  for _ in $(seq 60); do
    out=$(kubectl -n $NS get pods -l app.kubernetes.io/name=cigua-siem -o jsonpath='{.items[*].status.containerStatuses[*].lastState.terminated.message}{.items[*].status.containerStatuses[*].state}' 2>/dev/null)$(kubectl -n $NS get events --field-selector reason=FailedMount -o jsonpath='{.items[*].message}' 2>/dev/null)
    [[ $out == *"$1"* ]] && echo yes && return
    sleep 2
  done
  echo "no: $out"
}
echo "==> no fallback"
kubectl -n $NS patch secret cigua-siem-env --type=json -p='[{"op":"remove","path":"/data/CIGUA_SIEM_DESTINATION"}]' >/dev/null
check "without CIGUA_SIEM_DESTINATION the collector does not start" yes "$(restart CrashLoopBackOff)"
kubectl -n $NS patch secret cigua-siem-env -p '{"stringData":{"CIGUA_SIEM_DESTINATION":"elastic"}}' >/dev/null
kubectl -n $NS delete secret cigua-siem-tls >/dev/null
check "without its TLS Secret the collector does not start" yes "$(restart 'secret "cigua-siem-tls" not found')"

[ $fail = 0 ] || { echo "==> siem k8s e2e: FAIL"; exit 1; }
echo "==> siem k8s e2e: PASS"
