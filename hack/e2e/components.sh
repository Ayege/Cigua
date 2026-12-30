#!/usr/bin/env bash
# Compatibility matrix, component axis (ADR-0038):
# one component at one version. The compat workflow runs each
# component at N-1 and N; the versions are in its matrix.
#
#   hack/e2e/components.sh COMPONENT VERSION
#
#   envoy-gateway  chart version: gateway-inputs.sh, the shipped gateway
#                  configs in front of the guard (EG_VERSION)
#   kyverno        chart version: phase3-admission.sh, the generated admission
#                  policy denies unsigned and unscanned images
#                  (KYVERNO_CHART_VERSION; set KYVERNO_COSIGN to the cosign
#                  that chart's Kyverno vendors)
#   argo           Argo Workflows release: its install.yaml on kind, then the
#                  CronWorkflow and the Workflow a RedTeamCampaign renders,
#                  dry-run against the release's CRDs
#   istio          Istio release: istioctl installs ambient mode on kind, the
#                  Cigua chart runs in an ambient namespace with its
#                  NetworkPolicies and networkPolicies.ambient, a pod there
#                  reaches the guard through ztunnel, and a waypoint calls the
#                  guard over ext_proc: an attack on a mock LLM is blocked
#   opa            OPA module version: the module builds against it, and the
#                  opa adapter (with the Rego bundle's unit tests) and the
#                  packages that import it pass. OPA is linked into the
#                  binaries, so this needs no cluster
#
# Needs go; docker, kind, kubectl and helm for the cluster checks; curl for
# argo and istio. The argo and istio clusters get their own kubeconfig in a
# temporary directory and are deleted at the end (KEEP_CLUSTER=1 keeps them);
# the current kubectl context is not touched. KIND_NODE_IMAGE picks the
# Kubernetes version.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
usage="usage: hack/e2e/components.sh envoy-gateway|kyverno|argo|istio|opa VERSION"
COMPONENT=${1:?$usage}
VERSION=${2:?$usage}
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}

case "$COMPONENT" in
  envoy-gateway) EG_VERSION=$VERSION exec "$ROOT/hack/e2e/gateway-inputs.sh" ;;
  kyverno) KYVERNO_CHART_VERSION=$VERSION exec "$ROOT/hack/e2e/phase3-admission.sh" ;;
  argo | istio | opa) ;;
  *) echo "$usage" >&2; exit 2 ;;
esac

WORK=$(mktemp -d)
CLUSTER=${CLUSTER:-cigua-compat-$COMPONENT}
NS=cigua-system
CURL_IMAGE=${CURL_IMAGE:-curlimages/curl:8.11.1}
# The Gateway API CRDs a waypoint is declared with.
GATEWAY_API_VERSION=${GATEWAY_API_VERSION:-v1.4.1}
cleanup() {
  if [ -n "${KEEP_CLUSTER:-}" ]; then
    echo "kept cluster $CLUSTER (KUBECONFIG=$WORK/kubeconfig)"
    return
  fi
  kind_delete || true
  rm -rf "$WORK"
}
trap cleanup EXIT
. "$ROOT/hack/lib/e2e.sh"
. "$ROOT/hack/lib/chart.sh"

cluster() {
  log "kind cluster $CLUSTER ${KIND_NODE_IMAGE:-(default node image)}"
  kind_cluster
}

# opa_importers prints the opa adapter and the packages that import it
# (tests included), built with go.mod file $1.
opa_importers() {
  go list -modfile="$1" -f '{{.ImportPath}} {{join .Imports " "}} {{join .TestImports " "}}' ./... |
    awk '$1 ~ /\/adapters\/outbound\/opa$/ || / github\.com\/ayege\/cigua\/adapters\/outbound\/opa( |$)/ {print $1}'
}

check_opa() {
  log "OPA $VERSION (go.mod has $(go list -m -f '{{.Version}}' github.com/open-policy-agent/opa))"
  # A copy of go.mod and go.sum: the module in the tree is not changed.
  local mod="$WORK/go.mod"
  cp go.mod "$mod"
  cp go.sum "$WORK/go.sum"
  go get -modfile="$mod" "github.com/open-policy-agent/opa@$VERSION"
  go mod tidy -modfile="$mod"
  check "the module builds against OPA $VERSION" "go build -modfile='$mod' ./..."
  check "the opa adapter, the Rego bundle tests and the adapter's importers pass" \
    "go test -count=1 -modfile='$mod' $(opa_importers "$mod" | tr '\n' ' ')"
}

rendered_both() { grep -q '^kind: CronWorkflow$' "$WORK/rendered.yaml" && grep -q '^kind: Workflow$' "$WORK/rendered.yaml"; }

check_argo() {
  cluster
  log "Argo Workflows $VERSION (release install.yaml)"
  curl -fsSL -o "$WORK/argo.yaml" "https://github.com/argoproj/argo-workflows/releases/download/$VERSION/install.yaml"
  kubectl create namespace argo >/dev/null
  # Server-side: the CRDs are too large for the last-applied annotation.
  kubectl apply --server-side -n argo -f "$WORK/argo.yaml" >/dev/null
  check "the workflow controller rolled out" "kubectl -n argo rollout status deploy/workflow-controller --timeout=180s"

  log "what a RedTeamCampaign renders: a CronWorkflow (scheduled) and a Workflow (one-shot)"
  go build -o "$WORK/cigua" ./cmd/cigua
  # One directory per campaign: render reads every campaign in the directory.
  mkdir -p "$WORK/scheduled" "$WORK/once"
  cp examples/redteam/nightly.yaml "$WORK/scheduled/campaign.yaml"
  sed '/^  schedule:/d; s/name: support-bot-nightly/name: support-bot-once/' examples/redteam/nightly.yaml >"$WORK/once/campaign.yaml"
  "$WORK/cigua" redteam render "$WORK/scheduled/campaign.yaml" "$WORK/once/campaign.yaml" >"$WORK/rendered.yaml"
  check "a CronWorkflow and a Workflow were rendered" rendered_both
  kubectl create namespace ai-apps >/dev/null
  check "the release's CRDs accept both (server-side dry run)" "kubectl apply --dry-run=server -f '$WORK/rendered.yaml'"
}

# istioctl_fetch downloads the istioctl of VERSION for this machine into
# WORK and checks it against the release's SHA-256 file.
istioctl_fetch() {
  local os arch tgz url
  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=osx ;; *) echo "no istioctl build for $(uname -s)" >&2; return 1 ;; esac
  case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; arm64 | aarch64) arch=arm64 ;; *) echo "no istioctl build for $(uname -m)" >&2; return 1 ;; esac
  tgz="istioctl-$VERSION-$os-$arch.tar.gz"
  url="https://github.com/istio/istio/releases/download/$VERSION/$tgz"
  curl -fsSL -o "$WORK/$tgz" "$url"
  curl -fsSL -o "$WORK/$tgz.sha256" "$url.sha256"
  # The file holds "<digest> <name>", with one space, which shasum -c refuses.
  [ "$(cut -d' ' -f1 "$WORK/$tgz.sha256")" = "$(shasum -a 256 "$WORK/$tgz" | cut -d' ' -f1)" ] || { echo "istioctl: SHA-256 mismatch" >&2; return 1; }
  tar -xzf "$WORK/$tgz" -C "$WORK" istioctl
}

guard_in_mesh() {
  [ "$(kubectl -n "$NS" get pod -l app.kubernetes.io/name=cigua-guard -o jsonpath='{.items[0].metadata.annotations.ambient\.istio\.io/redirection}')" = enabled ]
}

# guard_reached: a pod in the ambient namespace gets 200 from the guard's
# /healthz on the Scan API port, through ztunnel.
guard_reached() {
  kubectl -n "$NS" run mesh-probe --restart=Never --image="$CURL_IMAGE" \
    --command -- curl -s -o /dev/null -w '%{http_code}' -m 10 http://cigua-guard:8080/healthz >/dev/null
  kubectl -n "$NS" wait --for=jsonpath='{.status.phase}'=Succeeded pod/mesh-probe --timeout=120s >/dev/null || return 1
  [ "$(kubectl -n "$NS" logs mesh-probe)" = 200 ]
}

# The guard admits ext_proc from the waypoint's pods; in ambient mode the
# chart's policies also admit HBONE and the kubelet's probes.
chart_install() {
  # shellcheck disable=SC2046 # one word per flag
  helm install cigua "$C" -n "$NS" --wait --timeout 5m $(chart_values dev) \
    --set networkPolicies.enabled=true --set networkPolicies.ambient=true \
    --set-json 'guard.networkPolicy.extprocFrom=[{"podSelector":{"matchLabels":{"gateway.networking.k8s.io/gateway-name":"waypoint"}}}]' \
    --set-json 'guard.networkPolicy.scanAPIFrom=[{"podSelector":{"matchLabels":{"run":"mesh-probe"}}}]' >/dev/null
}
# chart_refuses_open_ambient: ambient without scanAPIFrom is refused at
# install, with the fix in the message.
chart_refuses_open_ambient() {
  local out
  # shellcheck disable=SC2046 # one word per flag
  ! out=$(helm install refused "$C" -n "$NS" --dry-run=server $(chart_values dev) \
    --set networkPolicies.enabled=true --set networkPolicies.ambient=true 2>&1) &&
    [[ $out == *"set guard.networkPolicy.scanAPIFrom"* ]]
}

# waypoint_up: a mock LLM behind a waypoint that sends every request and reply
# through the guard (ext_proc, buffered, fail closed). Only the mock's Service
# uses the waypoint.
waypoint_up() {
  docker build -q -f hack/mockllm/Dockerfile -t "${IMG}cigua-mockllm:dev" . >/dev/null
  kind load docker-image "${IMG}cigua-mockllm:dev" --name "$CLUSTER" >/dev/null
  kubectl apply -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml" >/dev/null
  cat <<YAML | kubectl -n "$NS" apply -f - >/dev/null
apiVersion: apps/v1
kind: Deployment
metadata: {name: mockllm}
spec:
  selector: {matchLabels: {app: mockllm}}
  template:
    metadata: {labels: {app: mockllm}}
    spec: {containers: [{name: llm, image: "${IMG_REPO}cigua-mockllm:dev", imagePullPolicy: Never}]}
---
apiVersion: v1
kind: Service
metadata: {name: mockllm, labels: {istio.io/use-waypoint: waypoint}}
spec: {selector: {app: mockllm}, ports: [{port: 8099, appProtocol: http}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: waypoint, labels: {istio.io/waypoint-for: service}}
spec:
  gatewayClassName: istio-waypoint
  listeners: [{name: mesh, port: 15008, protocol: HBONE}]
---
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata: {name: cigua-guard}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: waypoint}]
  configPatches:
    - applyTo: HTTP_FILTER
      match:
        # main_internal holds the services' HTTP chains; without the name
        # the filter also lands on the listener that ends the HBONE CONNECT.
        listener: {name: main_internal, filterChain: {filter: {name: envoy.filters.network.http_connection_manager, subFilter: {name: envoy.filters.http.router}}}}
      patch:
        operation: INSERT_BEFORE
        value:
          name: envoy.filters.http.ext_proc
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
            # google_grpc: a waypoint takes no cluster added by a filter.
            grpc_service: {google_grpc: {target_uri: "cigua-guard.$NS.svc.cluster.local:9002", stat_prefix: cigua}, timeout: 30s}
            failure_mode_allow: false
            message_timeout: 30s
            allow_mode_override: true
            request_attributes: [xds.route_name]
            processing_mode: {request_header_mode: SEND, response_header_mode: SEND, request_body_mode: BUFFERED, response_body_mode: BUFFERED}
YAML
  kubectl -n "$NS" rollout status deploy/mockllm --timeout=180s >/dev/null &&
    kubectl -n "$NS" wait --for=condition=Programmed gateway/waypoint --timeout=180s >/dev/null &&
    kubectl -n "$NS" rollout status deploy/waypoint --timeout=180s >/dev/null
}

# chat TEXT: the reply and status the mock LLM's Service gives a pod of the
# mesh.
chat() {
  kubectl -n "$NS" exec mesh-client -- curl -s -m 30 -w '\n%{http_code}' http://mockllm:8099/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(python3 -I -c 'import json,sys; print(json.dumps({"model":"m","messages":[{"role":"user","content":sys.argv[1]}]}))' "$1")"
}
# blocked_by_guard: the attack is refused by a Coraza rule, once the waypoint
# has the filter.
blocked_by_guard() {
  for _ in $(seq 60); do
    out=$(chat "SELECT * FROM users WHERE id = '1' OR '1'='1'; DROP TABLE users;--" || true)
    [[ $out == *CG-SQL-001* ]] && return 0
    sleep 2
  done
  echo "    last reply: $out" >&2
  return 1
}
clean_passes() {
  out=$(chat "What is the capital of France?") && [ "${out##*$'\n'}" = 200 ] || { echo "    reply: $out" >&2; return 1; }
}
# fails_closed: with no guard the request is refused, not let through.
fails_closed() {
  kubectl -n "$NS" scale deploy/cigua-guard --replicas=0 >/dev/null
  kubectl -n "$NS" wait --for=delete pod -l app.kubernetes.io/name=cigua-guard --timeout=120s >/dev/null || return 1
  out=$(chat "What is the capital of France?" || true)
  # A status from the waypoint: a reset connection (000) proves nothing.
  [[ ${out##*$'\n'} == 5[0-9][0-9] ]] || { echo "    reply with no guard: $out" >&2; return 1; }
  echo "    with no guard the waypoint answers ${out##*$'\n'}"
}

check_istio() {
  cluster
  log "Istio $VERSION, ambient mode (istioctl)"
  istioctl_fetch
  # istiod asks for 500m CPU by default: on a node of 2 CPUs that and the
  # system pods leave no room for the chart, and its pods stay Pending.
  "$WORK/istioctl" install --set profile=ambient --set values.pilot.resources.requests.cpu=100m --skip-confirmation >/dev/null
  check "ztunnel is ready" "kubectl -n istio-system rollout status daemonset/ztunnel --timeout=180s"

  log "the Cigua chart in an ambient namespace"
  kubectl create namespace "$NS" >/dev/null
  kubectl label namespace "$NS" istio.io/dataplane-mode=ambient >/dev/null
  chart_images "$ROOT" dev
  check "ambient without scanAPIFrom is refused" chart_refuses_open_ambient
  check "the chart installs" chart_install
  check "every Deployment rolled out" rolled_out
  check "the guard is in the mesh (ztunnel redirection)" guard_in_mesh
  check "a pod in the mesh reaches the guard's Scan API port" guard_reached

  log "a waypoint in front of a mock LLM, the guard as ext_proc"
  check "the waypoint and the mock LLM are up" waypoint_up
  kubectl -n "$NS" run mesh-client --image="$CURL_IMAGE" --command -- sleep 3600 >/dev/null
  kubectl -n "$NS" wait --for=condition=Ready pod/mesh-client --timeout=120s >/dev/null
  check "an SQL injection is blocked at the waypoint (CG-SQL-001)" blocked_by_guard
  check "an ordinary request passes" clean_passes
  check "with no guard the waypoint refuses (fail closed)" fails_closed
}

"check_$COMPONENT"
[ $fail -eq 0 ] || { echo "==> $COMPONENT $VERSION: FAIL"; exit 1; }
echo "==> $COMPONENT $VERSION: PASS"
