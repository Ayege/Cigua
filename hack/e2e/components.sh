#!/usr/bin/env bash
# Compatibility matrix, component axis (B36, ADR-0038 amendment of
# 2026-12-10): one component at one version. The compat workflow runs each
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
#                  Cigua chart runs in an ambient namespace, and a pod there
#                  reaches the guard through ztunnel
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
cleanup() {
  if [ -n "${KEEP_CLUSTER:-}" ]; then
    echo "kept cluster $CLUSTER (KUBECONFIG=$WORK/kubeconfig)"
    return
  fi
  if [ -f "$WORK/kubeconfig" ]; then kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail=0
check() { # NAME COMMAND...: PASS when COMMAND succeeds
  local name=$1
  shift
  if "$@"; then echo "  PASS $name"; else echo "  FAIL $name"; fail=1; fi
}
. "$ROOT/hack/lib/kind-chart.sh"

cluster() {
  export KUBECONFIG="$WORK/kubeconfig"
  log "kind cluster $CLUSTER ${KIND_NODE_IMAGE:-(default node image)}"
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait 120s >/dev/null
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
  check "the module builds against OPA $VERSION" go build -modfile="$mod" ./...
  local pkgs
  pkgs=$(opa_importers "$mod" | tr '\n' ' ')
  # shellcheck disable=SC2086 # one word per package
  check "the opa adapter, the Rego bundle tests and the adapter's importers pass" go test -count=1 -modfile="$mod" $pkgs
}

rendered_both() { grep -q '^kind: CronWorkflow$' "$WORK/rendered.yaml" && grep -q '^kind: Workflow$' "$WORK/rendered.yaml"; }

check_argo() {
  cluster
  log "Argo Workflows $VERSION (release install.yaml)"
  curl -fsSL -o "$WORK/argo.yaml" "https://github.com/argoproj/argo-workflows/releases/download/$VERSION/install.yaml"
  kubectl create namespace argo >/dev/null
  # Server-side: the CRDs are too large for the last-applied annotation.
  kubectl apply --server-side -n argo -f "$WORK/argo.yaml" >/dev/null
  check "the workflow controller rolled out" kubectl -n argo rollout status deploy/workflow-controller --timeout=180s

  log "what a RedTeamCampaign renders: a CronWorkflow (scheduled) and a Workflow (one-shot)"
  go build -o "$WORK/cigua" ./cmd/cigua
  # One directory per campaign: render reads every campaign in the directory.
  mkdir -p "$WORK/scheduled" "$WORK/once"
  cp examples/redteam/nightly.yaml "$WORK/scheduled/campaign.yaml"
  sed '/^  schedule:/d; s/name: support-bot-nightly/name: support-bot-once/' examples/redteam/nightly.yaml >"$WORK/once/campaign.yaml"
  "$WORK/cigua" redteam render "$WORK/scheduled/campaign.yaml" "$WORK/once/campaign.yaml" >"$WORK/rendered.yaml"
  check "a CronWorkflow and a Workflow were rendered" rendered_both
  kubectl create namespace ai-apps >/dev/null
  check "the release's CRDs accept both (server-side dry run)" kubectl apply --dry-run=server -f "$WORK/rendered.yaml"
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

chart_install() {
  # shellcheck disable=SC2046 # one word per flag
  helm install cigua deploy/helm/cigua -n "$NS" --wait --timeout 5m $(chart_values dev) >/dev/null
}

check_istio() {
  cluster
  log "Istio $VERSION, ambient mode (istioctl)"
  istioctl_fetch
  "$WORK/istioctl" install --set profile=ambient --skip-confirmation >/dev/null
  check "ztunnel is ready" kubectl -n istio-system rollout status daemonset/ztunnel --timeout=180s

  log "the Cigua chart in an ambient namespace"
  kubectl create namespace "$NS" >/dev/null
  kubectl label namespace "$NS" istio.io/dataplane-mode=ambient >/dev/null
  chart_images "$ROOT" dev
  check "the chart installs" chart_install
  check "every Deployment rolled out" rolled_out
  check "the guard is in the mesh (ztunnel redirection)" guard_in_mesh
  check "a pod in the mesh reaches the guard's Scan API port" guard_reached
}

"check_$COMPONENT"
[ $fail -eq 0 ] || { echo "==> $COMPONENT $VERSION: FAIL"; exit 1; }
echo "==> $COMPONENT $VERSION: PASS"
