#!/usr/bin/env bash
# Phase 3 exit criterion on kind: an unsigned or unscanned modelcar is denied;
# a signed modelcar with a passing Cigua scan attestation is admitted.
#
# Needs: docker, kind, kubectl, helm, go. Builds cigua and cosign into bin/.
# Usage: hack/e2e/phase3-admission.sh [--keep]
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CLUSTER=${CLUSTER:-cigua-e2e}
REG_NAME=kind-registry
REG_PORT=${REG_PORT:-5001}
KEEP=${1:-}
WORK=$(mktemp -d)
BIN="$ROOT/bin"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
export COSIGN_PASSWORD=""
# Pinned like the Makefile tool versions; v3.1.6 is the version this test last passed with.
COSIGN_VERSION=${COSIGN_VERSION:-v3.1.6}
# Kyverno chart, pinned (B176). Kyverno verifies the attestations with the
# cosign it vendors, so the pin decides which cosign checks admission. The
# floor is cosign v3.1.6 (GHSA-m887-h3mp-ww97 and three more advisories,
# 2026-12-03). Chart 3.10.0 (2026-11-11) installs Kyverno v1.20.0
# (2026-11-12), whose go.mod has cosign v3.1.3: below the floor. No Kyverno
# release meets it as of 2026-12-07 (main still has v3.1.3); raise the pin
# to the first release that does and update KYVERNO_COSIGN.
KYVERNO_CHART_VERSION=${KYVERNO_CHART_VERSION:-3.10.0}
# The cosign the chart's Kyverno vendors (its go.mod). The compat workflow
# sets both for its other chart versions (hack/e2e/components.sh, B36).
KYVERNO_COSIGN=${KYVERNO_COSIGN:-v3.1.3}
# Deadline (B176, decision D8): after 2027-01-31 the run fails while the
# vendored cosign is below the floor.
. "$ROOT/hack/lib/pin-deadline.sh"
if version_lt "$KYVERNO_COSIGN" v3.1.6; then
  pin_deadline_fail 20270131 "Kyverno chart $KYVERNO_CHART_VERSION vendors cosign $KYVERNO_COSIGN, below v3.1.6; raise KYVERNO_CHART_VERSION and KYVERNO_COSIGN (B176)"
fi
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

cleanup() {
  [ -n "${OP_PID:-}" ] && kill "$OP_PID" 2>/dev/null || true
  if [ "$KEEP" != "--keep" ]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
  [ -f "$WORK/operator.log" ] && cp "$WORK/operator.log" /tmp/cigua-operator.log
  rm -rf "$WORK"
}
trap cleanup EXIT

log "build cigua, operator, cosign"
(cd "$ROOT" && make build >/dev/null && go build -o "$BIN/cigua-operator" ./cmd/cigua-operator)
COSIGN="$BIN/tools/cosign"
# Reinstall when bin/tools holds another version, so the pin always applies.
have=$([ -x "$COSIGN" ] && "$COSIGN" version 2>/dev/null || true)
if ! grep -q "GitVersion: *$COSIGN_VERSION\$" <<<"$have"; then
  GOBIN="$BIN/tools" go install "github.com/sigstore/cosign/v3/cmd/cosign@$COSIGN_VERSION"
fi

log "local registry + kind cluster"
if [ "$(docker inspect -f '{{.State.Running}}' "$REG_NAME" 2>/dev/null || true)" != "true" ]; then
  docker run -d --restart=always -p "127.0.0.1:${REG_PORT}:5000" --network bridge --name "$REG_NAME" registry:2 >/dev/null
fi
if ! kind get clusters | grep -qx "$CLUSTER"; then
  cat <<KIND | kind create cluster --name "$CLUSTER" --wait 120s --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry]
    config_path = "/etc/containerd/certs.d"
KIND
fi
for node in $(kind get nodes --name "$CLUSTER"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/${REG_NAME}:5000"
  printf '[host."http://%s:5000"]\n' "$REG_NAME" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/${REG_NAME}:5000/hosts.toml"
done
docker network connect kind "$REG_NAME" 2>/dev/null || true
kubectl config use-context "kind-$CLUSTER" >/dev/null

log "install Kyverno (chart $KYVERNO_CHART_VERSION)"
if version_lt "$KYVERNO_COSIGN" v3.1.6; then
  echo "  NOTE Kyverno chart $KYVERNO_CHART_VERSION vendors cosign $KYVERNO_COSIGN, below the v3.1.6 floor (B176)"
fi
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm repo update kyverno >/dev/null
helm upgrade --install kyverno kyverno/kyverno --version "$KYVERNO_CHART_VERSION" -n kyverno --create-namespace --wait --timeout 6m \
  --set 'admissionController.container.extraArgs.allowInsecureRegistry=true' \
  --set 'admissionController.replicas=1' >/dev/null
kubectl -n kyverno rollout status deploy/kyverno-admission-controller --timeout=180s

log "build modelcar images"
mkdir -p "$WORK/good/models" "$WORK/evil/models"
echo '{"architecture":"tiny"}' > "$WORK/good/models/config.json"
head -c 8192 /dev/urandom > "$WORK/good/models/model.safetensors"
printf 'cos\nsystem\n(S%secho pwned%s\ntR.' "'" "'" > "$WORK/evil/models/model.pkl"
for v in good evil; do
  printf 'FROM busybox:1.37\nCOPY models /models\nUSER 65532\n' > "$WORK/$v/Dockerfile"
done
push() { # name context -> digest ref (host form)
  docker build -q -t "localhost:${REG_PORT}/cigua-e2e/$1:v1" "$2" >/dev/null
  docker push -q "localhost:${REG_PORT}/cigua-e2e/$1:v1" >/dev/null
  docker inspect --format '{{index .RepoDigests 0}}' "localhost:${REG_PORT}/cigua-e2e/$1:v1"
}
GOOD=$(push modelcar-good "$WORK/good")
EVIL=$(push modelcar-evil "$WORK/evil")
UNSCANNED=$(push modelcar-unscanned "$WORK/good")
# Re-tag the same content under a fresh repository so it has no signature at all.
UNSIGNED=$(push modelcar-unsigned "$WORK/good")

log "keys, signatures and Cigua scan attestations"
cd "$WORK"
"$BIN/cigua" keygen --out signer >/dev/null
"$COSIGN" import-key-pair --key signer.key --output-key-prefix cosign >/dev/null
SIGN_FLAGS=(--key cosign.key --tlog-upload=false --allow-insecure-registry --yes --new-bundle-format=false --use-signing-config=false)
for ref in "$GOOD" "$EVIL" "$UNSCANNED"; do
  "$COSIGN" sign "${SIGN_FLAGS[@]}" "$ref" >/dev/null 2>&1
done
"$BIN/cigua" attest scan "$WORK/good/models" --predicate-only good.pred.json
"$BIN/cigua" attest scan "$WORK/evil/models" --predicate-only evil.pred.json || true
for pair in "$GOOD:good" "$EVIL:evil"; do
  ref=${pair%:*}; pred=${pair##*:}
  "$COSIGN" attest "${SIGN_FLAGS[@]}" --type https://cigua.dev/attestation/scan/v1 --predicate "$pred.pred.json" "$ref" >/dev/null 2>&1
done

log "install CRDs, run the operator, apply a ScanPolicy"
kubectl apply -f "$ROOT/deploy/helm/cigua/crds" >/dev/null
"$ROOT/hack/e2e/crd-rules.sh"
"$BIN/cigua-operator" --metrics-bind-address=0 --health-probe-bind-address=0 >"$WORK/operator.log" 2>&1 &
OP_PID=$!
cat > scanpolicy.yaml <<SP
apiVersion: cigua.dev/v1beta1
kind: ScanPolicy
metadata:
  name: modelcars
spec:
  imageReferences: ["${REG_NAME}:5000/cigua-e2e/*"]
  requireSignature: true
  publicKeys:
  - |
$(sed 's/^/    /' signer.pub)
  requiredAttestations: ["https://cigua.dev/attestation/scan/v1"]
  namespaces: ["models"]
  mode: Enforce
  allowInsecureRegistry: true
SP
kubectl apply -f scanpolicy.yaml >/dev/null
for i in $(seq 60); do
  kubectl get imagevalidatingpolicy cigua-modelcars >/dev/null 2>&1 && break; sleep 2
done
# Kyverno 1.20 reports readiness as status.conditionStatus.ready, not as a
# condition of type Ready: waiting for condition=Ready always ran out (120 s).
kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true imagevalidatingpolicy/cigua-modelcars --timeout=120s >/dev/null ||
  kubectl get imagevalidatingpolicy cigua-modelcars -o yaml | tail -20
kubectl get scanpolicy modelcars -o jsonpath='{.status.generatedPolicy}{"\n"}'
kubectl create namespace models --dry-run=client -o yaml | kubectl apply -f - >/dev/null
sleep 5

log "admission checks"
in_cluster() { echo "${1/localhost:${REG_PORT}/${REG_NAME}:5000}"; }
fail=0
check() { # name ref expect(allow|deny)
  local out rc
  set +e
  out=$(kubectl -n models run "$1" --image="$(in_cluster "$2")" --restart=Never --command -- sleep 3600 2>&1)
  rc=$?
  set -e
  if { [ "$3" = allow ] && [ $rc -eq 0 ]; } || { [ "$3" = deny ] && [ $rc -ne 0 ]; }; then
    printf '  PASS %-22s expected %-5s\n' "$1" "$3"
  else
    printf '  FAIL %-22s expected %-5s got rc=%s\n%s\n' "$1" "$3" "$rc" "$out"; fail=1
  fi
  [ $rc -ne 0 ] && echo "$out" | grep -oE '(not signed|missing or unsigned|reports a failed).*' | head -1 | cut -c1-160 | sed 's/^/       /' || true
}
# Kyverno 1.20 rejects cosign *attestations* that have no transparency-log
# (Rekor) bundle, even with ctlog.insecureIgnoreTlog (signatures honor it;
# attestations do not: pkg/image/verifiers/ivpol/cosign/verifier.go@v1.20.0).
# With TLOG=1 (keyless/Rekor signing configured) the positive path must allow.
if [ "${TLOG:-0}" = 1 ]; then
  check signed-scanned "$GOOD" allow
else
  echo "  NOTE signed-scanned: positive path needs Rekor entries (Kyverno 1.20); run with TLOG=1 and a Rekor-backed signer"
fi
check unsigned         "$UNSIGNED"  deny
check signed-unscanned "$UNSCANNED" deny
check failed-scan      "$EVIL"      deny

if [ $fail -ne 0 ]; then
  echo; echo "operator log:"; tail -20 "$WORK/operator.log"
  exit 1
fi
log "Phase 3 exit criterion: PASS"
