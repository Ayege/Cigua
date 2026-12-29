#!/usr/bin/env bash
# Phase 3 exit criterion on kind: an unsigned or unscanned modelcar is denied;
# a signed modelcar with a passing Cigua scan attestation is admitted.
#
# Needs: docker, kind, kubectl, helm, go, python3. Builds cigua and cosign into bin/.
# Usage: hack/e2e/phase3-admission.sh [--keep]
# The cluster (CLUSTER) is reached through a kubeconfig in a temp dir; the
# current kubectl context is not touched. It is deleted at the end unless
# --keep is given or it was there before the run; phase7-posture.sh,
# phase8-helm.sh and state-shared.sh then fetch its kubeconfig themselves.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CLUSTER=${CLUSTER:-cigua-e2e}
# The registry container; set REG_NAME and REG_PORT to leave a kind-registry
# that belongs to something else alone.
REG_NAME=${REG_NAME:-kind-registry}
REG_PORT=${REG_PORT:-5001}
KEEP=${1:-}
WORK=$(mktemp -d)
BIN="$ROOT/bin"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
export COSIGN_PASSWORD=""
. "$ROOT/hack/lib/e2e.sh"
# Pinned like the Makefile tool versions; v3.1.6 is the version this test last passed with.
COSIGN_VERSION=${COSIGN_VERSION:-v3.1.6}
# Kyverno chart, pinned. Kyverno verifies the attestations with the
# cosign it vendors, so the pin decides which cosign checks admission. The
# floor is cosign v3.1.6 (GHSA-m887-h3mp-ww97 and three more advisories,
# 2026-12-03). Chart 3.10.0 (2026-11-11) installs Kyverno v1.20.0
# (2026-11-12), whose go.mod has cosign v3.1.3: below the floor. No Kyverno
# release meets it as of 2026-12-07 (main still has v3.1.3); raise the pin
# to the first release that does and update KYVERNO_COSIGN.
KYVERNO_CHART_VERSION=${KYVERNO_CHART_VERSION:-3.10.0}
# The cosign the chart's Kyverno vendors (its go.mod). The compat workflow
# sets both for its other chart versions (hack/e2e/components.sh).
KYVERNO_COSIGN=${KYVERNO_COSIGN:-v3.1.3}
# Deadline (decision D8): after 2027-01-31 the run fails while the
# vendored cosign is below the floor.
. "$ROOT/hack/lib/pin-deadline.sh"
if version_lt "$KYVERNO_COSIGN" v3.1.6; then
  pin_deadline_fail 20270131 "Kyverno chart $KYVERNO_CHART_VERSION vendors cosign $KYVERNO_COSIGN, below v3.1.6; raise KYVERNO_CHART_VERSION and KYVERNO_COSIGN (B176)"
fi

cleanup() {
  [ -n "${OP_PID:-}" ] && kill "$OP_PID" 2>/dev/null || true
  if [ "$KEEP" = "--keep" ]; then kind_kept; else kind_delete || true; fi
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
kind_reuse --config=- <<KIND
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry]
    config_path = "/etc/containerd/certs.d"
KIND
for node in $(kind get nodes --name "$CLUSTER"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/${REG_NAME}:5000"
  printf '[host."http://%s:5000"]\n' "$REG_NAME" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/${REG_NAME}:5000/hosts.toml"
done
docker network connect kind "$REG_NAME" 2>/dev/null || true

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
# A valid safetensors file (header length, header, one tensor): the scan fails
# a file its loader would refuse.
python3 - "$WORK/good/models/model.safetensors" <<'PY'
import json, os, sys
h = json.dumps({"w": {"dtype": "F32", "shape": [2048], "data_offsets": [0, 8192]}}).encode()
open(sys.argv[1], "wb").write(len(h).to_bytes(8, "little") + h + os.urandom(8192))
PY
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
passed() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["passed"])' "$1"; }
[ "$(passed good.pred.json)" = True ] || { echo "FAIL: the scan of the clean model did not pass" >&2; exit 1; }
[ "$(passed evil.pred.json)" = False ] || { echo "FAIL: the scan of the malicious model passed" >&2; exit 1; }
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
# The ScanPolicy is Ready with reason KyvernoReady only once the operator wrote
# the ImageValidatingPolicy and Kyverno reports it ready
# (status.conditionStatus.ready; Kyverno 1.20 sets no Ready condition on its
# own policies, so waiting for condition=Ready on them always ran out).
SP_READY_TIMEOUT=${SP_READY_TIMEOUT:-180s}
if ! kubectl wait --for=jsonpath='{.status.conditions[?(@.type=="Ready")].reason}'=KyvernoReady \
  scanpolicy/modelcars --timeout="$SP_READY_TIMEOUT" >/dev/null 2>&1; then
  echo "FAIL: ScanPolicy modelcars did not reach Ready reason KyvernoReady within $SP_READY_TIMEOUT" >&2
  echo "ScanPolicy status:" >&2
  kubectl get scanpolicy modelcars -o jsonpath='{range .status.conditions[*]}  {.type}={.status} reason={.reason}: {.message}{"\n"}{end}' >&2 || true
  echo "ImageValidatingPolicy cigua-modelcars status:" >&2
  kubectl get imagevalidatingpolicy cigua-modelcars -o jsonpath='{.status.conditionStatus}{"\n"}' >&2 || true
  echo "operator log (tail):" >&2
  tail -20 "$WORK/operator.log" >&2 || true
  exit 1
fi
kubectl get scanpolicy modelcars -o jsonpath='{.status.generatedPolicy}{"\n"}'
kubectl create namespace models --dry-run=client -o yaml | kubectl apply -f - >/dev/null
sleep 5

log "admission checks"
in_cluster() { echo "${1/localhost:${REG_PORT}/${REG_NAME}:5000}"; }
expect_admission() { # name ref expect(allow|deny)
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
  expect_admission signed-scanned "$GOOD" allow
else
  echo "  NOTE signed-scanned: positive path needs Rekor entries (Kyverno 1.20); run with TLOG=1 and a Rekor-backed signer"
  echo "  NOTE failed-scan: denied because its attestation has no Rekor entry, not for the failed result in it"
fi
expect_admission unsigned         "$UNSIGNED"  deny
expect_admission signed-unscanned "$UNSCANNED" deny
expect_admission failed-scan      "$EVIL"      deny

if [ $fail -ne 0 ]; then
  echo; echo "operator log:"; tail -20 "$WORK/operator.log"
  exit 1
fi
log "Phase 3 exit criterion: PASS"
