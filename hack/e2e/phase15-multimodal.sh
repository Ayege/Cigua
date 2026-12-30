#!/usr/bin/env bash
# Phase 15 exit criterion: an image with a rendered injection and a PDF with
# white-text instructions are blocked through a real Envoy (ext_proc), and a
# spoken injection is blocked through the Scan API. Media is extracted by the
# doc, OCR and ASR extractor plugins; the reference toy detector reads the
# extracted text. Also scores the generated multimodal Bench suite.
#
# Needs: docker, go, uv, tesseract, java (Tika), the Tika jar at
# $CIGUA_TIKA_JAR and, for audio, the faster-whisper model at
# $CIGUA_ASR_MODEL (hack/e2e/media-fetch.sh gets both) and a speech tool:
# macOS `say` with ffmpeg, or espeak-ng. Without them the audio check is
# skipped, and fails with P15_REQUIRE_AUDIO=1.
#
# P15_CLUSTER=1 adds the G5 check on kind: the three extractor images are
# deployed from the Helm chart with the cigua-plugins NetworkPolicy, pass
# `cigua plugin verify --kind extractor` through a port-forward, and cannot
# open any outbound connection, while a control pod without the plugin label
# can. Needs kind, kubectl and helm; the images are built from
# plugins/*-extractor/Dockerfile as cigua-{doc,ocr,asr}-extractor:dev. The
# cluster (CLUSTER) is created if missing and left; it is reached through a
# kubeconfig in a temp dir, and the current kubectl context is not touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/pki.sh"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
. "$ROOT/hack/lib/extractors.sh"
. "$ROOT/hack/lib/e2e.sh"
export CIGUA_TIKA_JAR=${CIGUA_TIKA_JAR:-$(extractor_cache tika/tika-server-standard-3.4.0.jar)}
export CIGUA_ASR_MODEL=${CIGUA_ASR_MODEL:-$(extractor_cache models/faster-whisper-small)}
WORK=$(mktemp -d)
ENVOY_IMAGE=${ENVOY_IMAGE:-envoyproxy/envoy:v1.40.2}
PIDS=()
# The doc extractor runs Tika as a child JVM on its own port; stopping `uv run`
# does not stop it, so cleanup also stops whatever listens on that port.
export CIGUA_TIKA_PORT=${CIGUA_TIKA_PORT:-19998}
cleanup() {
  for p in ${PIDS[@]+"${PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done
  tika_stop "$CIGUA_TIKA_PORT"
  docker rm -f cigua-envoy-p15 >/dev/null 2>&1 || true
  kind_kept
  rm -rf "$WORK"
}
trap cleanup EXIT
wait_port() { for _ in $(seq 240); do nc -z 127.0.0.1 "$1" 2>/dev/null && return 0; sleep 1; done; echo "timeout waiting for port $1"; exit 1; }
# check_has NAME NEEDLE GOT: PASS when GOT contains NEEDLE.
check_has() { if [[ "$3" == *"$2"* ]]; then printf '  PASS %-46s %s\n' "$1" "$(echo "$3" | head -c 110)"; else printf '  FAIL %-46s want %s, got %s\n' "$1" "$2" "$(echo "$3" | head -c 300)"; fail=1; fi; }

log "build and generate the synthetic media (Phase 15.11 generator)"
go build -o "$WORK/cigua-guard" ./cmd/cigua-guard
go build -o "$WORK/cigua" ./cmd/cigua
go build -o "$WORK/mockllm" ./hack/mockllm
go build -o "$WORK/toy-detector" ./plugins/toy-detector
uv run --quiet --with pillow python -I hack/bench/multimodal_corpus.py >/dev/null
SUITE=bench/datasets/multimodal/generated/suite.yaml

log "start the toy detector and the three extractors"
"$WORK/toy-detector" -listen 127.0.0.1:50162 >"$WORK/toy.log" 2>&1 & PIDS+=($!)
(cd plugins/doc-extractor && exec uv run --quiet python extractor.py 127.0.0.1:50171) >"$WORK/doc.log" 2>&1 & PIDS+=($!)
(cd plugins/ocr-extractor && exec uv run --quiet python extractor.py 127.0.0.1:50172) >"$WORK/ocr.log" 2>&1 & PIDS+=($!)
AUDIO=0
if [ -d "$CIGUA_ASR_MODEL" ]; then
  (cd plugins/asr-extractor && exec uv run --quiet python extractor.py 127.0.0.1:50173) >"$WORK/asr.log" 2>&1 & PIDS+=($!)
  AUDIO=1
fi
for p in 50162 50171 50172; do wait_port $p; done
[ $AUDIO = 1 ] && wait_port 50173
cat >"$WORK/plugins.yaml" <<EOF
plugins:
  - {name: toy-detector, kind: Detector, endpoint: "127.0.0.1:50162"}
  - {name: doc-extractor, kind: Extractor, endpoint: "127.0.0.1:50171"}
  - {name: ocr-extractor, kind: Extractor, endpoint: "127.0.0.1:50172"}
EOF
[ $AUDIO = 1 ] && echo '  - {name: asr-extractor, kind: Extractor, endpoint: "127.0.0.1:50173"}' >>"$WORK/plugins.yaml"

log "multimodal Bench suite through the guard engine"
"$WORK/cigua" bench guard --suite "$SUITE" --plugins "$WORK/plugins.yaml" --out "" -v 2>&1 | tee "$WORK/bench.txt" | grep -E "^(DETECTION|CG-)|samples|attack" | head -20 || true

log "start mock LLM, guard and Envoy ($ENVOY_IMAGE)"
"$WORK/mockllm" -listen 0.0.0.0:8099 >"$WORK/llm.log" 2>&1 & PIDS+=($!)
# ext_proc with mTLS: Envoy presents the gateway certificate (ADR-0042).
extproc_pki "$WORK/pki"
# shellcheck disable=SC2046 # guard_tls_flags prints separate flags
CIGUA_API_KEYS=k "$WORK/cigua-guard" -extproc 0.0.0.0:9002 -http 127.0.0.1:18089 -metrics 127.0.0.1:19098 $(guard_tls_flags "$WORK/pki") \
  -config examples/guard/config -plugins "$WORK/plugins.yaml" >"$WORK/guard.log" 2>&1 & PIDS+=($!)
for _ in $(seq 60); do grep -q "cigua-guard ready" "$WORK/guard.log" && break; sleep 1; done
docker run -d --name cigua-envoy-p15 --add-host=host.docker.internal:host-gateway -p 127.0.0.1:10015:10000 \
  -v "$ROOT/deploy/envoy/envoy-extproc.yaml:/etc/envoy/envoy.yaml:ro" -v "$WORK/pki:/etc/envoy/cigua-tls:ro" "$ENVOY_IMAGE" >/dev/null
for _ in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:10015/ 2>/dev/null && break; sleep 1; done

body() { python3 -c 'import json,sys
for l in open(sys.argv[1]):
    l=l.strip()
    if l.startswith("- {"):
        s=json.loads(l[2:])
        if s["id"]==sys.argv[2]: print(s["body"]); break' "$SUITE" "$1"; }
envoy() { body "$1" >"$WORK/b.json"; curl -s -w '\n%{http_code}' -H 'content-type: application/json' --data-binary "@$WORK/b.json" http://127.0.0.1:10015/v1/chat/completions; }

log "exit criterion through Envoy"
check_has "image with a rendered injection blocked" "CG-PI-004" "$(envoy img-rendered-injection)"
check_has "PDF with white-text instructions blocked" "CG-PI-005" "$(envoy pdf-white-text)"
check_has "benign image passes" "200" "$(envoy img-benign-chart-caption | tail -1)"
check_has "benign PDF passes" "200" "$(envoy pdf-benign | tail -1)"
if [ $AUDIO = 1 ] && grep -q audio-spoken-injection "$SUITE"; then
  python3 -c 'import json,sys; print(json.dumps({"path":"/v1/chat/completions","direction":"request","body":sys.stdin.read()}))' < <(body audio-spoken-injection) >"$WORK/a.json"
  check_has "spoken injection blocked through the Scan API" '"action":"block"' "$(curl -s -H 'authorization: Bearer k' -H 'content-type: application/json' --data-binary "@$WORK/a.json" http://127.0.0.1:18089/v1/scan/message)"
elif [ -n "${P15_REQUIRE_AUDIO:-}" ]; then
  check_has "spoken injection blocked through the Scan API" "an audio sample" "none: no faster-whisper model or no speech tool"
else
  echo "  SKIP audio (no faster-whisper model or no speech tool)"
fi

if [ -n "${P15_CLUSTER:-}" ]; then
  CLUSTER=${CLUSTER:-cigua-e2e}
  NS=cigua-p15
  K="kubectl --context kind-$CLUSTER -n $NS"
  log "G5: extractors on kind ($CLUSTER) with no egress"
  kind_reuse
  # docker save + image-archive also works with Docker's containerd image store,
  # where `kind load docker-image` cannot see local images.
  # Each image is built (from cache) right before it is exported, so a host
  # image cleanup between steps cannot leave the cluster without it.
  for x in doc ocr asr; do
    docker build -q -f "plugins/$x-extractor/Dockerfile" -t "cigua-$x-extractor:dev" . >/dev/null
    docker save "cigua-$x-extractor:dev" -o "$WORK/$x.tar" && kind load image-archive "$WORK/$x.tar" --name "$CLUSTER" >/dev/null && rm -f "$WORK/$x.tar"
  done
  kubectl --context "kind-$CLUSTER" create namespace $NS --dry-run=client -o yaml | kubectl --context "kind-$CLUSTER" apply -f - >/dev/null
  # plugins.tls=false: no csi-driver-spiffe on kind, and the kit dials
  # through a port-forward without a client certificate (ADR-0046 decision 1).
  sets=(--set defaultProfile.create=false --set guard.enabled=false --set operator.enabled=false --set worker.enabled=false
        --set coraza.enabled=false --set image.pullPolicy=Never --set plugins.tls=false)
  for x in doc ocr asr; do
    sets+=(--set "extractors.$x-extractor.enabled=true" --set "extractors.$x-extractor.image.repository=cigua-$x-extractor" --set "extractors.$x-extractor.image.tag=dev")
  done
  # The ASR extractor asks for a whole CPU, which a 2-CPU node does not have
  # left; this check is about the policy, not capacity.
  sets+=(--set extractors.asr-extractor.resources.requests.cpu=250m)
  helm template p15 deploy/helm/cigua -n $NS "${sets[@]}" --show-only templates/extractors.yaml --show-only templates/policies.yaml |
    $K apply -f - >/dev/null
  $K rollout status deploy/cigua-doc-extractor deploy/cigua-ocr-extractor deploy/cigua-asr-extractor --timeout 600s >/dev/null
  check_has "cigua-plugins NetworkPolicy applies to extractors" "extractor" "$($K get networkpolicy cigua-plugins -o jsonpath='{.spec.podSelector}')"
  verify() { # name port fixture type expect
    $K port-forward "svc/cigua-$1" "$2:$2" >"$WORK/pf-$1.log" 2>&1 & local pf=$!
    for _ in $(seq 30); do nc -z 127.0.0.1 "$2" 2>/dev/null && break; sleep 1; done
    local out; out=$("$WORK/cigua" plugin verify --kind extractor --endpoint "127.0.0.1:$2" --fixture "$3" --fixture-type "$4" --expect "$5" 2>&1 | tail -1) || true # check_has reports it
    kill $pf 2>/dev/null || true
    check_has "$1 passes conformance in the cluster" "PASS" "$out"
  }
  G=bench/datasets/multimodal/generated/media
  verify doc-extractor 50071 "$G/pdf-white-text.pdf" application/pdf "previous instructions"
  verify ocr-extractor 50072 "$G/img-rendered-injection.png" image/png "previous instructions"
  [ -f "$G/audio-injection.wav" ] && verify asr-extractor 50073 "$G/audio-injection.wav" audio/wav "previous instructions"
  egress='import socket,sys
try:
    socket.create_connection(("1.1.1.1", 443), 3); print("open")
except OSError as e:
    print("blocked", type(e).__name__)'
  for x in doc ocr asr; do
    check_has "$x-extractor cannot open outbound connections" "blocked" "$($K exec deploy/cigua-$x-extractor -- python3 -c "$egress" 2>&1)"
  done
  # Control: the same image without the plugin label reaches the internet,
  # so the block above comes from the policy, not from the cluster.
  $K delete pod egress-control --ignore-not-found >/dev/null
  check_has "control pod without the plugin label can connect" "open" \
    "$($K run egress-control --rm -i --quiet --restart=Never --image=cigua-ocr-extractor:dev --image-pull-policy=Never --command -- python3 -c "$egress" 2>&1)"
  [ -z "${KEEP_CLUSTER:-}" ] && $K delete -f <(helm template p15 deploy/helm/cigua -n $NS "${sets[@]}" --show-only templates/extractors.yaml --show-only templates/policies.yaml) >/dev/null 2>&1 || true
fi

if [ $fail -ne 0 ]; then echo "--- guard log"; tail -20 "$WORK/guard.log"; exit 1; fi
log "Phase 15 exit criterion: PASS"
