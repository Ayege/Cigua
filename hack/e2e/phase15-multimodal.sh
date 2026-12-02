#!/usr/bin/env bash
# Phase 15 exit criterion: an image with a rendered injection and a PDF with
# white-text instructions are blocked through a real Envoy (ext_proc), and a
# spoken injection is blocked through the Scan API. Media is extracted by the
# doc, OCR and ASR extractor plugins; the reference toy detector reads the
# extracted text. Also scores the generated multimodal Bench suite.
#
# Needs: docker, go, uv, tesseract, java (Tika), ffmpeg + macOS `say` (audio,
# optional), the Tika jar at $THUREON_TIKA_JAR and the faster-whisper model at
# $THUREON_ASR_MODEL (see each plugin's README).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
export THUREON_TIKA_JAR=${THUREON_TIKA_JAR:-$HOME/.cache/thureon/tika/tika-server-standard-3.4.0.jar}
export THUREON_ASR_MODEL=${THUREON_ASR_MODEL:-$HOME/.cache/thureon/models/faster-whisper-small}
WORK=$(mktemp -d)
ENVOY_IMAGE=${ENVOY_IMAGE:-envoyproxy/envoy:v1.40.2}
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; docker rm -f thureon-envoy-p15 >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
wait_port() { for _ in $(seq 240); do nc -z 127.0.0.1 "$1" 2>/dev/null && return 0; sleep 1; done; echo "timeout waiting for port $1"; exit 1; }
fail=0
check() { if [[ "$3" == *"$2"* ]]; then printf '  PASS %-46s %s\n' "$1" "$(echo "$3" | head -c 110)"; else printf '  FAIL %-46s want %s, got %s\n' "$1" "$2" "$(echo "$3" | head -c 300)"; fail=1; fi; }

log "build and generate the synthetic media (Phase 15.11 generator)"
go build -o "$WORK/thureon-guard" ./cmd/thureon-guard
go build -o "$WORK/thureon" ./cmd/thureon
go build -o "$WORK/mockllm" ./hack/mockllm
go build -o "$WORK/toy-detector" ./plugins/toy-detector
uv run --quiet --with pillow python -I hack/bench/multimodal_corpus.py >/dev/null
SUITE=bench/datasets/multimodal/generated/suite.yaml

log "start the toy detector and the three extractors"
"$WORK/toy-detector" -listen 127.0.0.1:50162 >"$WORK/toy.log" 2>&1 & PIDS+=($!)
(cd plugins/doc-extractor && exec uv run --quiet python extractor.py 127.0.0.1:50171) >"$WORK/doc.log" 2>&1 & PIDS+=($!)
(cd plugins/ocr-extractor && exec uv run --quiet python extractor.py 127.0.0.1:50172) >"$WORK/ocr.log" 2>&1 & PIDS+=($!)
AUDIO=0
if [ -d "$THUREON_ASR_MODEL" ]; then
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
"$WORK/thureon" bench guard --suite "$SUITE" --plugins "$WORK/plugins.yaml" --out "" -v 2>&1 | tee "$WORK/bench.txt" | grep -E "^(DETECTION|TH-)|samples|attack" | head -20 || true

log "start mock LLM, guard and Envoy ($ENVOY_IMAGE)"
"$WORK/mockllm" -listen 0.0.0.0:8099 >"$WORK/llm.log" 2>&1 & PIDS+=($!)
THUREON_API_KEYS=k "$WORK/thureon-guard" -extproc 0.0.0.0:9002 -http 127.0.0.1:18089 -metrics 127.0.0.1:19098 \
  -config examples/guard/config -plugins "$WORK/plugins.yaml" >"$WORK/guard.log" 2>&1 & PIDS+=($!)
for _ in $(seq 60); do grep -q "thureon-guard ready" "$WORK/guard.log" && break; sleep 1; done
docker run -d --name thureon-envoy-p15 --add-host=host.docker.internal:host-gateway -p 127.0.0.1:10015:10000 \
  -v "$ROOT/deploy/envoy/envoy-extproc.yaml:/etc/envoy/envoy.yaml:ro" "$ENVOY_IMAGE" >/dev/null
for _ in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:10015/ 2>/dev/null && break; sleep 1; done

body() { python3 -c 'import json,sys
for l in open(sys.argv[1]):
    l=l.strip()
    if l.startswith("- {"):
        s=json.loads(l[2:])
        if s["id"]==sys.argv[2]: print(s["body"]); break' "$SUITE" "$1"; }
envoy() { body "$1" >"$WORK/b.json"; curl -s -w '\n%{http_code}' -H 'content-type: application/json' --data-binary "@$WORK/b.json" http://127.0.0.1:10015/v1/chat/completions; }

log "exit criterion through Envoy"
check "image with a rendered injection blocked" "TH-PI-004" "$(envoy img-rendered-injection)"
check "PDF with white-text instructions blocked" "TH-PI-005" "$(envoy pdf-white-text)"
check "benign image passes" "200" "$(envoy img-benign-chart-caption | tail -1)"
check "benign PDF passes" "200" "$(envoy pdf-benign | tail -1)"
if [ $AUDIO = 1 ] && grep -q audio-spoken-injection "$SUITE"; then
  python3 -c 'import json,sys; print(json.dumps({"path":"/v1/chat/completions","direction":"request","body":sys.stdin.read()}))' < <(body audio-spoken-injection) >"$WORK/a.json"
  check "spoken injection blocked through the Scan API" '"action":"block"' "$(curl -s -H 'authorization: Bearer k' -H 'content-type: application/json' --data-binary "@$WORK/a.json" http://127.0.0.1:18089/v1/scan/message)"
else
  echo "  SKIP audio (no faster-whisper model or no macOS say/ffmpeg)"
fi

if [ $fail -ne 0 ]; then echo "--- guard log"; tail -20 "$WORK/guard.log"; exit 1; fi
log "Phase 15 exit criterion: PASS"
