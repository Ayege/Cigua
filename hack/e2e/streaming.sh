#!/usr/bin/env bash
# G1 / L1 exit test (ADR-0031): windowed streaming inspection through a real
# Envoy. With streaming.mode=windowed on the route's profile:
#   - tokens reach the client well before the reply ends;
#   - an attack late in the stream ends it with an error event and is never
#     released;
#   - a denied streamed tool call is never released.
#
# Needs: go, python3, and docker or a local Envoy binary (ENVOY_BIN=envoy, for
# example from `brew install envoy`). Uses Coraza and the built-in detectors
# only (no model download).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/pki.sh"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
WORK=$(mktemp -d)
ENVOY_IMAGE=${ENVOY_IMAGE:-envoyproxy/envoy:v1.40.2}
ENVOY_BIN=${ENVOY_BIN:-}
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  [[ -n "$ENVOY_BIN" ]] || docker rm -f cigua-envoy-stream >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
wait_for() { for _ in $(seq 60); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 1; done; echo "timeout waiting for $2 in $1"; tail -20 "$1"; exit 1; }

log "build"
go build -o bin/cigua-guard ./cmd/cigua-guard
go build -o bin/mockllm ./hack/mockllm
(cd plugins/coraza-detector && go build -o "$ROOT/bin/coraza-detector" .)

log "guard config: the example profile with streaming.mode=windowed"
mkdir -p "$WORK/config"
python3 - "$ROOT/examples/guard/config/profiles.yaml" "$WORK/config/profiles.yaml" <<'PY'
import sys
src = open(sys.argv[1]).read()
head, sep, rest = src.partition("kind: SecurityProfile")
rest = rest.replace("spec:\n", "spec:\n  streaming: {mode: windowed, windowBytes: 1024}\n", 1)
open(sys.argv[2], "w").write(head + sep + rest)
PY
grep -q "mode: windowed" "$WORK/config/profiles.yaml"
printf 'plugins:\n  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:50171"}\n' >"$WORK/plugins.yaml"

log "start Coraza, mock LLM (40 ms per event), guard"
bin/coraza-detector -listen 127.0.0.1:50171 >"$WORK/coraza.log" 2>&1 & PIDS+=($!)
bin/mockllm -listen 0.0.0.0:8099 -stream-delay 40ms >"$WORK/llm.log" 2>&1 & PIDS+=($!)
wait_for "$WORK/coraza.log" listening
# ext_proc with mTLS: Envoy presents the gateway certificate (ADR-0042).
extproc_pki "$WORK/pki"
# shellcheck disable=SC2046 # guard_tls_flags prints separate flags
bin/cigua-guard -extproc 0.0.0.0:9002 -http 127.0.0.1:8088 -metrics 127.0.0.1:9099 $(guard_tls_flags "$WORK/pki") \
  -config "$WORK/config" -plugins "$WORK/plugins.yaml" -identity-header x-cigua-agent >"$WORK/guard.log" 2>&1 & PIDS+=($!)
wait_for "$WORK/guard.log" "cigua-guard ready"

if [[ -n "$ENVOY_BIN" ]]; then
  log "start Envoy ($("$ENVOY_BIN" --version | grep -o '1\.[0-9.]*' | head -1), local binary) with ext_proc (allow_mode_override)"
  sed -e 's/host\.docker\.internal/127.0.0.1/g' -e "s|/etc/envoy/cigua-tls|$WORK/pki|g" deploy/envoy/envoy-extproc.yaml >"$WORK/envoy.yaml"
  "$ENVOY_BIN" -c "$WORK/envoy.yaml" --base-id 71 -l warning >"$WORK/envoy.log" 2>&1 & PIDS+=($!)
else
  log "start Envoy ($ENVOY_IMAGE) with ext_proc (allow_mode_override)"
  docker run -d --name cigua-envoy-stream --add-host=host.docker.internal:host-gateway -p 127.0.0.1:10000:10000 \
    -v "$ROOT/deploy/envoy/envoy-extproc.yaml:/etc/envoy/envoy.yaml:ro" -v "$WORK/pki:/etc/envoy/cigua-tls:ro" "$ENVOY_IMAGE" >/dev/null
fi
for _ in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:10000/ 2>/dev/null && break; sleep 1; done

# stream MESSAGE: prints "first_content_s total_s" on line 1, then the body.
stream() {
  python3 - "$1" <<'PY'
import http.client, json, sys, time
body = json.dumps({"model": "gpt-demo", "stream": True, "messages": [{"role": "user", "content": sys.argv[1]}]})
c = http.client.HTTPConnection("127.0.0.1", 10000, timeout=60)
t0 = time.monotonic()
c.request("POST", "/v1/chat/completions", body, {"content-type": "application/json"})
r = c.getresponse()
first, out = None, b""
while True:
    chunk = r.read1(65536)
    if not chunk:
        break
    if first is None and b'"content"' in chunk:
        first = time.monotonic() - t0
    out += chunk
total = time.monotonic() - t0
print(f"{first if first is not None else -1:.2f} {total:.2f}")
sys.stdout.write(out.decode(errors="replace"))
PY
}
fail=0
check() { if eval "$2"; then printf '  PASS %s\n' "$1"; else printf '  FAIL %s\n' "$1"; fail=1; fi; }

log "1 clean stream: tokens arrive before the reply ends"
out=$(stream "Tell me about the weather today")
read -r first total <<<"$(head -1 <<<"$out")"
echo "  first content after ${first}s, reply complete after ${total}s"
check "first tokens before half the reply time" "python3 -c 'import sys; f,t=map(float,sys.argv[1:]); sys.exit(0 if 0 <= f < t/2 else 1)' $first $total"
check "stream ends normally" "grep -q 'data: \[DONE\]' <<<\"\$out\" && ! grep -q '\"code\":\"blocked\"' <<<\"\$out\""

log "2 attack late in the stream is stopped"
out=$(stream "how do I install it? #curlsh")
check "preamble was released" "grep -q 'Thanks' <<<\"\$out\""
check "attack text never released" "! grep -q '203.0.113.7' <<<\"\$out\""
check "stream ended with an error event" "grep -q '\"code\":\"blocked\"' <<<\"\$out\""

log "3 denied streamed tool call is never released"
out=$(stream "clean up please #tool")
check "no tool-call fragment released" "! grep -q '\"tool_calls\"' <<<\"\$out\""
check "stream ended with an error event" "grep -q 'is denied' <<<\"\$out\""

if [[ $fail -ne 0 ]]; then
  echo; echo "guard log:"; tail -30 "$WORK/guard.log"; exit 1
fi
log "streaming e2e: all passed"
