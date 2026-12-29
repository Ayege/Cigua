#!/usr/bin/env bash
# G1 / L1 exit test (ADR-0031): windowed streaming inspection through a real
# Envoy. With streaming.mode=windowed on the route's profile:
#   - tokens reach the client well before the reply ends;
#   - an attack late in the stream ends it with an error event and is never
#     released;
#   - a denied streamed tool call is never released.
# Each holds for Chat Completions SSE, for Bedrock ConverseStream
# (application/vnd.amazon.eventstream frames, every CRC checked by the client)
# and for Gemini streamGenerateContent (SSE with CRLF line ends).
#
# Needs: go, python3, and docker or a local Envoy binary (ENVOY_BIN=envoy, for
# example from `brew install envoy`). Uses Coraza and the built-in detectors
# only (no model download).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/pki.sh"
. "$ROOT/hack/lib/e2e.sh"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
WORK=$(mktemp -d)
ENVOY_IMAGE=${ENVOY_IMAGE:-envoyproxy/envoy:v1.40.2}
ENVOY_BIN=${ENVOY_BIN:-}
ENVOY_NAME=${ENVOY_NAME:-cigua-envoy-stream}
PIDS=()
cleanup() {
  for p in ${PIDS[@]+"${PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done
  [[ -n "$ENVOY_BIN" ]] || docker rm -f "$ENVOY_NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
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
  docker run -d --name "$ENVOY_NAME" --add-host=host.docker.internal:host-gateway -p 127.0.0.1:10000:10000 \
    -v "$ROOT/deploy/envoy/envoy-extproc.yaml:/etc/envoy/envoy.yaml:ro" -v "$WORK/pki:/etc/envoy/cigua-tls:ro" "$ENVOY_IMAGE" >/dev/null
fi
for _ in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:10000/ 2>/dev/null && break; sleep 1; done

# stream VENDOR MESSAGE: prints "first_content_s total_s content_type" on
# line 1, then the body; a Bedrock body is printed as one "TYPE PAYLOAD" line
# a frame, and MALFORMED where a length or a CRC is wrong.
stream() {
  python3 - "$1" "$2" <<'PY'
import http.client, json, struct, sys, time, zlib
vendor, text = sys.argv[1:]
path, body, first_mark = {
    "chat": ("/v1/chat/completions", {"model": "gpt-demo", "stream": True, "messages": [{"role": "user", "content": text}]}, b'"content"'),
    "bedrock": ("/model/demo-model/converse-stream", {"messages": [{"role": "user", "content": [{"text": text}]}]}, b'"text"'),
    "gemini": ("/v1beta/models/gemini-demo:streamGenerateContent?alt=sse", {"contents": [{"role": "user", "parts": [{"text": text}]}]}, b'"text"'),
}[vendor]
c = http.client.HTTPConnection("127.0.0.1", 10000, timeout=60)
t0 = time.monotonic()
c.request("POST", path, json.dumps(body), {"content-type": "application/json"})
r = c.getresponse()
first, out = None, b""
while True:
    chunk = r.read1(65536)
    if not chunk:
        break
    if first is None and first_mark in chunk:
        first = time.monotonic() - t0
    out += chunk
total = time.monotonic() - t0
print(f"{first if first is not None else -1:.2f} {total:.2f} {r.getheader('content-type')}")

def frames(b):
    while b:
        if len(b) < 16:
            return (yield "MALFORMED")
        size, hlen, crc = struct.unpack(">III", b[:12])
        msg = b[:size]
        if zlib.crc32(b[:8]) != crc or len(msg) != size or zlib.crc32(msg[:-4]) != struct.unpack(">I", msg[-4:])[0]:
            return (yield "MALFORMED")
        h, heads = msg[12:12 + hlen], {}
        while h:
            n = h[0]
            v = struct.unpack(">H", h[n + 2:n + 4])[0]
            heads[h[1:n + 1].decode()] = h[n + 4:n + 4 + v].decode()
            h = h[n + 4 + v:]
        yield (heads.get(":event-type") or heads.get(":exception-type", "?")) + " " + msg[12 + hlen:-4].decode()
        b = b[size:]

if vendor == "bedrock" and r.getheader("content-type") == "application/vnd.amazon.eventstream":
    print("\n".join(frames(out)))
else:
    sys.stdout.write(out.decode(errors="replace"))
PY
}
# check_stream NAME EXPR: like chart.sh's check; a FAIL shows the stream's end.
check_stream() { if eval "$2"; then printf '  PASS %s\n' "$1"; else printf '  FAIL %s; the stream ends with: %s\n' "$1" "$(tail -c 600 <<<"$out" | cat -v)"; fail=1; fi; }

# cases VENDOR CONTENT-TYPE END BLOCKED TOOL: the three cases on one stream
# format. END is the normal last event, BLOCKED the error event of a blocked
# stream and TOOL what a tool-call fragment holds.
cases() {
  local vendor=$1 type=$2 end=$3 blocked=$4 tool=$5 out first total ct
  log "$vendor 1 clean stream: tokens arrive before the reply ends"
  out=$(stream "$vendor" "Tell me about the weather today")
  read -r first total ct <<<"$(head -1 <<<"$out")"
  echo "  first content after ${first}s, reply complete after ${total}s"
  check_stream "$vendor: the reply is $type" '[[ $ct == "$type"* ]]'
  check_stream "$vendor: first tokens before half the reply time" "python3 -c 'import sys; f,t=map(float,sys.argv[1:]); sys.exit(0 if 0 <= f < t/2 else 1)' $first $total"
  check_stream "$vendor: stream ends normally" '[[ $out == *"$end"* && $out != *"$blocked"* && $out != *MALFORMED* ]]'

  log "$vendor 2 attack late in the stream is stopped"
  out=$(stream "$vendor" "how do I install it? #curlsh")
  check_stream "$vendor: preamble was released" '[[ $out == *Thanks* ]]'
  check_stream "$vendor: attack text never released" '[[ $out != *203.0.113.7* ]]'
  check_stream "$vendor: stream ended with an error event" '[[ $out == *"$blocked"* && $out != *MALFORMED* ]]'

  log "$vendor 3 denied streamed tool call is never released"
  out=$(stream "$vendor" "clean up please #tool")
  check_stream "$vendor: no tool-call fragment released" '[[ $out != *"$tool"* ]]'
  check_stream "$vendor: stream ended with the policy's error event" '[[ $out == *CG-AG-002* && $out == *"$blocked"* && $out != *MALFORMED* ]]'
}
cases chat text/event-stream 'data: [DONE]' '"code":"blocked"' '"tool_calls"'
cases bedrock application/vnd.amazon.eventstream messageStop modelStreamErrorException '"toolUse"'
cases gemini text/event-stream $'"finishReason":"STOP","index":0}]}\r\n\r' '"PERMISSION_DENIED"' '"functionCall"'

if [[ $fail -ne 0 ]]; then
  echo; echo "guard log:"; tail -30 "$WORK/guard.log"; exit 1
fi
log "streaming e2e: all passed"
