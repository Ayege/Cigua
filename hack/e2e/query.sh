#!/usr/bin/env bash
# M1 exit test (ADR-0028, ADR-0029): a blocked request is queryable within
# 5 seconds, through both paths:
#   local:   cigua-guard -store-dir        -> cigua findings --api guard
#   cluster: cigua-guard K_SINK=worker -> cigua-worker -store-dir -> cigua findings --api worker
# Needs: go, curl, python3. No detector plugins: the built-in rules and the
# AgentPolicy decide, so the test is deterministic.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
WORK=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail=0
check() { if [ "$2" = "$3" ]; then printf '  PASS %-56s %s\n' "$1" "$3"; else printf '  FAIL %-56s want %s, got %s\n' "$1" "$2" "$3"; fail=1; fi; }
wait_http() { for _ in $(seq 100); do curl -sf "$1" >/dev/null 2>&1 && return 0; sleep 0.2; done; echo "timeout: $1"; exit 1; }

log "build"
go build -o "$WORK/cigua" ./cmd/cigua
go build -o "$WORK/cigua-guard" ./cmd/cigua-guard
go build -o "$WORK/cigua-worker" ./cmd/cigua-worker
echo 'plugins: []' >"$WORK/plugins.yaml"

block_and_find() { # name guard-api query-api
  local name=$1 gapi=$2 qapi=$3 start found=no elapsed
  local body='{"path":"/mcp","agent":"spiffe://local/developer","session":"e2e-1","body":"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_records\",\"arguments\":{\"table\":\"customers\"}}}"}'
  start=$(python3 -c 'import time; print(time.time())')
  local resp
  resp=$(curl -s -H 'authorization: Bearer apptok' -d "$body" "$gapi/v1/scan/message") || return 1
  action=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["action"])' <<<"$resp")
  check "$name: denied tool call is blocked" block "$action"
  for _ in $(seq 50); do
    out=$(CIGUA_QUERY_KEY=qtok "$WORK/cigua" findings --api "$qapi" --format csv --columns detection,tool 'detection:CG-AG-002 tool:delete_records since:5m' 2>/dev/null || true)
    if grep -q 'CG-AG-002,delete_records' <<<"$out"; then found=yes; break; fi
    sleep 0.1
  done
  elapsed=$(python3 -c "import time; print('%.2f' % (time.time()-$start))")
  check "$name: finding queryable" yes "$found"
  check "$name: within 5 seconds" yes "$(python3 -c "print('yes' if $elapsed < 5 else 'no')")"
  printf '       (block to queryable: %ss)\n' "$elapsed"
  dec=$(CIGUA_QUERY_KEY=qtok "$WORK/cigua" decisions --api "$qapi" --format csv --columns kind,action,tool,session 'kind:tool_call action:block session:e2e-1 since:5m')
  check "$name: decision recorded with session" yes "$(grep -q 'tool_call,block,delete_records,e2e-1' <<<"$dec" && echo yes || echo no)"
  check "$name: argument values are not stored" no "$(CIGUA_QUERY_KEY=qtok "$WORK/cigua" decisions --api "$qapi" --format json 'since:5m' | grep -q customers && echo yes || echo no)"
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'authorization: Bearer apptok' "$qapi/v1/findings")
  # 403 where the key is a known application key, 401 where it is unknown.
  check "$name: an application key cannot search" refused "$([ "$code" = 403 ] || [ "$code" = 401 ] && echo refused || echo "$code")"
}

# The application key is bound to the agent and to task e2e-1: the guard
# takes the session from the key, not from the body (ADR-0044).
APPKEY="app=apptok@spiffe://local/developer#e2e-1"

log "local path: cigua-guard -store-dir"
CIGUA_API_KEYS="$APPKEY" CIGUA_QUERY_KEYS=qtok "$WORK/cigua-guard" -extproc 127.0.0.1:19402 -http 127.0.0.1:18488 -metrics 127.0.0.1:19499 \
  -config examples/guard/config -plugins "$WORK/plugins.yaml" -store-dir "$WORK/guard-store" >"$WORK/guard1.log" 2>&1 & PIDS+=($!)
wait_http http://127.0.0.1:18488/healthz
block_and_find local http://127.0.0.1:18488 http://127.0.0.1:18488

log "cluster path: guard -> CloudEvents -> worker store"
CIGUA_QUERY_KEYS=qtok "$WORK/cigua-worker" -listen 127.0.0.1:18490 -store-dir "$WORK/worker-store" >"$WORK/worker.log" 2>&1 & PIDS+=($!)
wait_http http://127.0.0.1:18490/healthz
K_SINK=http://127.0.0.1:18490/ CIGUA_API_KEYS="$APPKEY" "$WORK/cigua-guard" -extproc 127.0.0.1:19403 -http 127.0.0.1:18489 -metrics 127.0.0.1:19498 \
  -config examples/guard/config -plugins "$WORK/plugins.yaml" >"$WORK/guard2.log" 2>&1 & PIDS+=($!)
wait_http http://127.0.0.1:18489/healthz
block_and_find bus http://127.0.0.1:18489 http://127.0.0.1:18490

if [ $fail -ne 0 ]; then tail -20 "$WORK"/guard1.log "$WORK"/worker.log "$WORK"/guard2.log; exit 1; fi
log "query e2e: PASS"
