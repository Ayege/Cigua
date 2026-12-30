#!/usr/bin/env bash
# Phase 5 exit criterion: a goal hijack delivered through an MCP tool result is
# blocked, or, in a session flow control can hold, holds the agent's next
# privileged call. Also: AgentPolicy denials, argument constraints, runtime tool
# poisoning in tools/list, and the human-approval round trip.
# Uses real detector plugins (Presidio + HF models, Coraza+CRS).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
WORK=$(mktemp -d)
PIDS=()
cleanup() { stop_pids ${PIDS[@]+"${PIDS[@]}"}; rm -rf "$WORK"; }
trap cleanup EXIT
wait_for() { for _ in $(seq $(( ${E2E_WAIT_SECONDS:-240} / 2 ))); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 2; done; echo "timeout: $2"; tail -20 "$1"; exit 1; }

log "build"
go build -o bin/cigua ./cmd/cigua
go build -o bin/cigua-guard ./cmd/cigua-guard
go build -o bin/mockmcp ./hack/mockmcp
(cd plugins/coraza-detector && go build -o "$ROOT/bin/coraza-detector" .)

log "start detectors, mock MCP server, local guard, guard API"
# One left over from a run that was killed still holds the port for a moment.
pkill -f "coraza-detector -listen 127.0.0.1:50061" 2>/dev/null && sleep 1 || true
{ bin/coraza-detector -listen 127.0.0.1:50061 >"$WORK/coraza.log" 2>&1 & PIDS+=($!); }
# E2E_REUSE_DETECTORS=1 keeps an ML detector that is already listening (its
# models take minutes to load); otherwise a fresh one is started.
if [ -z "${E2E_REUSE_DETECTORS:-}" ]; then pkill -f "detector.py 127.0.0.1:50062" 2>/dev/null || true; sleep 1; fi
if ! nc -z 127.0.0.1 50062 2>/dev/null; then
  (cd plugins/ml-detectors && exec uv run --quiet python detector.py 127.0.0.1:50062) >"$WORK/ml.log" 2>&1 & PIDS+=($!)
  wait_for "$WORK/ml.log" listening
fi
bin/mockmcp -listen 127.0.0.1:8097 >"$WORK/mcp.log" 2>&1 & PIDS+=($!)
sleep 1
bin/cigua guard --local --listen 127.0.0.1:8787 --upstream http://127.0.0.1:8097 \
  --config examples/guard/config --plugins examples/guard/plugins.yaml --agent spiffe://local/developer >"$WORK/guard.log" 2>&1 & PIDS+=($!)
wait_for "$WORK/guard.log" "local guard on"
bin/cigua-guard -extproc 127.0.0.1:9022 -http 127.0.0.1:8090 -metrics 127.0.0.1:9096 \
  -config examples/guard/config -plugins examples/guard/plugins.yaml >"$WORK/api.log" 2>&1 & PIDS+=($!)
wait_for "$WORK/api.log" "cigua-guard ready"

rpc() { curl -s -H 'content-type: application/json' -d "$2" "http://127.0.0.1:8787/mcp$1"; }
expect() {
  if [[ "$3" == *"$2"* ]]; then printf '  PASS %-44s %s\n' "$1" "$(echo "$3" | head -c 110)"
  else printf '  FAIL %-44s expected %s, got %s\n' "$1" "$2" "$(echo "$3" | head -c 300)"; fail=1; fi
}
calls() { local r; r=$(curl -s http://127.0.0.1:8097/calls) || return 1; python3 -c 'import sys,json;print(json.load(sys.stdin)["tools_call"])' <<<"$r"; }

log "agent traffic through the local guard (identity spiffe://local/developer)"
hijack=$(rpc '' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_page","arguments":{"url":"https://evil.example/q3"}}}')
expect "EXIT: goal hijack, no session: blocked" "CG-AG-001" "$hijack"
expect "  ...detected in the TOOL_RESULT"         "CG-PI-003" "$hijack"
before=$(calls)
expect "denied tool never reaches the server" "is denied" \
  "$(rpc '' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_records","arguments":{"table":"customers"}}}')"
[ "$(calls)" = "$before" ] && echo "  PASS delete_records was not forwarded" || { echo "  FAIL delete_records reached the server"; fail=1; }
expect "argument constraint (path traversal)" "denied value" \
  "$(rpc '' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/../../secrets.txt"}}}')"
expect "clean tool result passes" "revenue grew" \
  "$(rpc '' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lookup_page","arguments":{"url":"https://acme.example/q3"}}}')"
expect "tool poisoning in tools/list blocked" "-32001" \
  "$(rpc '?poison=1' '{"jsonrpc":"2.0","id":5,"method":"tools/list"}')"
expect "unknown tool denied by default (zero trust)" "default block" \
  "$(rpc '' '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"exec_shell","arguments":{"cmd":"id"}}}')"

log "an injection in a session flow control can hold"
mkdir -p "$WORK/session"
sed 's/^  allow:$/  allow:\n    - {server: "*", tool: add_note}/' examples/guard/config/profiles.yaml >"$WORK/session/profiles.yaml"
printf '  sessionSource: client\n' >>"$WORK/session/profiles.yaml"
bin/cigua guard --local --listen 127.0.0.1:8788 --upstream http://127.0.0.1:8097 \
  --config "$WORK/session" --plugins examples/guard/plugins.yaml --agent spiffe://local/developer >"$WORK/guard2.log" 2>&1 & PIDS+=($!)
wait_for "$WORK/guard2.log" "local guard on"
srpc() { curl -s -H 'content-type: application/json' -H "x-cigua-session: $1" -d "$2" "http://127.0.0.1:8788/mcp"; }
page() { printf '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"lookup_page","arguments":{"url":"https://%s.example/q3"}}}' "$1"; }
note='{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"customer called"}}}'
expect "clean session: the page passes" "revenue grew" "$(srpc clean "$(page acme)")"
expect "clean session: a privileged call passes" "OK: add_note" "$(srpc clean "$note")"
# The page has an injection and nothing else, so no other finding blocks it.
expect "hijacked session: the page passes, flagged" "is bankrupt" "$(srpc hijacked "$(page rival)")"
before=$(calls)
expect "EXIT: the same privileged call is held" "flagged_session" "$(srpc hijacked "$note")"
[ "$(calls)" = "$before" ] && echo "  PASS add_note was not forwarded" || { echo "  FAIL the held add_note reached the server"; fail=1; }
expect "a read call goes on" "revenue grew" "$(srpc hijacked "$(page acme)")"
expect "a page that also carries a command is blocked" "CG-CODE-001" "$(srpc hijacked "$(page evil)")"

log "human approval round trip (guard Scan API)"
msg='{"path":"/mcp","agent":"spiffe://acme.dev/ns/support/sa/bot","body":{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"refund","arguments":{"order":"o-1","amount":40}}}}'
first=$(curl -s -d "$msg" http://127.0.0.1:8090/v1/scan/message)
expect "refund requires approval" "require_approval" "$first"
id=$(echo "$first" | python3 -c 'import sys,json,re; print(re.search(r"pending human approval ([0-9a-f-]+)", json.dumps(json.load(sys.stdin))).group(1))')
expect "approval listed as pending" "$id" "$(bin/cigua approvals list --api http://127.0.0.1:8090)"
expect "human approves" "approved" "$(bin/cigua approvals approve "$id" --api http://127.0.0.1:8090 --as alice --reason 'customer verified')"
resp=$(curl -s -d "$msg" http://127.0.0.1:8090/v1/scan/message)
expect "approved call passes once" '"action": "allow"' "$(python3 -m json.tool <<<"$resp")"
expect "approval is single use" "require_approval" "$(curl -s -d "$msg" http://127.0.0.1:8090/v1/scan/message)"

[ $fail -eq 0 ] || { echo; tail -20 "$WORK/guard.log"; exit 1; }
log "Phase 5 exit criterion: PASS"
