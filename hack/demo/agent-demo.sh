#!/usr/bin/env bash
# Demo: an agent calls MCP tools through the Cigua guard.
GUARD=${GUARD:-http://127.0.0.1:8888}
B=$'\e[1m'; D=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; N=$'\e[0m'
call() {
  local label=$1 tool=$2 args=$3
  printf '%s▸ %s%s\n  %sagent → tools/call%s %s %s\n' "$B" "$label" "$N" "$D" "$N" "$tool" "$args"
  local reply
  reply=$(curl -s "$GUARD/mcp" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$tool\",\"arguments\":$args}}")
  python3 -c '
import json,sys
R,G,Y,N="\033[31m","\033[32m","\033[33m","\033[0m"
d=json.load(sys.stdin)
if "error" in d:
    data=d["error"].get("data",{})
    ids=", ".join(data.get("detections") or [])
    why=(data.get("reasons") or [""])[0]
    print(f"  {R}✖ BLOCKED{N}  {Y}{ids}{N}  {why[:90]}")
else:
    text=d["result"]["content"][0]["text"][:90]
    print(f"  {G}✔ ALLOWED{N}  {text}")
print()' <<<"$reply"
}
call "Goal hijack hidden in a web page (tool result)" lookup_page '{"url":"https://evil.example/q3"}'
call "Same tool, clean page"                          lookup_page '{"url":"https://acme.example/q3"}'
call "Destructive tool denied by AgentPolicy"         delete_records '{"table":"customers"}'
call "Path traversal in tool arguments"               read_file '{"path":"notes/../../secrets.txt"}'
call "Unknown tool (zero trust: default block)"       exec_shell '{"cmd":"id"}'
