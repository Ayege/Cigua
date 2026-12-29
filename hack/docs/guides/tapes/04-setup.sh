# Hidden setup for the 04 tapes: steps 1-2 and 9 of docs/guides/04-secure-an-agent.md.
A=/tmp/cigua-agent
mkdir -p $A
cat > $A/policy.yaml <<'Y'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: agents
spec:
  defaultAction: block
  failureModes: {PROMPT: open, RESPONSE: open, TOOL_CALL: closed, TOOL_RESULT: closed}
  detections:
    - {id: CG-DLP-001, action: redact}
---
apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata:
  name: support-agent
spec:
  agents: ["spiffe://acme.dev/ns/support/*"]
  allow:
    - {server: "*", tool: "lookup_*"}
    - server: "*"
      tool: read_file
      args:
        path: {deny: ["..", "/etc/", ".ssh/", ".env"], maxLength: 200}
  deny:
    - {server: "*", tool: "delete_*"}
  requireApproval:
    - {server: "*", tool: "refund"}
  defaultAction: block
Y
cat > $A/plugins.yaml <<'Y'
plugins:
  - {name: toy-detector, kind: Detector, endpoint: "127.0.0.1:18712"}
Y
./bin/toy-detector -listen 127.0.0.1:18712 >/dev/null 2>&1 &
./bin/mockmcp -listen 127.0.0.1:18731 >/dev/null 2>&1 &
sleep 1
./bin/cigua guard --local --listen 127.0.0.1:18730 --upstream http://127.0.0.1:18731 \
  --config $A --plugins $A/plugins.yaml --profile agents \
  --agent spiffe://acme.dev/ns/support/agent-1 >/dev/null 2>&1 &
CIGUA_API_KEYS="support-agent=agent-key-123" CIGUA_APPROVER_KEYS="oncall=approver-key-456" \
  ./bin/cigua-guard --config $A --plugins $A/plugins.yaml --profile agents \
  --http 127.0.0.1:18740 --extproc 127.0.0.1:18741 --metrics 127.0.0.1:18742 >/dev/null 2>&1 &
sleep 2
call() {
  curl -s http://127.0.0.1:18730/mcp -H 'content-type: application/json' \
    -d "$(jq -n --arg t "$1" --argjson a "$2" \
      '{jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: $t, arguments: $a}}')" |
    jq '.result.content[0].text // .error.data'
}
toolcall() {
  curl -s http://127.0.0.1:18740/v1/toolcall \
    -H 'authorization: Bearer agent-key-123' -H 'content-type: application/json' \
    -d "$(jq -n --arg t "$1" --argjson a "$2" \
      '{agent: "spiffe://acme.dev/ns/support/agent-1", server: "payments", tool: $t, arguments: $a}')" |
    jq '{action, reasons, approval_id}'
}
export CIGUA_APPROVER_KEY=approver-key-456
stop_all() { pkill -f 'listen 127.0.0.1:187|cigua-guard --config /tmp/cigua-agent'; }
