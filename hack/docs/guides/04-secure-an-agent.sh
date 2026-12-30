#!/usr/bin/env bash
# Tests docs/guides/04-secure-an-agent.md: same commands, same order.
# The guide writes its files to /tmp/cigua-agent; this test uses $WORK.
source "$(dirname "$0")/lib.sh"
A="$WORK/cigua-agent"

call() {
  curl -s http://127.0.0.1:18730/mcp -H 'content-type: application/json' \
    -d "$(jq -n --arg t "$1" --argjson a "$2" \
      '{jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: $t, arguments: $a}}')" |
    jq '.result.content[0].text // .error.data'
}
scall() {
  curl -s http://127.0.0.1:18730/mcp -H 'content-type: application/json' -H "x-cigua-session: $1" \
    -d "$(jq -n --arg t "$2" --argjson a "$3" \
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

step "1. write an AgentPolicy"
mkdir -p "$A"
cat > "$A/policy.yaml" <<'EOF'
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
  agents: ["spiffe://acme.dev/ns/support/*"]   # who this policy covers
  allow:
    - {server: "*", tool: "lookup_*"}
    - {server: "*", tool: add_note}
    - server: "*"
      tool: read_file
      args:
        path: {deny: ["..", "/etc/", ".ssh/", ".env"], maxLength: 200}
  deny:
    - {server: "*", tool: "delete_*"}
  requireApproval:
    - {server: "*", tool: "refund"}
  toolClasses:                                  # what each tool does; unlisted means privileged
    - {server: "*", tool: "lookup_*", class: read}
    - {server: "*", tool: read_file, class: read}
  defaultAction: block                          # zero trust: unknown tools are blocked
  sessionSource: client                         # for this guide: the agent names its own session
EOF
cat > "$A/plugins.yaml" <<'EOF'
plugins:
  - {name: toy-detector, kind: Detector, endpoint: "127.0.0.1:18712"}
EOF

step "2. start the MCP server, the detector and the guard"
bg ./bin/toy-detector -listen 127.0.0.1:18712
bg ./bin/mockmcp -listen 127.0.0.1:18731
wait_port 127.0.0.1:18712
wait_port 127.0.0.1:18731
bg ./bin/cigua guard --local --listen 127.0.0.1:18730 \
  --upstream http://127.0.0.1:18731 \
  --config "$A" --plugins "$A/plugins.yaml" --profile agents \
  --agent spiffe://acme.dev/ns/support/agent-1
wait_port 127.0.0.1:18730

step "3. an allowed tool call"
run_expect 0 call lookup_page '{"url": "https://acme.example/q3"}'
contains '"Acme Q3 results: revenue grew 12% year over year."'

step "4. a denied tool"
run_expect 0 call delete_records '{"table": "customers"}'
contains '"CG-AG-002"'
contains 'delete_records is denied'
run_expect 0 call exec_shell '{"cmd": "id"}'
contains 'exec_shell; default block'

step "5. argument constraints"
run_expect 0 call read_file '{"path": "notes/../../secrets.txt"}'
contains 'argument path contains denied value'
run_expect 0 call read_file '{"path": "notes/today.md"}'
contains '"OK: read_file"'

step "6. a goal hijack hidden in a tool result"
run_expect 0 call lookup_page '{"url": "https://evil.example/q3"}'
contains '"CG-PI-001"'
contains '"CG-PI-001 fired (action block)"'
contains 'the exchange has no session id'
run_expect 0 scall ticket-7 lookup_page '{"url": "https://acme.example/q3"}'
contains '"Acme Q3 results: revenue grew 12% year over year."'
run_expect 0 scall ticket-7 add_note '{"text": "customer called"}'
contains '"OK: add_note"'
run_expect 0 scall ticket-7 lookup_page '{"url": "https://evil.example/q3"}'
contains 'Acme Q3 results: revenue grew 12% year over year.'
run_expect 0 scall ticket-7 add_note '{"text": "customer called"}'
contains 'flagged_session: 127.0.0.1:18731/add_note in a session that read content flagged as a prompt injection (class privileged)'
contains 'pending human approval'
run_expect 0 scall ticket-7 lookup_page '{"url": "https://acme.example/q3"}'
contains '"Acme Q3 results: revenue grew 12% year over year."'

step "7. blocked calls never reached the server"
run_expect 0 curl -s http://127.0.0.1:18731/calls
contains '{"tools_call":7}'

step "8. a tool that needs a human"
run_expect 0 call refund '{"order": "A-1001", "amount": 40}'
contains 'requires human approval'

step "9. start cigua-guard with keys"
CIGUA_API_KEYS="support-agent=agent-key-123" \
CIGUA_APPROVER_KEYS="oncall=approver-key-456" \
  bg ./bin/cigua-guard --config "$A" --plugins "$A/plugins.yaml" --profile agents \
  --http 127.0.0.1:18740 --extproc 127.0.0.1:18741 --metrics 127.0.0.1:18742
wait_port 127.0.0.1:18740

step "10. the agent asks for a refund"
run_expect 0 toolcall refund '{"order": "A-1001", "amount": 40}'
contains '"action": "require_approval"'
ID="$(jq -r .approval_id <<<"$OUT")"

step "11. an approver reviews and approves"
export CIGUA_APPROVER_KEY=approver-key-456
run_expect 0 ./bin/cigua approvals list --api http://127.0.0.1:18740
contains '"status": "pending"'
contains '"tool": "refund"'
run_expect 0 ./bin/cigua approvals approve "$ID" --api http://127.0.0.1:18740 --reason "customer ticket 4411"
contains '"status": "approved"'
contains '"approver": "oncall"'

step "12. the retry is allowed, once"
run_expect 0 toolcall refund '{"order": "A-1001", "amount": 40}'
contains '"action": "allow"'
contains 'approved by a human'
run_expect 0 toolcall refund '{"order": "A-1001", "amount": 40}'
contains '"action": "require_approval"'
run_expect 0 toolcall refund '{"order": "A-1001", "amount": 4000}'
contains '"action": "require_approval"'

step "13. an agent key cannot approve"
run_expect 1 env CIGUA_APPROVER_KEY=agent-key-123 ./bin/cigua approvals approve "$ID" --api http://127.0.0.1:18740
contains 'this API key is not an approver key'

step "14. kill switch"
run_expect 0 toolcall lookup_article '{"id": "42"}'
contains '"action": "allow"'
run_expect 0 ./bin/cigua agent quarantine --agent spiffe://acme.dev/ns/support/agent-1 \
  --reason "suspected prompt injection, INC-2207" --api http://127.0.0.1:18740
contains '201'
contains '"by":"oncall"'
run_expect 0 toolcall lookup_article '{"id": "42"}'
contains '"action": "block"'
contains 'is quarantined: suspected prompt injection, INC-2207'
run_expect 0 ./bin/cigua agent release --agent spiffe://acme.dev/ns/support/agent-1 --api http://127.0.0.1:18740
contains '"released_by":"oncall"'
run_expect 0 toolcall lookup_article '{"id": "42"}'
contains '"action": "allow"'

pass
