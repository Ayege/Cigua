# Hidden setup for the 03 tapes: steps 1-4 of docs/guides/03-protect-an-llm-app.md.
# Source it from the repo root inside a vhs tape.
D=/tmp/cigua-llm
mkdir -p $D
cat > $D/profile.yaml <<'Y'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: chat
spec:
  defaultAction: block
  failureModes: {PROMPT: open, RESPONSE: open, TOOL_CALL: closed, TOOL_RESULT: closed}
  injection: {userPrompts: untrusted}
  detections:
    - {id: CG-DLP-001, action: redact}
Y
cat > $D/plugins.yaml <<'Y'
plugins:
  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:18711"}
  - {name: toy-detector, kind: Detector, endpoint: "127.0.0.1:18712"}
Y
./bin/coraza-detector -listen 127.0.0.1:18711 >/dev/null 2>&1 &
./bin/toy-detector -listen 127.0.0.1:18712 >/dev/null 2>&1 &
./bin/mockllm -listen 127.0.0.1:18701 >/dev/null 2>&1 &
sleep 1
./bin/cigua guard --local --listen 127.0.0.1:18700 --upstream http://127.0.0.1:18701 \
  --config $D --plugins $D/plugins.yaml --profile chat --allow-no-agent-policy >/dev/null 2>&1 &
./bin/cigua-guard --config $D --plugins $D/plugins.yaml --profile chat \
  --http 127.0.0.1:18720 --extproc 127.0.0.1:18721 --metrics 127.0.0.1:18722 >/dev/null 2>&1 &
sleep 2
chat() {
  curl -s http://127.0.0.1:18700/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq '.choices[0].message.content // .error.cigua'
}
stop_all() { pkill -f 'listen 127.0.0.1:187|cigua-guard --config /tmp/cigua-llm'; }
