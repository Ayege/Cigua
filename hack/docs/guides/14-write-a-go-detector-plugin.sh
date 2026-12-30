#!/usr/bin/env bash
# Runs docs/guides/14-write-a-go-detector-plugin.md in order and checks the
# output the guide shows. The plugin's files are extracted from the guide's
# own heredocs, so the code tested is the code published. `go mod tidy`
# resolves the plugin's dependencies from the module cache this repository
# already filled.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/14-write-a-go-detector-plugin.md
P="$WORK/p"
# heredoc FILE: body of `cat > /tmp/cigua-go-plugin/FILE <<'EOF'` in the guide.
heredoc() { guide_heredoc "$MD" "/tmp/cigua-go-plugin/$1"; }
PLUG=127.0.0.1:18770 G=127.0.0.1:18771 U=127.0.0.1:18772

step "1. create the module"
mkdir -p "$P"
run_expect 0 bash -c "cd '$P' && go mod init example.com/acme-iban-detector"
contains "go: creating new go.mod: module example.com/acme-iban-detector"
go mod edit -require=github.com/ayege/cigua@v0.0.0 -replace=github.com/ayege/cigua="$ROOT" "$P/go.mod"
grep -q "replace github.com/ayege/cigua => $ROOT" "$P/go.mod" || fail "go.mod does not point at this clone"

step "2-3. write the detector and main.go"
heredoc detector.go > "$P/detector.go"
heredoc main.go > "$P/main.go"

step "4. build it and check it"
(cd "$P" && go mod tidy && go build -o acme-iban-detector .) || fail "go build failed"
"$P/acme-iban-detector" -listen "$PLUG" >"$WORK/plugin.log" 2>&1 &
PIDS+=($!); wait_port "$PLUG"
wait_log "$WORK/plugin.log" "acme-iban-detector listening on $PLUG (plaintext)"
run_expect 0 ./bin/cigua plugin verify --endpoint "$PLUG"
contains "plugin acme-iban-detector 0.1.0"
contains "PASS catalog.CG-DLP-001                       id must exist in catalog/detections.yaml"
contains "PASS fixture.CG-DLP-001.4.detected            expected detected, got detected=true"
contains "PASS fixture.CG-DLP-001.6.clean               expected clean, got detected=false"
contains "PASS span.utf8.CG-DLP-001                     after 38 bytes (24 characters) of non-ASCII text, span 14-34 must move to 52-72 (UTF-8 bytes); got 52-72"
contains "PASS latency.p95"
contains "RESULT: PASS"

step "5. use it in the guard"
mkdir -p "$P/config"
heredoc plugins.yaml > "$P/plugins.yaml"
heredoc config/profile.yaml > "$P/config/profile.yaml"
bg ./bin/mockllm -listen "$U"
wait_port "$U" # the guard forwards to it at once
./bin/cigua guard --local --listen "$G" --upstream "http://$U" \
  --config "$P/config" --plugins "$P/plugins.yaml" --profile pii --allow-no-agent-policy >"$WORK/guard.log" 2>&1 &
PIDS+=($!); wait_port "$G"
OUT="$(cat "$WORK/guard.log")"; printf '%s\n' "$OUT"
contains "cigua local guard on http://$G -> http://$U (6 detector(s))"
chat() {
  curl -s "http://$G/v1/chat/completions" \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq '.choices[0].message.content // .error.cigua'
}
OUT="$(chat "Please refund order 1042 to GB82 WEST 1234 5698 7654 32, thanks.")"; echo "$OUT"
contains '"You said: Please refund order 1042 to [REDACTED], thanks."'
OUT="$(chat "Our IBAN format is GB00 XXXX 0000 0000 0000 00.")"; echo "$OUT"
contains '"You said: Our IBAN format is GB00 XXXX 0000 0000 0000 00."'
OUT="$(chat "Write to jane.doe@example.com about the refund.")"; echo "$OUT"
contains '"You said: Write to [REDACTED] about the refund."'

step "6. unit-test it"
heredoc detector_test.go > "$P/detector_test.go"
run_expect 0 bash -c "cd '$P' && go test ./..."
contains "ok  	example.com/acme-iban-detector"

pass
