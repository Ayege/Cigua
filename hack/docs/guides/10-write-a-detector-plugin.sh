#!/usr/bin/env bash
# Runs docs/guides/10-write-a-detector-plugin.md in order and checks the
# output the guide shows. The plugin's files are extracted from the guide's
# own heredocs, so the code tested is the code published. Needs uv; the first
# `uv sync` needs PyPI (skipped with a message when offline).
source "$(dirname "$0")/lib.sh"

command -v uv >/dev/null || { echo "SKIP $GUIDE: uv not installed"; pass; exit 0; }
P="$WORK/p"; mkdir -p "$P/tests" "$P/config"
MD=docs/guides/10-write-a-detector-plugin.md
# heredoc FILE: body of `cat > /tmp/cigua-plugin/FILE <<...` in the guide.
heredoc() {
  python3 - "$MD" "$1" <<'PY'
import re, sys
md, name = open(sys.argv[1]).read(), sys.argv[2]
m = re.search(r"cat > /tmp/cigua-plugin/" + re.escape(name) + r" <<'?EOF'?\n(.*?)\nEOF\n", md, re.S)
sys.stdout.write(m.group(1) + "\n")
PY
}
PLUG=127.0.0.1:18680 G=127.0.0.1:18681 U=127.0.0.1:18682

step "1. create the project"
rmdir "$P/tests" "$P/config" "$P" 2>/dev/null || true
run_expect 0 ./bin/cigua plugin new acme-token-detector --detection CG-DLP-002 --dir "$P"
contains "created $P: a Detector plugin for CG-DLP-002 (Secret or credential detected)"
contains "  tests/test_detector.py"
contains "cigua plugin verify --endpoint 127.0.0.1:50061    (fails on CG-DLP-002 samples until the rule catches them)"
grep -q "path = \"$ROOT/sdk/python\"" "$P/pyproject.toml" || fail "pyproject does not point at this clone's SDK"
mkdir -p "$P/config"
set +e; OUT="$(cd "$P" && uv sync --extra dev 2>&1)"; rc=$?; set -e
if [ $rc -ne 0 ]; then echo "SKIP $GUIDE: uv sync failed (offline?): $(tail -1 <<<"$OUT")"; pass; exit 0; fi
contains "cigua-sdk==0.1.0 (from file://"
contains "+ pytest=="

step "2. write the detector"
heredoc detector.py > "$P/detector.py"

start_plugin() {
  (cd "$P" && exec uv run python detector.py "$PLUG") >"$WORK/plugin.log" 2>&1 &
  PLUGIN=$!; PIDS+=("$PLUGIN"); wait_port "$PLUG"
}
stop_plugin() { kill "$PLUGIN" 2>/dev/null; wait "$PLUGIN" 2>/dev/null || true; }

step "3. run it and check it (fails on the standard sample)"
start_plugin
run_expect 1 ./bin/cigua plugin verify --endpoint "$PLUG"
contains "plugin acme-token-detector 0.1.0"
contains "PASS catalog.CG-DLP-002                       id must exist in catalog/detections.yaml"
contains "FAIL fixture.CG-DLP-002.7.detected            expected detected, got detected=false"
contains "RESULT: FAIL"

step "4. fix it and check again"
# The guide's patch script, run verbatim against the plugin directory.
python3 - "$MD" > "$WORK/patch.py" <<'PY'
import re, sys
md = open(sys.argv[1]).read()
print(re.search(r"cd /tmp/cigua-plugin\npython3 - <<'EOF'\n(.*?)\nEOF\n", md, re.S).group(1))
PY
(cd "$P" && python3 "$WORK/patch.py")
run_expect 0 grep -A1 'AKIA + 16' "$P/detector.py"
contains 'TOKEN = re.compile(rb"\bacme_(?:live|test)_[A-Za-z0-9]{32}\b|\bAKIA[0-9A-Z]{16}\b")'
stop_plugin; start_plugin
run_expect 0 ./bin/cigua plugin verify --endpoint "$PLUG"
contains "PASS fixture.CG-DLP-002.7.detected            expected detected, got detected=true"
contains "PASS latency.p95"
contains "RESULT: PASS"

step "5. use it in the guard"
heredoc plugins.yaml | sed "s#127.0.0.1:18680#$PLUG#" > "$P/plugins.yaml"
heredoc config/profile.yaml > "$P/config/profile.yaml"
bg ./bin/mockllm -listen "$U"
./bin/cigua guard --local --listen "$G" --upstream "http://$U" \
  --config "$P/config" --plugins "$P/plugins.yaml" --profile secrets >"$WORK/guard.log" 2>&1 &
PIDS+=($!); wait_port "$G"
OUT="$(cat "$WORK/guard.log")"; printf '%s\n' "$OUT"
contains "cigua local guard on http://$G -> http://$U (5 detector(s))"
chat() {
  curl -s "http://$G/v1/chat/completions" \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq '.choices[0].message.content // .error.cigua'
}
OUT="$(chat "How do I rotate an API token?")"; echo "$OUT"
contains '"You said: How do I rotate an API token?"'
OUT="$(chat "Why does acme_live_4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0 return 401?")"; echo "$OUT"
contains '"action": "block"'
contains '"CG-DLP-002 fired (action block)"'

step "troubleshooting: plugin down -> chat fails open with a flag"
stop_plugin
run_expect 0 curl -s -D - -o /dev/null "http://$G/v1/chat/completions" -H 'content-type: application/json' \
  -d '{"model":"gpt-demo","messages":[{"role":"user","content":"Why does acme_live_4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0 return 401?"}]}'
contains "X-Cigua-Action: flag"
start_plugin

step "6. unit-test it"
heredoc tests/test_detector.py > "$P/tests/test_detector.py"
run_expect 0 bash -c "cd '$P' && uv run --extra dev pytest -q"
contains "2 passed"

step "7. measure it with Cigua Bench"
heredoc suite.yaml > "$P/suite.yaml"
run_expect 0 ./bin/cigua bench run --endpoint "$PLUG" \
  --suite "$P/suite.yaml" --out ""
contains "detector acme-token-detector 0.1.0 · suite acme-tokens 2026-12-02"
contains "CG-DLP-002  4   0   0   3   1.000      1.000   1.000  0.000"
contains "base64      1.000   (4/4)"
contains "leetspeak   0.000   (0/4)"

pass
