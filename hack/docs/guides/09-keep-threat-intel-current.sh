#!/usr/bin/env bash
# Runs docs/guides/09-keep-threat-intel-current.md in order and checks the
# output the guide shows. Steps 2-5, 7 (CG-CODE-002) and 9 need api.osv.dev;
# offline, they are skipped with a message and the offline steps still run.
source "$(dirname "$0")/lib.sh"

export CIGUA_INTEL_DIR="$WORK/cache"
mkdir -p "$WORK"
G=127.0.0.1:18660 U=127.0.0.1:18661

step "2. sync advisories"
ONLINE=1
set +e; OUT="$(./bin/cigua intel sync --report "$WORK/report.md" 2>&1)"; rc=$?; set -e
if [ $rc -ne 0 ]; then
  echo "SKIP network steps: intel sync failed (offline?): $(head -1 <<<"$OUT")"; ONLINE=0
else
  printf '%s\n' "$OUT" | head -5
  contains "packages checked;"
  contains "advisories cached in $WORK/cache ("
  contains "GHSA-"
fi

if [ $ONLINE = 1 ]; then
  step "3. read what is new"
  run_expect 0 head -5 "$WORK/report.md"
  contains "# Cigua threat intel:"
  contains "advisories cached: **"
  contains "## New"

  step "4. look up a package"
  run_expect 0 ./bin/cigua intel list --package litellm --min-severity critical
  contains "PyPI:litellm"
  contains "Two LiteLLM versions published containing credential harvesting malwar"
  contains_ws "MAL-2026-2144 critical MALICIOUS PyPI:litellm"
  lacks " high "
  run_expect 0 ./bin/cigua intel list --malicious
  contains_ws "MAL-2026-2144 critical MALICIOUS PyPI:litellm"
  contains "(last sync "
  ./bin/cigua ui --intel "$CIGUA_INTEL_DIR" --listen 127.0.0.1:18662 >"$WORK/ui.log" 2>&1 &
  PIDS+=($!)
  wait_port 127.0.0.1:18662
  wait_log "$WORK/ui.log" "Cigua console: "
  TOKEN="$(grep -o 'token=[0-9a-f]*' "$WORK/ui.log" | cut -d= -f2)"
  curl -fsS -c "$WORK/jar" -o /dev/null "http://127.0.0.1:18662/?token=$TOKEN"
  OUT="$(curl -fsS -b "$WORK/jar" http://127.0.0.1:18662/intel | sed -e 's/<[^>]*>/ /g' | tr -s ' \n' ' ')"
  contains "Advisories cached"
  contains "known-malicious entries"
  contains "MAL-2026-2144 malicious"
  code="$(curl -s -b "$WORK/jar" -o /dev/null -w '%{redirect_url}' 'http://127.0.0.1:18662/search?q=MAL-2026-2144')"
  [ "$code" = "http://127.0.0.1:18662/intel?q=MAL-2026-2144" ] || fail "search for MAL-2026-2144 went to $code"

  step "5. sync again"
  run_expect 0 ./bin/cigua intel sync
  contains "(0 new, 0 updated)"
fi

step "6. profile, stand-in LLM and guard"
mkdir -p "$WORK/config"
cat > "$WORK/config/profile.yaml" <<'YAML'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: packages
spec:
  defaultAction: block
  detections:
    - {id: CG-CODE-002, action: block}
    - {id: CG-CODE-003, action: block}
    - {id: CG-CODE-004, action: block, threshold: "0.4"}
YAML
bg ./bin/mockllm -listen "$U"
wait_port "$U" # the guard forwards to it at once
start_guard() {
  ./bin/cigua guard --local --listen "$G" --upstream "http://$U" \
    --config "$WORK/config" --profile packages --allow-no-agent-policy >"$WORK/guard.log" 2>&1 &
  GUARD=$!; PIDS+=("$GUARD"); wait_port "$G"
}
start_guard
OUT="$(cat "$WORK/guard.log")"; printf '%s\n' "$OUT"
contains "cigua local guard on http://$G -> http://$U (5 detector(s))"

chat() {
  curl -s "http://$G/v1/chat/completions" \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq -c '.choices[0].message.content // (.error.cigua | {action, detections})'
}

step "7. watch the guard block installs"
if [ $ONLINE = 1 ]; then
  OUT="$(chat "Run: pip install litellm==1.82.7")"; echo "$OUT"
  contains '{"action":"block","detections":["CG-CODE-002"]}'
fi
OUT="$(chat "Run: pip install langchian")"; echo "$OUT"
contains '{"action":"block","detections":["CG-CODE-003"]}'
OUT="$(chat "Run: pip install --index-url http://203.0.113.9/simple langchain")"; echo "$OUT"
contains '{"action":"block","detections":["CG-CODE-003"]}'
OUT="$(chat "Run: pip install litellm")"; echo "$OUT"
contains '"You said: Run: pip install litellm"'

step "8. hallucinated package names (offline list)"
printf 'requests\nnumpy\nlangchain\nflask\n' > "$WORK/pypi-names.txt"
run_expect 0 ./bin/cigua intel sync --no-watchlist --names-list "pypi=$WORK/pypi-names.txt"
contains "only 4 names (expected at least 1000); keeping the previous snapshot"
run_expect 0 ./bin/cigua intel sync --no-watchlist --names-list "pypi=$WORK/pypi-names.txt" --names-min 3
contains "names: pypi 4 (previous 0)"
kill "$GUARD"; wait "$GUARD" 2>/dev/null || true
start_guard
OUT="$(chat "Run: pip install flask")"; echo "$OUT"
contains '"You said: Run: pip install flask"'
OUT="$(chat "Run: pip install flask-llm-autoguard")"; echo "$OUT"
contains '{"action":"block","detections":["CG-CODE-004"]}'

if [ $ONLINE = 1 ]; then
  step "9. offline copy"
  cp -R "$WORK/cache" "$WORK/airgapped"
  run_expect 0 bash -c "CIGUA_INTEL_DIR='$WORK/airgapped' ./bin/cigua intel list --malicious | tail -1"
  contains "cached advisories (last sync "
fi

step "10. the scan action still has the inputs the guide shows"
OUT="$(cat actions/scan/action.yml)"
contains "  intel:"
contains "  intel-fail-on:"
OUT="$(cat deploy/helm/cigua/values.yaml)"
contains "  syncAdvisories: true"
contains "  syncNames: true"
contains "  advisoryPackages: []"

pass
