# Hidden setup for the 09 tape: steps 1, 2, 6 and 8 of
# docs/guides/09-keep-threat-intel-current.md. Needs api.osv.dev the first
# time (the sync takes about a minute); later runs reuse /tmp/cigua-intel.
export CIGUA_INTEL_DIR=/tmp/cigua-intel/cache
mkdir -p /tmp/cigua-intel/config
[ -f $CIGUA_INTEL_DIR/advisories.json ] || ./bin/cigua intel sync >/dev/null
printf 'requests\nnumpy\nlangchain\nflask\n' > /tmp/cigua-intel/pypi-names.txt
./bin/cigua intel sync --no-watchlist --names-list pypi=/tmp/cigua-intel/pypi-names.txt --names-min 3 >/dev/null
cat > /tmp/cigua-intel/config/profile.yaml <<'Y'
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
Y
./bin/mockllm -listen 127.0.0.1:18661 >/dev/null 2>&1 &
./bin/cigua guard --local --listen 127.0.0.1:18660 --upstream http://127.0.0.1:18661 \
  --config /tmp/cigua-intel/config --profile packages --allow-no-agent-policy >/dev/null 2>&1 &
sleep 2
chat() {
  curl -s http://127.0.0.1:18660/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq -c '.choices[0].message.content // (.error.cigua | {action, detections})'
}
stop_all() { pkill -f '127.0.0.1:1866[01]'; }
