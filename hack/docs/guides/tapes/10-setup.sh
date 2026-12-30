# Hidden setup for the 10 tape: steps 1, 2, 4 and 5 of
# docs/guides/10-write-a-detector-plugin.md, the project from `cigua plugin new`, as the guide makes
# it, and the files the guide writes over it.
P=/tmp/cigua-plugin; MD=docs/guides/10-write-a-detector-plugin.md
rm -rf $P
./bin/cigua plugin new acme-token-detector --detection CG-DLP-002 --dir $P >/dev/null
mkdir -p $P/config
x() { python3 -c "import re,sys;md=open('$MD').read();m=re.search(r\"cat > /tmp/cigua-plugin/\"+re.escape(sys.argv[1])+r\" <<'?EOF'?\n(.*?)\nEOF\n\",md,re.S);print(m.group(1))" "$1"; }
x detector.py > $P/detector.py
python3 -c "import re;md=open('$MD').read();print(re.search(r\"cd /tmp/cigua-plugin\npython3 - <<'EOF'\n(.*?)\nEOF\n\",md,re.S).group(1))" > $P/patch.py
(cd $P && python3 patch.py && env -u VIRTUAL_ENV uv sync --extra dev -q)
x plugins.yaml > $P/plugins.yaml
x config/profile.yaml > $P/config/profile.yaml
(cd $P && env -u VIRTUAL_ENV uv run python detector.py 127.0.0.1:18680 >/dev/null 2>&1 &)
./bin/mockllm -listen 127.0.0.1:18682 >/dev/null 2>&1 &
./bin/cigua guard --local --listen 127.0.0.1:18681 --upstream http://127.0.0.1:18682 \
  --config $P/config --plugins $P/plugins.yaml --profile secrets --allow-no-agent-policy >/dev/null 2>&1 &
sleep 3
chat() {
  curl -s http://127.0.0.1:18681/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq -c '.choices[0].message.content // (.error.cigua | {action, detections})'
}
stop_all() { pkill -f 'detector.py 127.0.0.1:18680|127.0.0.1:1868[12]'; rm -rf /tmp/cigua-plugin; }
