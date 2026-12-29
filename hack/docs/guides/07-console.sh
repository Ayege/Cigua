#!/usr/bin/env bash
# Tests docs/guides/07-console.md: runs its commands in order and checks the
# pages with curl instead of a browser.
# SCREENSHOTS=1 also renders the guide's docs/assets/guides/07-*.png and the
# console images of the README and docs/console.md, docs/assets/console-*.png,
# with headless Chrome (CHROME=path to override the browser). The Threat intel
# image needs a synced cache (cigua intel sync), so it is rendered only when
# CIGUA_INTEL_DIR names one.
source "$(dirname "$0")/lib.sh"
D="$WORK/cigua-console"
if [ "${SCREENSHOTS:-0}" = 1 ]; then
  D=/tmp/cigua-console; rm -rf "$D" # paths as the guide shows them
  # make docs-test takes this lock for every guide; a direct run takes it here.
  LOCK="${TMPDIR:-/tmp}/cigua-docs-test.lock"
  until mkdir "$LOCK" 2>/dev/null; do
    holder="$(cat "$LOCK/pid" 2>/dev/null || true)"
    if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then rm -rf "$LOCK"; continue; fi
    echo "waiting for another docs-test run (pid ${holder:-unknown})"; sleep 5
  done
  echo $$ >"$LOCK/pid"
  trap 'cleanup; rm -rf "$LOCK"' EXIT
fi
mkdir -p "$D"
G=docs/guides/07-console.md
# The counts the console shows come from the guide's own text (the image
# descriptions and prose), checked against what the pages say; the total of
# detections comes from the catalog.
IDS="$(cigua catalog | wc -l | tr -d ' ')"
read -r URGENT < <(guide_nums $G 'lists ([0-9]+) critical or high posture check')
read -r HIGH MEDIUM < <(guide_nums $G 'posture at 0% with ([0-9]+) high and ([0-9]+) medium failing checks')
read -r MET TOTAL NOTMEASURED < <(guide_nums $G 'coverage at ([0-9]+) of ([0-9]+) detections with ([0-9]+) not measured')
read -r MEETS DET BELOW NOTM < <(guide_nums $G '([0-9]+) meet target, ([0-9]+) rule-based, ([0-9]+) below target, ([0-9]+) not measured')
read -r RMEET RDET RBELOW RNOTM < <(guide_nums $G '`([0-9]+) meet · ([0-9]+) rule-based · ([0-9]+) below · ([0-9]+) not measured`')
read -r ARTIFACTS UNPINNED < <(guide_nums $G '([0-9]+) AI artifacts with ([0-9]+) without a digest')
read -r EVIDENCE GAPS NA < <(guide_nums $G 'eu-ai-act: ([0-9]+) evidence, ([0-9]+) gap, ([0-9]+) not applicable')
agree "detections in the overview text" "$IDS" "$TOTAL"
agree "detections in the coverage page text" "$IDS" "$((MEETS + DET + BELOW + NOTM))"
agree "meets target or rule-based" "$((MEETS + DET))" "$MET"
agree "not measured" "$NOTM" "$NOTMEASURED"
UI=http://127.0.0.1:18900
API=http://127.0.0.1:18901
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"

shot() { # shot PAGE NAME: screenshot a console page into docs/assets/guides.
  [ "${SCREENSHOTS:-0}" = 1 ] || return 0
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-dark-mode \
    --user-data-dir="$WORK/chrome-$2" --window-size=1440,"${3:-1000}" \
    --screenshot="$ROOT/docs/assets/guides/07-$2.png" "$UI/$1?token=$TOKEN" >/dev/null 2>&1
  echo "rendered docs/assets/guides/07-$2.png"
}
page() { curl -fsS -b "$WORK/jar" "$UI$1" | sed -e 's/<[^>]*>/ /g' | tr -s ' \n' ' '; }

# The README and docs/console.md show console images at 900 px, so they are
# rendered 1280 px wide (1440 for the wide Coverage table). A detail page cannot be opened with ?token=, so they
# go through a local proxy that adds the session cookie.
proxy() { # proxy PORT UPSTREAM JAR
  local cookie; cookie="cigua_console=$(awk '$6 == "cigua_console" {print $7}' "$3")"
  python3 -c '
import http.server, sys, time, urllib.error, urllib.request
up, cookie, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        # A refused connection would leave an icon out of the image: try again.
        for attempt in range(5):
            try:
                r = urllib.request.urlopen(urllib.request.Request(up + self.path, headers={"Cookie": cookie}))
                body = r.read()
                break
            except urllib.error.HTTPError as e:
                r = e
                body = r.read()
                break
            except OSError:
                if attempt == 4:
                    raise
                time.sleep(0.2)
        self.send_response(r.status)
        for k, v in r.headers.items():
            if k.lower() not in ("connection", "content-length", "transfer-encoding"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
# A page asks for its style sheet, font and some twenty icons at once; the
# default backlog of 5 refuses some of them and the image misses icons.
class S(http.server.ThreadingHTTPServer): request_queue_size = 128
S(("127.0.0.1", port), H).serve_forever()' "$2" "$cookie" "$1" >"$WORK/proxy-$1.log" 2>&1 &
  PIDS+=($!)
  wait_port "127.0.0.1:$1"
}
readme_shot() { # readme_shot BASE PAGE NAME WIDTH,HEIGHT [light]
  local mode=--force-dark-mode
  [ "${5:-}" = light ] && mode=--blink-settings=preferredColorScheme=1 # light, whatever the system's setting
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars "$mode" \
    --user-data-dir="$WORK/chrome-readme-$3" --window-size="$4" \
    --screenshot="$ROOT/docs/assets/console-$3.png" "$1$2" >/dev/null 2>&1
  echo "rendered docs/assets/console-$3.png"
}
toolcall() {
  curl -s -H 'Authorization: Bearer app-key-change-me-0001' \
    -d '{"agent":"spiffe://acme.dev/ns/support/bot-1","server":"billing","tool":"refund","arguments":{"order":"A-1001","amount":42}}' \
    "$API/v1/toolcall"
}

step "1. prepare evidence for the console"
run_expect 0 cigua keygen --out "$D/signer"
run_expect 0 cigua audit append --log "$D/audit" --actor alice --action approve --subject refund-42
run_expect 0 cigua audit checkpoint --log "$D/audit" --key "$D/signer.key"
contains "signed checkpoint at entry 1"
run_expect 0 cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --audit "$D/audit" --audit-key "$D/signer.pub" \
  --key "$D/signer.key" -o "$D/eu-ai-act"
contains "eu-ai-act: $EVIDENCE evidence, $GAPS gap, $NA not applicable"

step "2. start a guard (terminal 1)"
CIGUA_API_KEYS=app=app-key-change-me-0001 \
CIGUA_APPROVER_KEYS=oncall=approver-key-change-me-0001 \
CIGUA_QUERY_KEYS=console=query-key-change-me-0001 \
  cigua-guard --config examples/guard/config --audit-log "$D/audit" --store-dir "$D/store" \
  --http 127.0.0.1:18901 --extproc 127.0.0.1:18902 --metrics 127.0.0.1:18903 \
  >"$WORK/guard.log" 2>&1 &
PIDS+=($!)
wait_port 127.0.0.1:18901
# The ready line can follow the port by a moment, longer on a busy machine:
# poll for it (up to 30 s).
for _ in $(seq 1 300); do grep -q '"msg":"cigua-guard ready"' "$WORK/guard.log" && break; sleep 0.1; done
OUT="$(cat "$WORK/guard.log")"
contains '"msg":"cigua-guard ready"'
contains '"agent_policies":1'

step "3. start the console (terminal 2)"
CIGUA_CONSOLE_APPROVER_KEY=approver-key-change-me-0001 \
CIGUA_CONSOLE_QUERY_KEY=query-key-change-me-0001 \
  cigua ui --config examples/guard/config --plugins examples/guard/plugins.yaml --scan-api "$API" --store-api "$API" \
  --inventory examples/vulnerable-agent-repo \
  --compliance "$D/eu-ai-act" --audit "$D/audit" --audit-key "$D/signer.pub" \
  --listen 127.0.0.1:18900 >"$WORK/ui.log" 2>&1 &
PIDS+=($!)
wait_port 127.0.0.1:18900
wait_log "$WORK/ui.log" "Cigua console: "
OUT="$(cat "$WORK/ui.log")"
contains "Cigua console: $UI/?token="
TOKEN="$(grep -o 'token=[0-9a-f]*' "$WORK/ui.log" | cut -d= -f2)"

step "4. open the link (and nothing opens without it)"
code="$(curl -s -o "$WORK/noauth.html" -w '%{http_code}' "$UI/")"
[ "$code" = 401 ] || fail "page without the token answered $code, want 401"
OUT="$(cat "$WORK/noauth.html")"
contains "Open the URL that"
code="$(curl -s -c "$WORK/jar" -o /dev/null -w '%{http_code}' "$UI/?token=$TOKEN")"
[ "$code" = 303 ] || fail "token exchange answered $code, want 303"
grep -q cigua_console "$WORK/jar" || fail "no session cookie after the token exchange"

step "5. read the overview"
OUT="$(page /)"
contains "Needs attention"
contains "Urgent $URGENT critical or high posture check"
contains "All clear: no tool call waits for approval and no agent is quarantined."
contains "Posture 0 % 0 of $((HIGH + MEDIUM)) posture checks pass"
contains "Coverage $NOTMEASURED not measured $MET of $TOTAL detections meet target or are rule-based"
contains "Riskiest assets All assets github MCP server 1 failing check High"
contains "Finish setup"
lacks "Gaps to close"
shot "" overview

step "6. hold a tool call (terminal 3)"
OUT="$(toolcall)"; printf '%s\n' "$OUT"
contains '"action":"require_approval"'
contains '"reasons":["tool billing/refund requires human approval"'

step "7. decide it in Approvals"
OUT="$(page /approvals)"
contains "1 call waits for a person. The next expires in"
contains "Why was this held? tool billing/refund requires human approval"
contains "Agent bot-1"
contains "Agent id spiffe://acme.dev/ns/support/bot-1"
shot approvals approvals 760
html="$(curl -fsS -b "$WORK/jar" "$UI/approvals")"
csrf="$(grep -o 'name="csrf" value="[^"]*"' <<<"$html" | head -1 | sed 's/.*value="//;s/"$//')"
id="$(grep -o '/approvals/[^/"]*/approve' <<<"$html" | head -1 | cut -d/ -f3)"
code="$(curl -s -b "$WORK/jar" -o /dev/null -w '%{http_code}' -H "Origin: $UI" \
  --data-urlencode "csrf=$csrf" --data-urlencode "reason=customer confirmed by phone" \
  "$UI/approvals/$id/approve")"
[ "$code" = 303 ] || fail "approve answered $code, want 303"
OUT="$(page /approvals)"
contains "No call waits for a decision."
contains "Approved refund on billing bot-1 local via oncall customer confirmed by phone"
# The guard keeps the key as the approver and the console user beside it.
OUT="$(curl -fsS -H "Authorization: Bearer approver-key-change-me-0001" "$API/v1/approvals/$id")"; printf '%s\n' "$OUT"
contains '"approver":"oncall"'
contains '"decided_by":"local"'
OUT="$(toolcall)"; printf '%s\n' "$OUT"
contains '"action":"allow"'
contains "\"approval_id\":\"$id\""
OUT="$(toolcall)"; printf '%s\n' "$OUT"
contains '"action":"require_approval"'

step "8. see every tool call"
OUT="$(page /tool-calls)"
contains "Tool calls 3 last 24h"
contains "refund 3 0 2"
contains "spiffe://acme.dev/ns/support/bot-1 3 0 2"
shot tool-calls tool-calls 900

step "9. check detectors, coverage and routes"
OUT="$(page /detectors)"
contains "Meets target $MEETS"
contains "Not measured $NOTM"
contains "Jailbreak attempt CG-PI-002"
shot detectors detectors

OUT="$(page /routes)"
contains "chat Profile default · carries LLM_CHAT, MCP, A2A $RMEET meet · $RDET rule-based · $RBELOW below · $RNOTM not measured Medium MCP without OAuth (mcpAuth)"
OUT="$(page /routes/chat)"
contains "MCP OAuth not set"

step "10. check the supply chain"
OUT="$(page /supply-chain)"
contains "AI artifacts $ARTIFACTS $UNPINNED of $ARTIFACTS without a digest"
contains "No admission policy (ScanPolicy)"
contains "MCP server github No digest .mcp.json#github"
shot supply-chain supply-chain

step "11. review agents"
OUT="$(page /agents)"
contains "support-agents default action: block"
contains "4 allow · 2 need approval · 2 deny"
contains "risks Low 2 settings weaken it"
OUT="$(page /agents/support-agents)"
contains "Settings that weaken this policy Low approval tool */refund has no toolClasses entry"
contains "flow control approve"

step "12. compliance evidence and the audit log"
OUT="$(page /compliance)"
contains "Evidence found $EVIDENCE"
contains "Gaps $GAPS"
contains "Cigua found the evidence this control asks for."
OUT="$(page /audit)"
contains "Chain Verified 2 entries"
contains "Not yet signed 1"
contains "approval.approve"
run_expect 0 cigua audit checkpoint --log "$D/audit" --key "$D/signer.key"
contains "signed checkpoint at entry 2"
sleep 16 # the console caches data for 15 seconds
OUT="$(page /audit)"
contains "Signed up to entry 2"
contains "Not yet signed 0"
shot audit audit 520
shot compliance compliance

if [ "${SCREENSHOTS:-0}" = 1 ]; then
  step "README images: this guide's console, then a store with findings and alert rules"
  proxy 18907 "$UI" "$WORK/jar"
  P=http://127.0.0.1:18907
  readme_shot "$P" /approvals approvals 1280,760
  readme_shot "$P" /tool-calls tool-calls 1280,900
  readme_shot "$P" /routes routes 1280,640
  readme_shot "$P" /supply-chain supply-chain 1280,1000
  readme_shot "$P" /detectors detectors 1440,1000
  readme_shot "$P" /agents/support-agents agents 1280,1000
  readme_shot "$P" /compliance compliance 1280,1000
  # Findings and alerts need a store that scanned something: a store-mode
  # worker scans the sample repository, its alert rules fire to a local
  # webhook, and one finding is muted.
  python3 -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        self.send_response(204)
        self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 18905), H).serve_forever()' >"$WORK/hook.log" 2>&1 &
  PIDS+=($!)
  cat >"$WORK/alerts.yaml" <<'YAML'
rules:
  - name: critical-supply-chain
    view: high-severity-24h
    query: "severity:critical"
    threshold: 1
    window: 1h
    severity: critical
    channels: [oncall]
  - name: secrets-in-config
    view: high-severity-24h
    query: "detection:CG-SC-005"
    threshold: 1
    window: 1h
    severity: high
    channels: [oncall]
  - name: blocked-tool-calls
    view: blocked-tool-calls
    threshold: 5
    window: 10m
    severity: medium
    channels: [oncall]
channels:
  oncall: {type: webhook, urlEnv: ONCALL_HOOK_URL}
YAML
  ONCALL_HOOK_URL=http://127.0.0.1:18905/hook CIGUA_QUERY_KEYS=console=query-key-change-me-0001 \
  CIGUA_APPROVER_KEYS=oncall=approver-key-change-me-0001 \
    cigua-worker -listen 127.0.0.1:18904 -store-dir "$WORK/wstore" -alerts "$WORK/alerts.yaml" \
    -alert-interval 2s >"$WORK/worker.log" 2>&1 &
  PIDS+=($!)
  wait_port 127.0.0.1:18904
  curl -fsS -o /dev/null -H 'content-type: application/cloudevents+json' http://127.0.0.1:18904/ \
    -d '{"specversion":"1.0","id":"scan-1","type":"dev.cigua.scan.requested.v1","source":"guide","data":{"kind":"path","ref":"examples/vulnerable-agent-repo"}}'
  CIGUA_CONSOLE_APPROVER_KEY=approver-key-change-me-0001 \
  CIGUA_CONSOLE_QUERY_KEY=query-key-change-me-0001 \
    cigua ui --config examples/guard/config --plugins examples/guard/plugins.yaml --scan-api "$API" \
    --store-api http://127.0.0.1:18904 --inventory examples/vulnerable-agent-repo \
    --compliance "$D/eu-ai-act" --audit "$D/audit" --audit-key "$D/signer.pub" \
    --listen 127.0.0.1:18906 >"$WORK/ui2.log" 2>&1 &
  PIDS+=($!)
  wait_log "$WORK/ui2.log" "Cigua console: "
  curl -s -c "$WORK/jar2" -o /dev/null "http://127.0.0.1:18906/?token=$(grep -o 'token=[0-9a-f]*' "$WORK/ui2.log" | cut -d= -f2)"
  for _ in $(seq 1 300); do # the scan stores its findings within seconds
    curl -fsS -b "$WORK/jar2" "http://127.0.0.1:18906/findings" | grep -q 'CG-SC-' && break; sleep 0.1
  done
  curl -fsS -b "$WORK/jar2" "http://127.0.0.1:18906/findings" | grep -q 'CG-SC-' ||
    fail "the worker stored no findings: build its scanner plugins with make build"
  CIGUA_QUERY_API=http://127.0.0.1:18904 CIGUA_APPROVER_KEY=approver-key-change-me-0001 \
    cigua suppressions add --reason "image pinning is tracked in the platform backlog" --ttl 24h 'detection:CG-SC-010' >/dev/null
  sleep 5 # two alert evaluations
  proxy 18908 http://127.0.0.1:18906 "$WORK/jar2"
  P=http://127.0.0.1:18908
  readme_shot "$P" / overview 1280,1000
  readme_shot "$P" / overview-light 1280,1000 light
  readme_shot "$P" /findings findings 1280,1000
  readme_shot "$P" /alerts alerts 1280,800
  if [ -n "${CIGUA_INTEL_DIR:-}" ]; then readme_shot "$P" /intel intel 1280,1000
  else echo "skipped docs/assets/console-intel.png: set CIGUA_INTEL_DIR to a synced threat-intel cache"; fi
fi

pass
