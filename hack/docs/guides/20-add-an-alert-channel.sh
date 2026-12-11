#!/usr/bin/env bash
# Runs docs/guides/20-add-an-alert-channel.md in order and checks the output
# the guide shows. The guide edits adapters/outbound/events in the clone;
# this test edits copies (lib.sh `overlay`) and tests and builds with
# `go -overlay`, so the clone stays clean. The test, the patch script, the
# stand-in receiver and the alerts file come from the guide's own blocks.
# The worker scans the example repository with the scanners `make build`
# put in bin/ (on PATH, see lib.sh).
source "$(dirname "$0")/lib.sh"

MD=docs/guides/20-add-an-alert-channel.md
ALERTS=adapters/outbound/events/alerts.go TESTS=adapters/outbound/events/alerts_test.go
D="$WORK/discord"; mkdir -p "$D"
W=127.0.0.1:18780 R=127.0.0.1:18781

step "1. run the tests you will extend"
RUN="$(sed -n "s/^go test -v -run '\([^']*\)'.*/\1/p" "$MD")"
[ -n "$RUN" ] || fail "no go test -run line in the guide"
run_expect 0 go test -v -run "$RUN" ./adapters/outbound/events/ ./internal/wiring/
for t in $(tr -d '^$()' <<<"$RUN" | tr '|' ' '); do
  contains "--- PASS: $t "
done
contains "ok  	github.com/ayege/cigua/internal/wiring"

step "3. write the test first (fails)"
overlay "$TESTS"
guide_heredoc "$MD" "$TESTS" >>"$WORK/overlay/$TESTS"
run_expect 1 go test -overlay "$OVERLAY" ./adapters/outbound/events/
contains "alerts_test.go:"
contains ": undefined: ChannelDiscord"
contains "FAIL	github.com/ayege/cigua/adapters/outbound/events [build failed]"

step "4. add the type"
overlay "$ALERTS"
guide_block "$MD" "python3 -" >"$WORK/patch.py"
(cd "$WORK/overlay" && python3 "$WORK/patch.py")
run_expect 0 go test -overlay "$OVERLAY" -v -run 'TestDiscordChannel|TestAlertChannelValidationIsStrict' ./adapters/outbound/events/
contains "--- PASS: TestDiscordChannel "
run_expect 0 go test -overlay "$OVERLAY" ./adapters/outbound/events/
contains "ok  	github.com/ayege/cigua/adapters/outbound/events"

step "5. see an alert reach it"
guide_heredoc "$MD" /tmp/cigua-discord/receiver.py >"$D/receiver.py"
python3 "$D/receiver.py" "${R##*:}" >"$D/received.jsonl" 2>"$D/receiver.log" &
PIDS+=($!); wait_port "$R"
guide_heredoc "$MD" /tmp/cigua-discord/alerts.yaml >"$D/alerts.yaml"
go build -overlay "$OVERLAY" -o "$WORK/cigua-worker" ./cmd/cigua-worker
run_expect 1 env DISCORD_WEBHOOK_URL=http://discord.example.com/api/webhooks/123/secret-token \
  "$WORK/cigua-worker" -listen "$W" -store-dir "$D/store" -alerts "$D/alerts.yaml"
contains '"err":"alerts: rule critical-supply-chain: alert channel discord: url must be https (http is only for loopback and for a webhook or cloudevents receiver at a *.svc host)"'
lacks "secret-token"
DISCORD_WEBHOOK_URL="http://$R/api/webhooks/123/secret-token" \
  "$WORK/cigua-worker" -listen "$W" -store-dir "$D/store" -alerts "$D/alerts.yaml" -alert-interval 2s >"$D/worker.log" 2>&1 &
PIDS+=($!); wait_port "$W"
run_expect 0 curl -s -w '%{http_code}\n' "http://$W/" -H 'content-type: application/cloudevents+json' \
  -d '{"specversion": "1.0", "id": "scan-1", "type": "dev.cigua.scan.requested.v1", "source": "guide", "data": {"kind": "path", "ref": "examples/vulnerable-agent-repo"}}'
contains "202"
wait_log "$D/received.jsonl" '"path": "/api/webhooks/123/secret-token"'
OUT="$(jq . "$D/received.jsonl")"; echo "$OUT"
contains '"path": "/api/webhooks/123/secret-token",'
contains '"parse": []'
contains '"content": "Cigua alert critical-supply-chain: '
contains ' findings since '
contains 'UTC. Query: severity>=high since:24h severity:critical"'
[ "$(wc -l <"$D/received.jsonl")" -eq 1 ] || fail "the rule fired more than once in its cooldown"
run_expect 0 ./bin/cigua decisions --api "http://$W" 'kind:alert_fired' --format explain
contains "  alert_fired  allow  "
contains "  An alert rule fired."
contains "  Rule critical-supply-chain: "
contains "  Severity>=high since:24h severity:critical."
contains "  Delivered: discord."
run_expect 0 ./bin/cigua alerts --api "http://$W"
contains '"name": "critical-supply-chain",'
contains '"last_fired": '
# The guide's pkill; wait, so the store is free for the checks below.
kill "${PIDS[@]}" 2>/dev/null || true; wait "${PIDS[@]}" 2>/dev/null || true; PIDS=()

step "troubleshooting: a worker built before step 4, and an unset variable"
go build -o "$WORK/cigua-worker-old" ./cmd/cigua-worker
run_expect 1 env DISCORD_WEBHOOK_URL="http://$R/api/webhooks/123/secret-token" \
  "$WORK/cigua-worker-old" -listen "$W" -store-dir "$D/store" -alerts "$D/alerts.yaml"
contains 'alert channel discord: unknown type \"discord\"'
run_expect 1 "$WORK/cigua-worker" -listen "$W" -store-dir "$D/store" -alerts "$D/alerts.yaml"
contains "alerts: channel discord: DISCORD_WEBHOOK_URL is not set"

step "the code paths the guide cites"
E=adapters/outbound/events
for f in "func checkChannel(" "func checkURL(" "func defaultURL(" "func endpoint(" "func alertBody(" \
  "func alertSummary(" "func alertTitle(" "func alertJSON(" "func truncate(" "func deduplicates(" \
  "func createsTicket(" "func (n *AlertChannels) Notify(" "const notifyTimeout = 15 * time.Second"; do
  cites $E/alerts.go "$f"
done
cites $E/tickets.go ") findTicket("
cites $E/alerts_test.go "var testAlert = domain.Alert{Rule: \"exfil\", Severity: domain.SeverityHigh, Count: 5, Collection: \"decisions\""
cites internal/wiring/alerts.go "func LoadAlerts("
cites deploy/helm/cigua/values.yaml "# name: {type: webhook|slack|pagerduty|cloudevents|teams|opsgenie|jira|github|servicenow, url | urlEnv,"
cites deploy/helm/cigua/values.yaml 'secret: ""     # Secret whose keys are the env vars the channels name'
cites catalog/views.yaml "name: high-severity-24h"
grep -q '^| T170 |' docs/threat-model.md || fail "no T170 row in the threat model"

pass
