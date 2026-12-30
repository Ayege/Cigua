# Add an alert channel

Alert rules ([search](../query.md#alerts-and-suppressions)) count findings
or decisions over a saved view and, past a threshold, notify channels:
chat, on-call and ticket systems. Response playbooks open their tickets
through the same channels. Each channel type is a few cases in one file,
[`adapters/outbound/events/alerts.go`](../../adapters/outbound/events/alerts.go)
([ADR-0030](../adr/0030-alerting-and-suppression.md),
[ADR-0037](../adr/0037-vendor-integrations.md)). This guide adds one, a
Discord channel webhook, writes its test first, and then watches a running
store deliver an alert to a stand-in for Discord on your machine.

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 30 minutes
>
> **You need:** the binaries from [Before you start](README.md#before-you-start)
> (`make build`), `python3`, `curl` and `jq`. To add another service, also
> its API reference: the request body and its limits, how it
> authenticates, whether it can drop a repeated request, and how it
> answers when it rate-limits.
>
> **You'll learn:**
> - the four questions every channel answers, and the function and test
>   for each;
> - how a delivery is retried, and why a chat channel is never repeated
>   within one notification;
> - how to see an alert reach the channel from a running store.

The steps change two files in your clone. If you follow along only to
learn, undo them at the end ([Clean up](#clean-up)).

## 1. Run the tests you will extend

```sh
go test -v -run '^(TestAlertChannelsWireFormats|TestAlertChannelValidationIsStrict|TestAlertDeliveryErrorsNeverCarryTheChannelURL|TestOnlyDeduplicatingReceiversAreRepeatedAfterAnUnknownOutcome|TestDeliveryHonoursRateLimits|TestTicketingChannels|TestLoadAlerts|TestLoadAlertsRefusesBadChannelURLs)$' \
  ./adapters/outbound/events/ ./internal/wiring/ | grep -E '^(--- |ok|FAIL)'
```

You should see:

```text
--- PASS: TestAlertChannelsWireFormats (0.06s)
--- PASS: TestAlertDeliveryErrorsNeverCarryTheChannelURL (0.00s)
--- PASS: TestOnlyDeduplicatingReceiversAreRepeatedAfterAnUnknownOutcome (0.01s)
--- PASS: TestDeliveryHonoursRateLimits (0.00s)
--- PASS: TestTicketingChannels (0.00s)
--- PASS: TestAlertChannelValidationIsStrict (0.00s)
ok  	github.com/ayege/cigua/adapters/outbound/events	0.466s
--- PASS: TestLoadAlerts (0.01s)
--- PASS: TestLoadAlertsRefusesBadChannelURLs (0.00s)
ok  	github.com/ayege/cigua/internal/wiring	0.524s
```

Each test is named again where it matters below.

## 2. Answer four questions about the service

A channel is a type name plus the answers to four questions. For Discord:

| Question | Discord | Where the answer goes |
|---|---|---|
| Where does it post, and what is secret? | A webhook URL. Its path holds the token, so the URL is the secret | `checkChannel` lists the settings a type needs. `checkURL` takes https only (plain http for loopback, and for a `webhook` or `cloudevents` receiver at a `*.svc` host) and refuses user info. A service with one fixed URL sets it in `defaultURL`; Jira and ServiceNow add their API path in `endpoint` |
| What does it receive? | JSON `{"content": ...}`, at most 2,000 characters; it pings `@everyone` or a role named in the text unless `allowed_mentions` says otherwise | a case in `alertBody`, built from `alertSummary` or `alertTitle`; `truncate` cuts text between characters |
| Can it drop a repeated request? | No: a webhook post has no key Discord could match | `deduplicates`. A channel left out of it is repeated within one notification only when the request certainly never arrived |
| Does it open tickets? | No | `createsTicket`. A ticket channel looks its ticket key up before each create (`findTicket` in [`tickets.go`](../../adapters/outbound/events/tickets.go)) |

Two rules hold for every channel, and the existing tests check them:

- **No content.** An alert carries the rule, the counts, the query, the
  dedup key and a link (`alertJSON`, `alertSummary`), never a prompt or a
  tool argument (threat T170). Build the body from those functions.
- **No secrets in errors.** A delivery error names the host and never the
  URL, a key or a header value (`TestAlertDeliveryErrorsNeverCarryTheChannelURL`).
  Secrets reach the channel only from environment variables that the
  alerts file names (`urlEnv`, `routingKeyEnv`, `headersEnv`), so the file
  can live in a ConfigMap (`LoadAlerts` in
  [`internal/wiring/alerts.go`](../../internal/wiring/alerts.go)).

You don't write retries. `Notify` bounds a notification to 15 seconds, does
not follow redirects, waits as long as `Retry-After` asks (Discord sends it
with a 429), and the store retries a failed delivery at later evaluations,
up to 6 attempts. Each failed attempt is an `alert_delivery_failed` record
in the decision log ([integrations](../integrations.md#alerts-on-call-and-tickets)).

## 3. Write the test first

Add a test to `adapters/outbound/events/alerts_test.go`. It checks the
answers from step 2: the body, the 2,000-character cut, mentions off, and
a single request after a 502:

```sh
cat >> adapters/outbound/events/alerts_test.go <<'EOF'

// Discord gets the alert summary, cut to its 2,000-character limit, with
// mentions off. It cannot drop a repeat, so a 502 is not sent again within
// the notification: the evaluator retries it later.
func TestDiscordChannel(t *testing.T) {
	var bodies []map[string]any
	status := http.StatusBadGateway
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		bodies = append(bodies, m)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	n := &AlertChannels{Channels: map[string]AlertChannel{
		"discord": {Type: ChannelDiscord, URL: srv.URL + "/api/webhooks/1/token"},
	}}
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	a := testAlert
	a.Query = "@everyone " + strings.Repeat("x", 3000)
	if err := n.Notify(context.Background(), "discord", a); err == nil {
		t.Fatal("a 502 must fail the delivery")
	}
	if len(bodies) != 1 {
		t.Fatalf("%d requests after a 502, want 1", len(bodies))
	}
	status = http.StatusNoContent // what Discord answers
	if err := n.Notify(context.Background(), "discord", a); err != nil {
		t.Fatal(err)
	}
	content, _ := bodies[1]["content"].(string)
	if !strings.HasPrefix(content, "Cigua alert exfil: 5 decisions") || len([]rune(content)) > 2000 {
		t.Errorf("content: %.60q, %d characters", content, len([]rune(content)))
	}
	mentions, _ := bodies[1]["allowed_mentions"].(map[string]any)
	if parse, ok := mentions["parse"].([]any); !ok || len(parse) != 0 {
		t.Errorf("mentions are on: %v", bodies[1]["allowed_mentions"])
	}
}
EOF
go test ./adapters/outbound/events/
```

You should see it fail, because the type does not exist yet:

```text
# github.com/ayege/cigua/adapters/outbound/events [github.com/ayege/cigua/adapters/outbound/events.test]
adapters/outbound/events/alerts_test.go:118:21: undefined: ChannelDiscord
FAIL	github.com/ayege/cigua/adapters/outbound/events [build failed]
FAIL
```

## 4. Add the type

Three edits to `alerts.go`: the type name, its settings and its body.
Discord stays out of `deduplicates` and `createsTicket`, so nothing else
changes. This script makes the edits and stops if a line it changes has
moved:

```sh
python3 - <<'EOF'
def edit(path, old, new):
    s = open(path).read()
    assert s.count(old) == 1, f"{path} no longer has: {old!r}"
    open(path, "w").write(s.replace(old, new))

f = "adapters/outbound/events/alerts.go"
# The type, after the other chat, on-call and ticket channels.
edit(f, '''	ChannelServiceNow = "servicenow" // ServiceNow incident (Table API); auth in Headers
''', '''	ChannelServiceNow = "servicenow" // ServiceNow incident (Table API); auth in Headers
	ChannelDiscord    = "discord"    // Discord channel webhook; its URL holds the token
''')
# Its settings: a URL and nothing else, like the other webhooks.
edit(f, '''	case ChannelWebhook, ChannelSlack, ChannelCloudEvents, ChannelTeams, ChannelServiceNow:
''', '''	case ChannelWebhook, ChannelSlack, ChannelCloudEvents, ChannelTeams, ChannelServiceNow, ChannelDiscord:
''')
# Its body: the summary, cut to Discord's 2,000-character limit, and no
# mentions, so nothing in the text can ping @everyone or a role.
edit(f, '''	case ChannelPagerDuty:
		b, err := json.Marshal(map[string]any{
''', '''	case ChannelDiscord:
		b, err := json.Marshal(map[string]any{"content": truncate(alertSummary(a), 2000),
			"allowed_mentions": map[string]any{"parse": []string{}}})
		return b, jsonType, err
	case ChannelPagerDuty:
		b, err := json.Marshal(map[string]any{
''')
EOF
go test ./adapters/outbound/events/
```

You should see:

```text
ok  	github.com/ayege/cigua/adapters/outbound/events	1.143s
```

The test fails again if Discord is added to `deduplicates` (three requests
after a 502), if `allowed_mentions` is dropped, or if the text is not cut.

## 5. See an alert reach it

The store-mode worker evaluates alert rules. Run it with a rule that sends
to Discord, point the channel at a stand-in for Discord's webhook endpoint
on your machine, and give the worker something to alert on.

First the stand-in. It prints each request as one JSON line and answers
`204 No Content`, as Discord does:

```sh
mkdir -p /tmp/cigua-discord
cat > /tmp/cigua-discord/receiver.py <<'EOF'
# A stand-in for Discord's webhook endpoint: it prints each request it
# gets, as one JSON line, and answers 204 No Content as Discord does.
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        print(json.dumps({"path": self.path, "body": body}), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):  # keep stdout for the requests
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), Hook).serve_forever()
EOF
python3 /tmp/cigua-discord/receiver.py 18781 >/tmp/cigua-discord/received.jsonl &
```

Then the rule. It fires on one critical finding in 10 minutes. The channel
names the variable that holds the webhook URL, never the URL itself:

```sh
cat > /tmp/cigua-discord/alerts.yaml <<'EOF'
rules:
  - name: critical-supply-chain
    view: high-severity-24h     # findings of high severity or more
    query: "severity:critical"  # narrowed to critical
    threshold: 1
    window: 10m
    channels: [discord]
channels:
  discord: {type: discord, urlEnv: DISCORD_WEBHOOK_URL}
EOF
```

Build the worker with the new type. A real webhook URL is
`https://discord.com/api/webhooks/ID/TOKEN`. A channel URL that is not
https stops the worker at start, before any alert could go out in clear
text:

```sh
go build -o bin/cigua-worker ./cmd/cigua-worker
DISCORD_WEBHOOK_URL=http://discord.example.com/api/webhooks/123/secret-token \
  ./bin/cigua-worker -listen 127.0.0.1:18780 -store-dir /tmp/cigua-discord/store \
  -alerts /tmp/cigua-discord/alerts.yaml
```

You should see it exit with this error, which names the channel and not
the URL:

```text
{"time":"...","level":"ERROR","msg":"alerts","err":"alerts: rule critical-supply-chain: alert channel discord: url must be https (http is only for loopback and for a webhook or cloudevents receiver at a *.svc host)"}
```

The stand-in listens on loopback, the one place plain http is allowed for
every channel. Start the worker with its URL:

```sh
DISCORD_WEBHOOK_URL=http://127.0.0.1:18781/api/webhooks/123/secret-token \
  ./bin/cigua-worker -listen 127.0.0.1:18780 -store-dir /tmp/cigua-discord/store \
  -alerts /tmp/cigua-discord/alerts.yaml -alert-interval 2s &
```

Ask the worker to scan the example repository, which has critical
supply-chain findings. The worker stores them, and the rule sees them at
its next evaluation:

```sh
curl -s -w '%{http_code}\n' http://127.0.0.1:18780/ \
  -H 'content-type: application/cloudevents+json' \
  -d '{"specversion": "1.0", "id": "scan-1", "type": "dev.cigua.scan.requested.v1", "source": "guide", "data": {"kind": "path", "ref": "examples/vulnerable-agent-repo"}}'
```

You should see `202`. Wait two seconds, then look at what the stand-in got:

```sh
jq . /tmp/cigua-discord/received.jsonl
```

You should see:

```json
{
  "path": "/api/webhooks/123/secret-token",
  "body": {
    "allowed_mentions": {
      "parse": []
    },
    "content": "Cigua alert critical-supply-chain: 9 findings since 12:39 UTC. Query: severity>=high since:24h severity:critical"
  }
}
```

The alert holds the rule, the count and the query: no file content and no
finding text. The store records the firing in its decision log:

```sh
./bin/cigua decisions --api http://127.0.0.1:18780 'kind:alert_fired' --format explain
```

You should see:

```text
2026-12-11T12:49:02Z  alert_fired  allow  672f4ff8-9f37-4f37-bf9b-edfa0622f79e
  An alert rule fired.
  Rule critical-supply-chain: 9 records.
  Severity>=high since:24h severity:critical.
  Dedup: critical-supply-chain:2994988.
  Delivered: discord.
```

`cigua alerts --api http://127.0.0.1:18780` lists the rule with its
`last_fired` time. Stop the worker and the stand-in:

```sh
pkill -f 'cigua-worker -listen 127.0.0.1:18780|receiver.py 18781'
```

## 6. Update the docs

In the same change:

- add a row to the channel table in
  [integrations.md](../integrations.md#alerts-on-call-and-tickets), and the
  type to what a repeat does there;
- add the type to the `store.alerts.channels` comment in
  `deploy/helm/cigua/values.yaml`, then run `make reference` (the Helm
  values page is generated from it);
- name the service in threat T170 in
  [threat-model.md](../threat-model.md), which covers channels that copy
  security data to outside systems;
- add a line under `Unreleased` in `CHANGELOG.md`.

A channel that behaves like the existing ones needs no ADR. One that needs
a new delivery rule, such as a ticket system that cannot be searched by
key, amends ADR-0037 ([Write an ADR](19-write-an-adr.md)).

## Clean up

If you followed along only to learn, undo the changes and rebuild:

```sh
git restore adapters/outbound/events/alerts.go adapters/outbound/events/alerts_test.go
go build -o bin/cigua-worker ./cmd/cigua-worker
rm -rf /tmp/cigua-discord
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `alert channel discord: unknown type "discord"` | The worker was built before step 4. Build it again. |
| `alerts: channel discord: DISCORD_WEBHOOK_URL is not set` | Set the variable the channel names in `urlEnv`. In the chart, put it in the Secret `store.alerts.secret` names. |
| `url has user info (user:password@host)` | Give credentials as a header from a Secret: `headersEnv: {Authorization: VAR}`. |
| `received.jsonl` stays empty | The worker found no scanners: run it from the repository root after `make build`. Check `cigua findings --api http://127.0.0.1:18780 'since:1h'`. |
| The rule fires once, then not again | It waits out its cooldown (by default its window) before it fires again. |
| A delivery keeps failing | Search `kind:alert_delivery_failed` with `cigua decisions`: each attempt is a record with the error, which names the host and never the URL. |

## What you learned

- A channel answers four questions: where it posts and what is secret, what
  it receives, whether the receiver drops repeats, and whether it opens
  tickets. Each answer is a case in `alerts.go`.
- Retries, deadlines, redirects and rate limits are shared, so a channel
  that answers the four questions gets them all.
- Alerts carry counts, the rule, the query and a link, never content, and
  secrets come only from the variables the alerts file names.

## Next steps

- Alert rules, suppressions and saved views:
  [search](../query.md#alerts-and-suppressions).
- Every channel type, and what each does with a repeat:
  [integrations](../integrations.md#alerts-on-call-and-tickets).
- Tickets from response playbooks use the same channels:
  `cigua-guard -playbook-channels` ([server flags](../reference/servers.md)).
