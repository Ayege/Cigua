# ADR-0030: Alerting and suppression

- Status: Accepted
- Date: 2026-12-02
- Deciders: Cigua maintainers
- Related: ADR-0028 (findings store and query language), ADR-0029 (decision log), completion plan M4

## Context

Findings and decisions are stored and searchable (ADR-0028, ADR-0029), but
nobody is told when something happens. Operators need to be paged when an
attack pattern shows up and to quiet known noise (a load-test agent, a
detector being tuned) without changing what the guard enforces.

## Decision

**Alert rules reuse saved views.** A rule is a saved view
(`catalog/views.yaml`), optionally narrowed by a query in the same language,
plus a threshold, a window, a cooldown, a severity and channels. The store
(the store-mode `cigua-worker`) evaluates every rule each `-alert-interval`
(default 1m). It counts matching records within the window and fires when
the count reaches the threshold. A rule fires at most once per cooldown
(default: the window). Each firing carries a stable dedup key (rule plus
cooldown bucket) and a link to the matching records (`-alert-link-base`).

**Channels:** `webhook` (the alert as JSON, optional headers),
`slack` (incoming webhook), `pagerduty` (Events API v2, `dedup_key`,
severity mapped critical/error/warning/info) and `cloudevents`
(`dev.cigua.alert.fired.v1`, for a Knative broker). Delivery reuses the
CloudEvents publisher's retries. An alert that no channel accepted is not
counted as fired, so the next evaluation retries it. A channel that fails
does not stop the others. Every firing is recorded in the decision log
(`alert_fired`).

**Configuration:** one YAML file (`-alerts`, Helm `store.alerts`) holds
rules and channels. Secrets (Slack and PagerDuty URLs, routing keys, header
values) are named by environment variable (`urlEnv`, `routingKeyEnv`,
`headersEnv`) and come from a Secret (`store.alerts.secret`); the file
itself is a ConfigMap. Unknown views, channels, fields or a missing secret
stop the store at start.

**Suppressions hide records from alerts, never from enforcement:**
- A suppression is a query on one collection, with a reason, the approver
  (from the approver key, never from the request body) and an expiry of at
  most 30 days. It may not carry `since`/`until` (the expiry bounds it),
  and must have at least one filter.
- Records whose action is `block` are never suppressed: a blocked attack
  always counts. Alerts report how many records were suppressed.
- Only approver keys may create or remove one (`POST`/`DELETE
  /v1/suppressions`). Each change is validated, then audited (refused if
  the audit log is set and unavailable), then stored, and recorded in the
  decision log (`suppression_created`, `suppression_removed`).
- They are kept in `suppressions.json` on the store volume, rewritten
  atomically. The store is the single writer.

Records stay in the store and in search whether or not they are suppressed.

## Consequences

- Alerting needs the store (`store.enabled`); a guard without a store has
  no alerts. The guard's own store mode serves search but not alerting.
- Cooldowns are in memory: a restart may repeat the last alert once.
- With rules set, the store's NetworkPolicy allows DNS and HTTPS egress
  (Slack, PagerDuty) plus `store.alerts.egressTo`; without rules it keeps no
  egress.
- Feedback labels (M4.3) are a separate change.

## Alternatives considered

- **Prometheus Alertmanager:** good for metrics, but rules would be PromQL
  over counters, not the query language over records, and suppressions
  would not see the `block` exception. Metrics alerts stay available
  through the existing Prometheus metrics.
- **Suppressions applied in the guard:** rejected. A suppression must
  never change a decision, so it is applied only where alerts are counted.

## Amendment (2026-12-03): rule states

A rule is `never` (not fired since the evaluator started), `firing` (fired,
and within its cooldown: it cannot fire again yet) or `quiet` (cooldown
over). `domain.AlertRule.StateAt` decides the state; the evaluator and the
console both use it. Before, the console showed `firing` within the
window while the evaluator muted the rule for the cooldown, so the two
disagreed whenever a cooldown was set.

## Amendment (2026-12-07): alert delivery

- A channel URL with user info (`https://user:password@host`) stops the
  store at start. The password would sit in the alerts file or in a
  variable read as a URL; credentials go in a header from a Secret
  (`headersEnv: {Authorization: VAR}`). The error names the channel and
  points to `headersEnv`; it never quotes the URL (B106).
- Rules are evaluated four at a time (the channels of one firing were
  already notified together). With N rules whose channels all hang, an
  evaluation takes about N/4 notification bounds (15 s each) instead of N.
  Each rule touches only its own firing, and the shared state stays under
  one lock (B102).
- Every failed delivery attempt is an `alert_delivery_failed` event: one
  that is retried carries `retry: <channel>`, the attempts so far and when
  the next is due; the last carries `failed: <channel>`. At start the
  evaluator reads them back with the firings, so a store that restarts
  (or crash-loops) keeps the backoff and gives a channel up after 6
  attempts in all, instead of trying once per start without end. An
  attempt cut short by shutdown does not count. The firing state has been
  rebuilt from the decision log since the pre-production review, so the
  consequence "cooldowns are in memory" no longer holds (B105).
- Jira, GitHub and ServiceNow cannot deduplicate a create. Each ticket is
  now filed under a ticket key (`cigua-alert-` and 16 hex characters of
  the SHA-256 of the channel name and the dedup key: a label takes no
  spaces, GitHub's at most 50 characters, and a ServiceNow query value
  must not hold `^`). Jira and GitHub add it as a label; ServiceNow sets
  it as `correlation_id` (this replaces "the dedup key as
  `correlation_id`" of ADR-0037) and puts the dedup key in the
  description. Before every create the channel looks the key up (Jira
  `search/jql`, or `search` on Data Center; GitHub issues by label;
  ServiceNow `sysparm_query=correlation_id=`), and a reply counts only if
  a ticket in it carries the key. A create whose outcome is unknown is no
  longer given up: it is retried, and the lookup finds the ticket. A
  failed lookup stops the create and is retried. No shipped channel
  reports `Unknown` any more; the evaluator still honours it for a
  notifier that cannot look up (B45).

## Amendment (2026-12-08): alert delivery follow-ups

- A failed attempt's error text is stored after `error: `, the last
  reason of its `alert_delivery_failed` event. Before, the bare text came
  last, and an error that began with `failed: ` or `delivered: ` read as a
  give-up or a delivery at start. Events of the older form are still read:
  an event with no `error: ` reason is read without its last reason
  (B327).
- The evaluator rebuilds its state from the decision log, so the store's
  retention must cover each rule's cooldown and the 90-minute retry window
  of its deliveries. A rule that would outlive the retention stops the
  store at start (`app.Alerts.Retention`, from the store's `-retention`).
  Forgetting a firing would only repeat an alert, never hide one, but the
  refusal makes the dependency visible instead of a surprise after a
  restart (B104).
- Repeats (B103). A channel that fails is retried within the notification
  and at later evaluations, so a receiver that processed a request but
  answered with a timeout or a 5xx is sent the firing again. PagerDuty
  (`dedup_key`), Opsgenie (`alias`) and CloudEvents (`id`) collapse
  repeats; the generic webhook carries `dedup_key`, and its receiver is
  expected to deduplicate on it. Slack and Teams can neither deduplicate
  nor be read back, so they are now treated like a ticket create within
  one notification: a request is repeated at once only when it certainly
  never arrived (no connection, a refused certificate, 429). Across
  evaluations they stay at least once: a lost alert costs more than a
  repeated chat message, so a timeout or 5xx is retried with the backoff,
  at most 6 attempts, instead of being given up as `Unknown`. A burst of
  three posts within seconds is no longer possible.
- GitHub files the ticket key in the issue body, as an HTML comment
  GitHub does not render, instead of as a label: a label per ticket piled
  up in the repository (B323). The lookup lists the issues labelled
  `cigua` updated since 6 hours before the firing (every attempt of a
  firing carries its time; the margin covers clock skew and a firing that
  a crash repeats), 50 a page and at most 20 pages, following `Link:
  rel="next"` only on the channel's own host, since the requests carry
  its token. An issue counts when its body carries the key, or, for
  tickets filed before this change, when a label is the key. Jira keeps
  the key as a label (Jira labels are free strings, not repository
  objects) and ServiceNow as `correlation_id`.

## Amendment (2026-12-10): playbook tickets

Response playbooks (Phase 18.6, ADR-0036 amendment of 2026-12-10) open
tickets through the same channels and the same `ports.AlertNotifier`. A
guard reads them from `-playbook-channels`, a file in this format with
channels only (`wiring.PlaybookChannels`; a file with rules is refused,
since rules run in cigua-store). The ticket is an `Alert` whose rule is
`playbook <name>`, with the agent in its query and a dedup key per agent
and window, so channels that look tickets up open one per agent per
window. In a cluster, a rule on the new `playbook-runs` view
(`kind:playbook_run`) opens it from the store instead, so guard pods hold
no channel secrets.
