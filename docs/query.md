# Search: findings and decisions

Cigua keeps every finding and every decision it makes, and lets you search,
filter, count and export them ([ADR-0028](adr/0028-findings-store-and-query.md),
[ADR-0029](adr/0029-activity-log.md)). One query language serves the CLI,
the Scan API, saved views and (later) the console and alert rules.

Tutorial: [Search findings and decisions](guides/12-search-findings-and-decisions.md)
runs a guard with a store and searches it step by step.

## Where the data lives

| Deployment | Who writes | Who serves search |
|---|---|---|
| Local or one guard replica | `cigua-guard -store-dir DIR` | the guard's Scan API |
| Cluster | guards publish CloudEvents (`K_SINK`); `cigua-store` (Helm `store.enabled`) stores them | `cigua-store` |
| Large fleets | the SIEM, through the OCSF findings on the bus | your SIEM |

The store keeps 30 days by default (`-retention`, Helm `store.retention`).
It holds redacted evidence only. Decisions never hold content or argument
values; tool-call arguments are kept as a `sha256:` digest.

A delete rewrites each hourly segment it touches to a temporary file and
renames that over the segment. When the rename fails, the delete reports the
error and the old segment is loaded back, so its records stay searchable;
the segments already rewritten stay deleted (B479; tested with a failing
rename, `TestFailedReplaceReloadsTheSegment`, B526).

A write returns once an fsync that began after it has finished, and callers
share that fsync (B388). A record is searchable from the moment it is
appended, before that fsync: a query or an alert rule can count a record
that a crash in the next few milliseconds then loses, or whose write fails.
The audit log does not go through this store; it fsyncs each entry itself.

## Query language

```
severity>=high agent:spiffe://acme/* control:flow since:24h -action:allow "send_email"
```

| Term | Meaning |
|---|---|
| `field:value` | equals, case-insensitive; `*` makes it a glob; `field:a,b` is any of |
| `field!=value` | not equal |
| `field>=value`, `>`, `<=`, `<` | ordered: severity and action by rank, numbers numerically |
| `field~value` | contains |
| `-term` | negates the term |
| `since:24h`, `until:2026-12-01` | time bounds: a duration back from now (`s`, `m`, `h`, `d`) or an RFC 3339 time or date |
| `sort:time` | oldest first (default newest first) |
| `limit:100` | page size (1–1000) |
| `word` or `"a phrase"` | free text in titles, messages, reasons and evidence |

All terms must match. An unknown field is an error, never ignored.
Queries are bounded: 32 terms, 4096 characters, and at most 1M records read
from disk. Indexed fields are answered from in-memory postings.

## Fields

`cigua findings --fields` and `cigua decisions --fields` list them, as does
`GET /v1/fields`.

**Findings:**
- Indexed: `detection`, `category`, `severity`, `action`, `source`, `owasp`
  (OWASP LLM Top 10 2025 id), `owasp_2026` (2026 id), `agentic`, `atlas`,
  `agent`, `route`, `tool`, `server`, `direction`, `protocol`, `control`,
  `coverage`, `resource_kind`.
- Not indexed: `resource`, `location`, `model`, `request`, `uid`, `score`.

**Decisions:**
- Indexed: `kind`, `action`, `control`, `agent`, `session`, `route`, `tool`,
  `server`, `class`, `detection`, `coverage`, `untrusted`, `off_plan`,
  `actor`, `decided_by`, `detector`, `direction`, `flow_mode`, `flow_match`,
  `provenance`, `provenance_error`, `session_source`, `parent_source`,
  `parent_agent`, `parent_session`, `root_session`, `a2a_delegated_by`.
- Not indexed: `live_action`, `protocol`, `profile`, `tainted_name`,
  `tainted_arg`, `unexplained_arg`, `unsourced_id`, `destination`,
  `off_allowlist`, `flow_hit`, `flow_saturated`, `no_session`, `unknown_session`, `grant`,
  `approval`, `args_digest`, `request`, `uid`.
- Tool-call events record the flow facts in every flow mode: in `monitor`
  mode `flow_hit` lists what the rule would have held while `control` stays
  `policy`. `flow_saturated` marks a session past its value bound,
  `no_session` a call under a flow policy without a session id,
  `unknown_session` a call in a session the guard never saw after the agent
  read untrusted content in another one (ADR-0044), and
  `provenance_error` (`record`, `lookup`) a flow store failure the core
  failed closed on. `session_source` says where the session id came from:
  `claim`, `gateway`, `key` or `client`; `unsigned` when the AgentPolicy
  names session keys and no claim came; `client_ignored` when the client
  named a session its AgentPolicy does not accept. Search
  `session_source:client` for the calls whose session the agent chose.
  `parent_source` says where a tool call's parent session came from
  (`claim`, `client`, `seen`) or why it was ignored (`unsigned`,
  `client_ignored`, `unseen`; B235). `parent_agent` and `parent_session`
  name that parent, and `root_session` the root session a signed claim
  names (`txn`): search `root_session:ID` for every call of one task tree
  (B303).
  Inspection events carry `provenance` (`trusted`, `user`,
  `model`, `untrusted`).

**Decision kinds:**
- `inspection`, `tool_call`;
- `approval_requested`, `approval_decided`, `approval_used`;
- `grant_created`, `grant_used`, `plan_submitted`;
- `quarantined`, `released`, `quarantine_ended` (one of several quarantines
  of the agent ended and another still holds it: the agent is not released,
  B560);
- `playbook_run`, `playbook_dry_run`, `playbook_limited` (a response
  playbook acted, would have acted, or was past its rate limit; Phase 18.6);
- `suppression_created`, `suppression_removed`, `alert_fired`,
  `alert_delivered` (a channel took an alert on a retry),
  `alert_delivery_failed` (one failed attempt: retried later, or the
  channel is given up) (ADR-0030);
- `a2a_delegated` (an identity used another identity's A2A contexts or
  tasks as a delegate its AgentPolicy lists; `a2a_delegated_by` names the
  policy, ADR-0048 amendment 3);
- `scan_failed` (a scan the worker was asked for did not complete: a
  scanner failed or none handles the artifact, so it is not known to be
  clean; the reasons name the target and the scanners, B519).

A `tool_call` event records the final outcome of the call: `allow` with the
`approval` id when a human approval let it through, `require_approval` with
the pending approval id otherwise.

## Saved views

Defined once in `catalog/views.yaml`:
- `high-severity-24h`
- `flow-control-hits`
- `detection-only-critical`
- `pending-approvals`
- `blocked-tool-calls`
- `kill-switch`
- `playbook-runs`: response playbook runs, dry runs and rate-limited triggers (Phase 18.6)
- `a2a-delegated`: A2A contexts and tasks used by a delegate of their owner
  in the last seven days (ADR-0048). No alert rule watches it by default; add
  one that names the view to be told ([alerts](#alerts-and-suppressions))
- `shadow-disagreements`: a shadow detector would have decided differently (ADR-0035)
- `bench-regressions`: a scheduled Bench check failed its gate (ADR-0035)
- `scan-failures`: a scan the worker was asked for did not complete (B519)

Use them with `--view NAME` or `?view=NAME`. Extra terms narrow the view.

**Your own views** (B253) go in a file of the same format, given to the
store-mode worker (`-views-file FILE`, env `CIGUA_VIEWS_FILE`) and to the
console (`cigua ui --views-file FILE`); Helm renders the `views:` value into
both. They are added after the shipped ones: a shipped name is refused, and
each query and column is checked against the field registry at start-up,
so a mistake stops the process with an error that names the file. The
store's API, `GET /v1/views` and alert rules then know them. The console
expands a view itself before it searches, so it also works against a store
started without the file. `cigua findings --view` and a guard's built-in
store still know only the shipped views.

```yaml
views:
  - name: team-refunds
    collection: decisions
    query: tool:refund since:7d
    columns: [agent, tool, action, control]
```

**Facets** count indexed fields only (marked in `cigua findings --fields`),
from the index's postings without reading records. The console shows the
findings facets severity, detection, category, action, control, coverage,
agent, route, tool, owasp, owasp_2026, agentic and atlas, and the decisions
facets kind, action, control, coverage, detection, agent, route and tool.

## CLI

```sh
cigua findings --store DIR 'severity>=high since:24h'
cigua findings --api https://cigua-store --view high-severity-24h --format csv
cigua decisions --api https://cigua-store 'kind:tool_call control:flow agent:spiffe://acme/*'
cigua decisions --store DIR --facets control,tool 'since:7d'
```

- **Formats:** `table`, `json` and `csv` for both; `ocsf` and `sarif` for
  findings; `explain` for decisions, which prints each decision's outcome and
  why in plain sentences. Arguments are named, never their values. A call's parent (agent and session) and the root session of a signed claim are named too (B472), quoted and cut at 80 characters, since a client chose them; the record keeps no earlier ancestors than these. These are
  the sentences the console's record page and timeline show
  (`cigua decisions --format explain 'kind:tool_call action:require_approval since:1h'`).
- **Remote mode** renders on the server through the same presenters, so
  local and remote output are identical.
- **Facets:** `--facets` prints the `/v1/facets` reply in both modes,
  `{"facets": {field: [{"value", "count"}]}}` with the 10 most frequent
  values per field (B397).
- **API key:** set it in `CIGUA_QUERY_KEY`.
- **A store a guard is writing:** `--store` opens the directory read-only,
  so it is safe while a guard or `cigua-store` writes it: a record being
  written is skipped, not cut, and retention is left to the writer. The
  CLI reads the store as it was when the command started. A privacy
  delete that rewrites a segment during a query can make that query fail;
  run it again. For a store that is busy, prefer `--api` against the
  process that writes it (B398).

## Scan API

| Route | Returns |
|---|---|
| `GET /v1/findings?q=&view=&limit=&cursor=` | `{items: [OCSF events], next, scanned}` |
| `GET /v1/decisions?q=&view=&limit=&cursor=` | `{items: [decisions], next, scanned}` |
| `GET /v1/facets?collection=&q=&fields=a,b&top=` | `{facets: {field: [{value, count}]}}`, most frequent first |
| `GET /v1/export?collection=&q=&view=&format=&columns=&limit=` | OCSF lines, SARIF, CSV, table or JSON lines; up to 100,000 records |
| `GET /v1/activity?agent=&session=&since=` | one agent's timeline: decisions joined with the findings of the same requests |
| `GET /v1/fields`, `GET /v1/views` | the registries and the saved views |

**Access:**
- Read-only query keys (`CIGUA_QUERY_KEYS`, `name=token`) and approver keys
  can search. Query keys can do nothing else.
- Application keys, which agents hold, cannot search: an agent must not
  learn what is watched (T151).
- Without keys, search is locked unless the server listens on loopback.

**Cursors** are stable: records written between pages neither repeat nor
shift the rest of a newest-first query.

## Alerts and suppressions

Alert rules are saved views plus a threshold and a window, evaluated by the
store (ADR-0030). Configure them with `-alerts FILE` on the store-mode
worker or `store.alerts` in Helm:

```yaml
rules:
  - name: blocked-burst
    view: blocked-tool-calls     # a saved view
    query: "tool:send_email"     # optional: narrows the view
    threshold: 5                 # records in the window (default 1)
    window: 10m
    cooldown: 1h                 # default: the window
    severity: high
    channels: [ops, pager]
channels:
  ops:   {type: slack, urlEnv: SLACK_URL}
  pager: {type: pagerduty, routingKeyEnv: PD_ROUTING_KEY}
  hook:  {type: webhook, urlEnv: HOOK_URL, headersEnv: {Authorization: HOOK_AUTH}}
  bus:   {type: cloudevents, url: http://broker-ingress.knative-eventing.svc/cigua/default}
  # Chat, on-call and ticketing (ADR-0037); see integrations.md
  teams: {type: teams, urlEnv: TEAMS_WORKFLOW_URL}
  genie: {type: opsgenie, routingKeyEnv: OPSGENIE_KEY}
  jira:  {type: jira, urlEnv: JIRA_BASE_URL, project: SEC, issueType: Task, headersEnv: {Authorization: JIRA_AUTH}}
  gh:    {type: github, repo: acme/security, labels: [ai], headersEnv: {Authorization: GH_TOKEN_HEADER}}
  snow:  {type: servicenow, urlEnv: SNOW_INSTANCE_URL, headersEnv: {Authorization: SNOW_AUTH}}
```

- Secrets are named by environment variable, never written in the file.
  A URL with user info (`https://user:password@host`) is refused at start:
  give credentials as a header instead (`headersEnv: {Authorization: VAR}`).
- A rule fires at most once per cooldown, with a dedup key and a link to
  the matching records (`-alert-link-base`).
- An alert no channel accepted is retried at the next evaluation.
- The alert state is read back from the decision log at start, so a rule's
  cooldown, and the 90-minute retry window of its deliveries, must fit in
  the store's retention: a rule that would outlive it stops the store at
  start.

Suppressions hide matching records from alerts until they expire (at most
30 days). They never hide a record whose action is `block`, and they never
change enforcement or search:

```sh
export CIGUA_QUERY_API=https://cigua-store CIGUA_APPROVER_KEY=...
cigua suppressions add --reason "load-test agent" --ttl 24h 'agent:spiffe://acme/loadtest'
cigua suppressions add --collection decisions --reason "tuning" --ttl 2h 'kind:tool_call tool:refund'
cigua suppressions list
cigua suppressions remove ID
cigua alerts                     # rules and when each last fired
```

Every `cigua` command that sends a key to an API (`findings`, `decisions`,
`suppressions`, `alerts`, `feedback`, `approvals`, `agent quarantine`,
`release` and `grant`, `coverage --scan-api`, `ui`) takes an `https` URL, or
`http` to a loopback host. It refuses `http` to any other host, because the
key would cross the network in clear text, and it never follows a redirect.
Where the network encrypts for you (a service mesh with mTLS), set
`CIGUA_ALLOW_INSECURE_HTTP=1` to allow `http`; the Helm chart sets it for the
console, which reaches the guard and the store at their Services.

| Route | Access |
|---|---|
| `GET /v1/alerts` | query or approver key |
| `GET /v1/suppressions` | query or approver key |
| `POST /v1/suppressions` `{collection, query, reason, ttl or expires}` | approver key; audited |
| `DELETE /v1/suppressions/{id}` | approver key; audited |

## Performance

These figures come from a laptop with 1M findings (`CIGUA_SCALE_TEST=1 go
test ./adapters/outbound/findingstore -run TestScaleOneMillion`). They are
not a capacity guarantee.

| | |
|---|---|
| Ingest | about 96,000 findings/s, one fsync per batch of 1,000; callers that publish one record at a time share an fsync (B388) |
| Reopen and re-index | 4.6 s |
| Indexed queries | p50 0.5 ms, p95 2 ms (target 300 ms) |
| Facets over all 1M | 8 ms |
