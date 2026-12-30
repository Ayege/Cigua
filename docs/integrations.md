# Integrations: SIEM, alerting, ticketing, frameworks and CI

Phase 11 (ADR-0037). Every integration is an adapter, a configuration file or
a thin hook over the Scan API: the decision always comes from the same
SecurityProfile, Rego bundle and detectors. LLM providers have their own page:
[providers](providers.md).

## SIEM

Cigua emits OCSF findings and decisions as CloudEvents (`guard.sink`,
`worker.sink`, `bench.sink`). The OpenTelemetry Collector (contrib
distribution) forwards them; the pipelines are configuration in
[`deploy/otel/siem/`](https://github.com/Ayege/Cigua/tree/main/deploy/otel/siem),
one file per destination, merged with repeated `--config` flags:

```sh
CIGUA_SIEM_AUTHORIZATION="Bearer $TOKEN" otelcol-contrib --config base.yaml --config tls.yaml --config splunk.yaml --config sentinel-dcr.yaml
# then point Cigua's sink at the collector, with the header from a Secret
# and the collector's CA from a ConfigMap:
kubectl -n cigua-system create secret generic cigua-siem --from-literal=authorization="Bearer $TOKEN"
helm upgrade cigua deploy/helm/cigua --reuse-values --set guard.sink=https://cigua-siem.cigua-system.svc:8088/events \
  --set guard.sinkHeaders.Authorization.secret=cigua-siem --set guard.sinkHeaders.Authorization.key=authorization \
  --set guard.sinkCA.configMap=cigua-siem-ca
```

The collector accepts only senders that present the `Authorization` header
in `CIGUA_SIEM_AUTHORIZATION`, and does not start without it.
`guard.sinkHeaders`, `worker.sinkHeaders` and `bench.sinkHeaders` send it
from a Secret key, to their own sink only (B46); outside the chart,
`CIGUA_SINK_HEADERS_ENV=Authorization=VAR` names the variable that holds it.
An alert channel sends it with `headersEnv`. Credentials in the sink URL
still work but put the token in the Helm values; the [SIEM README](https://github.com/Ayege/Cigua/tree/main/deploy/otel/siem#moving-the-credential-out-of-the-sink-url)
says how to move them. Events wait on disk until the SIEM has taken them
(`file_storage` in `CIGUA_SIEM_QUEUE_DIR`: mount a volume that outlives the
pod) and failed exports are retried, so a SIEM outage or a collector restart
loses nothing. `datadog.yaml` and `sentinel.yaml` are weaker: their exporters
take events off the disk and hold them in memory until they are sent, so a
collector that stops during an outage of Datadog or Application Insights loses
them. `secops.yaml` and `sentinel.yaml` queue on disk but have no
exporter retry setting: their clients retry on their own.

`tls.yaml` serves the receiver over TLS, so the header and the findings do
not cross the network in clear (B128); the publishers trust a private CA with
`guard.sinkCA`, `worker.sinkCA` and `bench.sinkCA` (outside the chart,
`CIGUA_SINK_CA_FILE`). On Kubernetes, `kubectl -n cigua-system apply -k
deploy/otel/siem` runs the collector with TLS always on, its queue on a
PersistentVolumeClaim and a NetworkPolicy that admits only Cigua's
publishers. `mtls.yaml` (B370, opt in) also requires a client certificate on the receiver,
which the publishers present with `guard.sinkClientCert`, `worker.sinkClientCert`
and `bench.sinkClientCert`. The [SIEM README](https://github.com/Ayege/Cigua/tree/main/deploy/otel/siem)
says how the publishers check the certificate and, under
[On Kubernetes](https://github.com/Ayege/Cigua/tree/main/deploy/otel/siem#on-kubernetes),
which Secrets the collector needs and the guard's egress rule.

| SIEM | File | Path |
|---|---|---|
| Splunk Enterprise / Cloud | `splunk.yaml` | HTTP Event Collector, sourcetype `ocsf:cigua` |
| Elastic Security | `elastic.yaml` | Elasticsearch index `cigua-ocsf` |
| Datadog Cloud SIEM | `datadog.yaml` | Datadog Logs |
| Microsoft Sentinel | `sentinel-dcr.yaml` | OTLP into a Data Collection Rule; table `OTelLogs`, queried through the `CiguaOcsf` function |
| Microsoft Sentinel | `sentinel-eventhub.yaml` | Event Hubs into a Data Collection Rule; custom table `CiguaOcsf_CL` (Azure preview) |
| Microsoft Sentinel | `sentinel.yaml` | workspace-based Application Insights (`AppTraces`); the older path |
| Google SecOps | `secops.yaml` | Cloud Logging, ingested by a SecOps feed |
| AWS Security Lake | `securitylake-firehose.yaml` | CloudWatch Logs, then Firehose writes partitioned Parquet into the custom source |
| AWS Security Lake | `securitylake.yaml` | OCSF JSON staged in S3 for a conversion job of your own |

Each log record's body is the CloudEvent JSON with the OCSF finding in
`data`, so SIEM parsers read OCSF fields directly. `hack/e2e/siem.sh` checks
that one finding reaches the Splunk, Elastic and Datadog intake APIs (fakes)
over TLS, and that an outage of the three loses nothing, for Splunk and
Elastic also when the collector is killed during it; CI runs it whenever these
files change. `hack/e2e/siem-k8s.sh`
runs the Kubernetes manifest on kind.

The collector has no exporter for the Azure Logs Ingestion API and cannot
write Parquet, so the Sentinel and Security Lake paths use what it does
have:
- **Sentinel.** `sentinel-dcr.yaml` goes straight to a Data Collection Rule
  but lands in the built-in `OTelLogs` table. `sentinel-eventhub.yaml`
  reaches a custom table through an event hub.
- **Security Lake.** Amazon Data Firehose converts to Parquet with a Glue
  table. Security Lake takes OCSF 1.3 and earlier from custom sources, so
  `securitylake-firehose.yaml` writes Cigua's 1.8.0 findings down to 1.3 for
  this destination only.

The Azure and AWS templates are in `deploy/otel/siem/azure/` and `aws/`.
`hack/e2e/siem.sh` runs the collector's `validate` on each of these pipelines
and checks the Security Lake records against OCSF 1.3 with a fake CloudWatch
Logs. Nothing has been sent to Azure or AWS and no template has been deployed
(backlog B30, B32).

The supported dashboard is Grafana (`deploy/grafana/cigua-dashboard.json`).
`examples/perses/` has the same panels as a Perses dashboard. It is an
unsupported example: Perses is a CNCF Sandbox project, so it is not part of
the chart.

### Alert on a change of unknown outcome

The pipelines above carry findings and verdicts, not the audit log, and the
alert rules below read the findings store, so neither sees an
`<action>.unknown` record (a change that may or may not have been made; see
the [runbook](operations.md#a-change-of-unknown-outcome-actionunknown)). To
alert on it, have your SIEM collect the guard's audit entries: one JSON
object per line of `entries.jsonl` in a directory or volume, one object under
`PREFIX/<pod name>/entries/` on S3. A rule in the
[Sigma](https://sigmahq.io/) format, to convert to your SIEM's query
language (map the field to the name your ingestion gives `record.action`):

```yaml
title: Cigua change of unknown outcome
status: experimental
logsource:
  product: cigua
  service: audit
detection:
  unknown:
    record.action|endswith: '.unknown'
  condition: unknown
level: high
```

Without a SIEM, the same test on a file, for a scheduled job that reports any
output:

```sh
jq -c 'select(.record.action | endswith(".unknown"))' /var/lib/cigua/audit/cigua-guard-*/entries.jsonl
```

## Alerts, on-call and tickets

Alert rules (ADR-0030, [search](query.md#alerts-and-suppressions)) deliver to these channel
types: `webhook`, `slack`, `pagerduty`, `cloudevents`, and since ADR-0037:

| Type | Sends | Settings |
|---|---|---|
| `teams` | Adaptive Card to a Teams workflow webhook | `urlEnv` |
| `opsgenie` | Opsgenie alert, dedup key as `alias`, priority from severity | `routingKeyEnv` (API key), optional `url` (EU region) |
| `jira` | Jira issue (REST v2), labelled with its ticket key | `urlEnv` (site), `project`, `issueType` (default Task), `labels`, `headersEnv: {Authorization: ...}` |
| `github` | GitHub issue labelled `cigua`, ticket key in the body (a hidden HTML comment) | `repo: owner/name`, `labels`, `headersEnv: {Authorization: ...}` |
| `servicenow` | Incident (Table API), ticket key as `correlation_id`, dedup key in the description | `urlEnv` (instance), `headersEnv: {Authorization: ...}` |

Alerts carry the rule, counts, the query, the dedup key and a link, never
prompt or tool content (T170). A rule fires once per cooldown, so a ticket
channel opens at most one ticket per rule per cooldown. To add a channel
type, follow [Add an alert channel](guides/20-add-an-alert-channel.md).

Each channel is delivered on its own. One notification, retries included,
is bounded to 15 s, and redirects are not followed. A channel that fails is
retried at later evaluations, 30 s after the failure and doubling to
15 minutes (longer when the channel asks with `Retry-After`), 6 attempts in
all. Each failed attempt is an `alert_delivery_failed` record in the
decision log, and a success on a retry an `alert_delivered` record
([search](query.md)). A channel URL must be https; plain http is allowed
only for loopback and for a `webhook` or `cloudevents` receiver at a `*.svc`
host, such as the Knative broker
`http://broker-ingress.knative-eventing.svc/...`. A URL with user info stops
the store at start: put credentials in `headersEnv`.

Because a failed delivery is retried, a receiver that processed a request but
answered with a timeout or a 5xx can be sent the same firing again. What
each channel does with a repeat (B103):
- `pagerduty` (`dedup_key`), `opsgenie` (`alias`) and `cloudevents` (`id`)
  collapse repeats themselves.
- `webhook`: the JSON carries `dedup_key`, the same in every attempt and
  retry of one firing. A receiver should drop a `dedup_key` it has
  already handled.
- `slack` and `teams` cannot deduplicate, and an incoming webhook cannot be
  read back. They are delivered at least once: within one notification a
  request is repeated only when it certainly never arrived (no
  connection, a refused certificate, 429), and a timeout or 5xx is
  retried at the next evaluations. A slow receiver that posted anyway can
  show the alert again, at most 6 times in all. A missed security alert
  costs more than a repeated chat line.
- `jira`, `github` and `servicenow` look their ticket up before each
  create (below).

Jira, GitHub and ServiceNow cannot deduplicate a create, so each ticket is
filed under a ticket key, `cigua-alert-` and 16 hex characters (a hash of
the channel name and the dedup key), and the channel looks the key up
before every create. A create that timed out or got a 5xx, or that a crash
cut short, is then retried at the next evaluation and finds the ticket
instead of opening a second one. The lookups:

| Type | Lookup | Account needs |
|---|---|---|
| `jira` | `GET /rest/api/2/search/jql?jql=labels = "<key>"`; on 404 (Jira Data Center) `GET /rest/api/2/search` with the same query | Browse projects |
| `github` | `GET /repos/{owner}/{repo}/issues?labels=cigua&state=all&since=<6 h before the firing>&per_page=50`, page by page on the same host, matching the key in each body | read on issues, and push access so GitHub keeps the labels it is sent |
| `servicenow` | `GET /api/now/table/incident?sysparm_query=correlation_id=<key>` | read on `incident` |

A reply counts only if a ticket in it carries the key. A lookup that fails
(401, 403, an unreadable reply) stops the create, and the delivery is
retried like any failure, so an account that can create but not read never
opens a ticket: grant read access. Limits:
- Jira Cloud's search is eventually consistent; a retry comes at least
  30 s after the failed create, which is usually enough.
- GitHub drops the labels, `cigua` included, when the token has no push
  access; the lookup then finds nothing, and a retried create can open a
  second issue.
- GitHub keeps the key in the issue body, not as a label, so the
  repository does not gain a label per ticket (B323). Every attempt of a
  firing carries the firing's time, and the lookup reads the issues
  labelled `cigua` updated since 6 hours before it: a crash during a first
  create followed by more than 6 hours of downtime can open a second
  ticket. More than 1,000 such issues (20 pages) fail the lookup. An issue
  counts only if it is labelled `cigua` and its body carries the key.
  Labelling takes triage access, so only accounts with it can make the
  channel skip a ticket. Issues filed before this change, with the key as
  a label, are still found, and their `cigua-alert-*` labels can be
  deleted.

## Agent frameworks (API intercept)

When an app calls the model or its tools directly instead of through the
gateway, it can ask the guard through the Scan API. `pip install cigua-sdk`:

```python
from cigua_sdk.scan import CiguaScan
from cigua_sdk.session import SessionSigner
cigua = CiguaScan("http://cigua-guard:8080", api_key=os.environ["CIGUA_API_KEY"],
                  agent="spiffe://acme.dev/ns/support/sa/bot", session=task_id,
                  session_signer=SessionSigner.from_env())
```

The client fails closed by default (`fail_open=False`): if the guard is
unreachable the hook blocks. Match the profile's failure mode. `fail_open`
covers outages only: a refused request (a bad API key, a wrong URL, 501)
raises `CiguaConfigError` whatever it is set to, and a reply without a known
action is never read as allow.

Information-flow control ([ADR-0016](adr/0016-agent-information-flow-control.md))
works on this path too. Give the client the agent identity and one session id
per task, signed: the guard takes the session from the signed claim
(`CIGUA_SESSION_KEY`, `CIGUA_SESSION_KEY_ID`, and the key id in the
AgentPolicy's `sessionKeys`), and the session the client names counts only
under `sessionSource: client`
([session identity](runtime-guard.md#session-identity), ADR-0044).
`scan(text, TOOL_RESULT)` records the result's values in that session (the
tool hooks below do this for every tool result), and `toolcall` is decided
with them. Mark retrieved text that is not a tool result with
`scan(text, PROMPT, provenance="untrusted")`. A sub-agent passes
`parent_session=` (and `parent_agent=` when its identity differs) to
`CiguaScan`, so its calls count the parent task's flow state. The guard
counts the parent when the session claim signs it (`session_signer`; in
Go `scanapi.WithSession(scanapi.Session{..., Signer: signer})`, in
TypeScript `new CiguaClient(api, {session: {agent, id, signer}})`, B234),
under `sessionSource: client`, or with a task-bound key when the agent was
already recorded in it (B235). The API key must be allowed to act for the
agent and the parent agent, or the request is refused (403). On this path the labels are what the app reports: a tool
result sent as a plain PROMPT is not recorded.

| Framework | Hook | Notes |
|---|---|---|
| Any Python tool | `@guard_tool(cigua)` (`cigua_sdk.integrations.generic`) | AgentPolicy decides before the call; the result is inspected as TOOL_RESULT. On a redact verdict a string result is returned redacted and any other result raises `CiguaBlocked`. CrewAI, AutoGen/AG2, Semantic Kernel or plain code |
| LangChain / LangGraph | `CiguaCallbackHandler(cigua)` | chat model calls sent whole (images, audio and files too), prompts, tool calls and replies; callbacks cannot rewrite text, so a redact verdict blocks |
| OpenAI Agents SDK | `cigua_input_guardrail`, `cigua_output_guardrail`, `cigua_tool_guardrails` (openai-agents 0.3.3 or later) | a block or redact verdict trips an agent guardrail (guardrails cannot rewrite text); the input is sent whole, so images and files are inspected. The tool guardrails ask the AgentPolicy before a function tool runs (a denial becomes the result the model reads) and inspect its output as TOOL_RESULT (the model reads the redacted output or a notice). Hosted tools, handoffs and `Agent.as_tool` do not run tool guardrails |
| LiteLLM proxy | `cigua_sdk.integrations.litellm_guardrail.CiguaGuardrail` | each call and reply is sent whole (`/v1/scan/message`): text, images, audio, files and the tool calls of a reply, each call decided by the AgentPolicy of the guardrail's `agent` (without one, a guard with AgentPolicies blocks replies that call a tool). `pre_call` and `post_call` redact in place; a reply goes with its request's system prompt and model, for the prompt-leak rule and CG-AG-009. A streamed reply is held until it ends and inspected whole before the first chunk is sent; one the guard does not pass, or longer than `max_stream_bytes` (4 MiB), fails and sends nothing. The guardrail never windows a stream itself: windowed release is the profile's choice, so for windowed streams send LiteLLM's upstream calls through the gateway (ADR-0031 amendment, B319). A block raises LiteLLM's `GuardrailRaisedException` (400, logged as an intervention); no verdict stays a guardrail failure (500) |
| Claude Agent SDK | `cigua_hooks(cigua)`, `guarded_prompts(cigua, messages)` for a streamed prompt | `UserPromptSubmit` (blocks, also on a redact verdict), `PreToolUse` (deny), `PostToolUse` (images, PDFs and audio in the tool output are inspected as media, and one the guard inspects and does not pass, a redact verdict included, gives way to a short text saying it was withheld; one it cannot inspect passes with a warning unless `cigua_hooks(cigua, uninspected_media="withhold")`; every other string of the output is inspected; the strings the guard blocks or redacts are replaced in the tool's own output shape; every string but the constants the shape depends on, a short `type`, `mode`, `status` or `kind` and a few tools' own words such as `ExitWorktree`'s `action` or `LSP`'s `operation`, is withheld and the run stopped when none can be singled out or there is no verdict), `PostToolUseFailure` with `PostToolBatch` (the error text of a failed call is inspected as a tool result, and one that does not pass stops the run before the model reads it; Claude Code cannot replace it, so it stays in the transcript; a late background report is inspected as untrusted content). **With no extractor plugin, the default install, every image and PDF a tool reads passes unread, so an injection hidden in one is not seen**; `uninspected_media="withhold"` withholds them. Not covered: a background task's report that arrives while the turn is still running (one that arrives later is a prompt, inspected by `UserPromptSubmit`) and a skill's instructions; a gateway in front of the model API reads those requests. The hooks fail closed themselves; register them with `on_failure="block"` as well, so a hook that fails for another reason blocks |
| LlamaIndex | `cigua_sdk.integrations.llamaindex`: `CiguaCallbackHandler`, `guard_tools`, `CiguaQueryEngine` | LLM messages sent whole (image, audio, video and document blocks too), prompts and replies (a redact verdict blocks), tool calls and outputs (wrapper), queries and answers (engine wrapper). The instrumentation API cannot block, so it has no hook |
| Google ADK | `LlmAgent(..., **cigua_callbacks(cigua))` (`google_adk`) | the four model and tool callbacks; a model request and its reply are sent whole as a Gemini request and response (inline images, audio and files too); redacts in place and answers in place of what it blocks; a streamed reply's partials are held until ADK's aggregated reply passed |
| Semantic Kernel | `add_cigua_filters(kernel, cigua)` (`semantic_kernel`) | rendered prompts (a chat prompt whole, with its roles and images), function results, model-chosen function calls; a streamed result (`kernel.invoke_stream`) is held until it ends and inspected whole before its first chunk is yielded, a reply's redacted text going into its first chunk (B33). `guard_chat_service(cigua, service)` guards every model call of a chat or text service, with or without a kernel function (`ChatCompletionAgent.invoke`/`invoke_stream`, direct `get_chat_message_contents`/`get_streaming_chat_message_contents`, each round of the function-calling loop): the history is sent whole and the reply is inspected as a chat completion, both redacted in place; a stream is held until the model's stream ends and nothing is yielded before the whole reply passed (B548). Its function calls are still the kernel's auto filter's to decide: a call that would run them (function calling on, functions in the kernel) on a kernel without the filters raises `CiguaBlocked` before the model is asked. A redacted reply drops the provider's own copy (`inner_content`). Agents that hold their own client (`OpenAIAssistantAgent`, `OpenAIResponsesAgent`, `AzureAIAgent`, `BedrockAgent`) call no chat service: use the gateway |
| CrewAI | `register(cigua)`, `cigua_guardrail(cigua)`, `guard_tool(cigua, tool)` (`crewai`) | every LLM call (sent whole, with its images, audio and files), tool call and result, and task output. The hooks answer, because CrewAI discards what a hook raises and carries on; a structured answer that does not pass raises CrewAI's `HookAborted`, the one exception it does not discard |
| AutoGen / AG2 (classic `ConversableAgent`) | `register(agent, cigua)`, `cigua_reply(cigua)` (`autogen`) | messages before a reply (sent whole, with their images, audio and files) and when sent; tool calls and results on the synchronous path only, so guard the tool functions too |
| AG2 1.x (`ag2`: `Agent`, middleware) | `Agent(..., middleware=[cigua_middleware(cigua)])` (`autogen`) | each model call's events sent whole (images, documents, audio, URLs, earlier replies and tool results; the model reads a redacted copy, the history keeps the original) and its reply redacted before the agent keeps it; the AgentPolicy decides each tool call before it runs (a denial is the tool's error) and the result's text and data parts are inspected as TOOL_RESULT. A streaming provider publishes chunks to the agent's stream while it runs; the middleware holds the text events (chunks and messages) until the reply passed, so stream observers read the inspected text, all at once when the call ends, and nothing of a blocked reply (B547). A provider's copy of the whole turn (xAI's `XAIAssistantEvent`, replayed to the model in the reply's place) is held with them and dropped when the reply is redacted or blocked, and left out of a redacted request's copy when its reply was redacted there, so the model is replayed the redacted text (without that turn's tool calls). Reasoning is not held |
| autogen-agentchat / autogen-core | `guard_model_client(cigua, client)`, `guard_tool(cigua, tool)` (`autogen`) | model messages (sent whole, images too) and replies (a stream is held until inspected), tool calls and results |
| goose (AAIF) | configuration, no code: [`examples/goose`](https://github.com/Ayege/Cigua/tree/main/examples/goose) | LLM and remote MCP traffic through `cigua guard --local`; `cigua mcp` tools are advisory. Not run against goose |

The model calls of LangChain, the LlamaIndex callback handler, Google ADK
(`before_model_callback`), CrewAI (`before_llm_call`), AG2 / pyautogen, the
AG2 1.x middleware and autogen-core (`guard_model_client`) are sent whole too, converted to a chat
completions or Gemini request, so the images, audio and files of their
messages are inspected and tool messages count as tool results; redacted
strings go back in place where the hook can rewrite. Their replies go the
same way, as the content of a chat completion or a Gemini response (text,
reasoning or thoughts, images, audio and files), with the request's system
prompt where the hook has it (B346); the OpenAI Agents output guardrail
alone reads the final output as text. A Google ADK streamed reply is held:
each partial is answered with an empty one and the reply ADK aggregates at
the end is inspected before it is yielded. ADK live (`run_live`) calls the
hook only with the model's output transcription so far: that text is
inspected and a block or redaction ends the turn; the audio reaches the
caller as it comes. LangChain and LlamaIndex
callbacks cannot hold a stream: their chunks reach the caller first, and the
callback raises at the end. A CrewAI structured answer (`output_pydantic`;
any answer that is JSON, a `RootModel`'s string too) the guard does not pass raises CrewAI's `HookAborted`, because a notice
would not parse as the model and CrewAI would keep the original. The tool
calls a model asks for are decided when the
tool runs (their tool hooks, or `guard_tool`, call `/v1/toolcall`, which
inspects the arguments too). A structured tool output is one `/v1/scan`
request with its strings as `parts`: the guard records it once and says
what may stand in for each string (ADR-0072). A LlamaIndex block given by a
local path is read as LlamaIndex reads it to send, up to 16 MiB
(`max_file_bytes`; a larger file or one that is not a regular file blocks the
call), and a Semantic Kernel chat prompt is parsed as Semantic Kernel parses
it and sent whole (B116). The Claude Agent SDK's `UserPromptSubmit` hook gets
the prompt's text only: stream the prompt through `guarded_prompts` to have
its images and documents inspected. Route anything else through the gateway,
or send the message to `CiguaScan.scan_message` (`/v1/scan/message`) yourself.

The hooks hold no logic of their own and import no framework; `sdk/python/tests`
runs them against stand-ins. `hack/e2e/sdk-frameworks.sh` (nightly) runs
`sdk/python/tests-frameworks` against the real packages, each at the version its
module names, with the tests' fake guard: a real Claude Code run (claude-agent-sdk
0.2.190, its bundled CLI 2.1.337) against a fake Messages API, where the
withheld or redacted output of each built-in tool that runs offline replaces the
original in the transcript, `continue_: False` stops the run, a background task's
report that arrives after the turn is inspected as a prompt, a failed call's
error that does not pass stops the run, an image or PDF that does not pass is
withheld (one nothing can inspect passes unless the setting withholds it), a denied call does not run and a blocked prompt never reaches the
model; LiteLLM
1.112.3's own `CustomGuardrail`, responses and streams; and the message classes
of langchain-core 1.9.2, llama-index-core 0.14.26, autogen-core 0.7.5, google-adk
2.16.0 and crewai 1.15.49, media included; and a real AG2 1.4.1 `Agent` with the
middleware, a scripted model (`ag2.testing`) and real tools: the model reads the
redacted request and tool result, a denied tool does not run, and the reply is
redacted; and a Semantic Kernel 1.47.0 kernel streaming a prompt function's
reply through the filters, held, redacted or blocked, and a `ChatCompletionAgent`
streaming through `guard_chat_service`. The OpenAI Agents SDK and classic AG2 are covered by the stand-ins
only, and no hook is run against a live model.

The agent-config scanner reads MCP server configuration for Claude Code
(`.mcp.json`, `managed-mcp.json`, plugin manifests, and the per-project
servers in `~/.claude.json`), Cursor, VS Code, Windsurf, goose, Codex CLI and
Gemini CLI. JSON files may contain comments and trailing commas. Besides
launch commands, URLs, pins and secrets, it checks headers-helper commands
and reports Gemini servers marked `trust: true`, which run every tool call
without confirmation. `cigua inventory --path` lists MCP servers with the
same reader (`core/app.MCPServers`), so it sees the per-project servers in
`~/.claude.json` too. It also picks configs and reads launch lines as the
scanner does (`core/app.MCPConfigFormat`, B328; `core/app.Launches`, B333);
[inventory-posture.md](inventory-posture.md) says what that covers.

### Scan API clients (generated)

The Scan API is described in
[`api/openapi.yaml`](https://github.com/Ayege/Cigua/blob/main/api/openapi.yaml)
(OpenAPI 3.1): every route, its request and reply, the kind of key it admits
(`application`, `approver`, `query`) and its status codes. Three clients are
generated from it by `make sdk` (`hack/sdkgen`), each without runtime
dependencies:

| Language | Package | Entry point |
|---|---|---|
| Go | `github.com/ayege/cigua/sdk/go/scanapi` | `scanapi.New(url, scanapi.WithAPIKey(key))` |
| TypeScript | `@cigua/scan-api` (`sdk/typescript`) | `new CiguaClient(url, { apiKey })` |
| Python | `cigua-sdk` (`cigua_sdk.scanapi`) | `Client(url, api_key=key)` |

All three fail closed. A reply without a known `action` is never read as
allow. Fail-open is opt-in and covers outages of scan, message scan and tool
call only (network error, timeout, 408, 429, 5xx); a refused request (401,
403, another 4xx, a redirect, 501) is always an error. Redirects are not
followed and the API key never appears in an error. The URL must be https
except to loopback; plain http to another host, such as the in-cluster
`http://cigua-guard:8080`, is an explicit option (`WithInsecureHTTP`,
`allowInsecureHttp`, `allow_insecure_http`). The framework hooks keep using
`cigua_sdk.scan.CiguaScan`. A test fails when the spec and the registered
routes differ, and `make ci` fails when a client is stale.

## Model registries

A model reference can replace a path in `cigua scan`, `cigua ci`,
`cigua attest scan`, `cigua verify` and `cigua admit --file`. The model is
downloaded to a temporary directory, scanned, and removed. The pinned
reference (commit or manifest digest) is printed on stderr and used as the
attestation subject. Findings, gate reasons and scan attestations name a file
under the pinned reference (`hf://acme/fraud-model@<commit>/model.bin`), not
the temporary directory. Signing and verifying a model, with local files, is
the tutorial [Sign and verify a model](guides/11-sign-and-verify-a-model.md).

| Registry | Reference | Environment |
|---|---|---|
| Hugging Face Hub | `hf://ORG/REPO[@REVISION][/PATH]` | `HF_TOKEN`, `HF_ENDPOINT` |
| MLflow Model Registry | `mlflow://MODEL/VERSION` or `models:/MODEL/VERSION`, or `MODEL@ALIAS` in either form | `MLFLOW_TRACKING_URI`, `MLFLOW_TRACKING_TOKEN` (or `MLFLOW_TRACKING_USERNAME` and `MLFLOW_TRACKING_PASSWORD`) |
| Kubeflow Model Registry | `kfmr://REGISTERED_MODEL/VERSION` | `CIGUA_KFMR_URL`, `CIGUA_KFMR_TOKEN` |
| OCI (ECR, Artifact Registry, ACR, Harbor, GHCR) | `oci://HOST/REPO[:TAG][@sha256:HEX]` | `CIGUA_REGISTRY_USERNAME`, `CIGUA_REGISTRY_PASSWORD`, or `CIGUA_REGISTRY_AUTH_FILE` (default `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`: credential helpers and `auths`), `CIGUA_REGISTRY_PLATFORM` |
| HTTPS file | `https://HOST/PATH` | none |

```sh
cigua scan hf://acme/fraud-model@v1.2
cigua scan oci://harbor.example.com/models/fraud:v1
```

- A token is never part of a reference.
- MLflow: an alias (`models:/fraud@champion`) is resolved to its version
  number, and the artifact is pinned to that version
  (`mlflow://fraud/3`), because an alias can move. The tracking server must
  serve artifacts (`mlflow server --serve-artifacts`). A model stored
  elsewhere (`s3://`, `gs://`, `wasbs://`, `dbfs:/`, `file://`) is refused:
  reading it needs that cloud's credentials and listing API, which the
  server's proxy already applies with its own access control.
- Kubeflow stores only a URI. Cigua follows it when it is `oci://`, `hf://`
  or `https://`, and refuses any other scheme.
- OCI credentials: ECR uses user `AWS` and the output of
  `aws ecr get-login-password`; Artifact Registry uses `oauth2accesstoken`
  and `gcloud auth print-access-token`; ACR a service principal or
  repository token; Harbor a robot account. From the docker config file,
  the registry's credential helper (`credHelpers`, else `credsStore`: for
  example `ecr-login`, `gcloud`, `desktop`, `osxkeychain`) is asked first,
  as Docker does, then its `auths` entry. Cigua runs
  `docker-credential-NAME get` from `PATH` with no shell, within 30 seconds,
  and never shows its output. A helper that is not installed, fails or
  times out is an error, not anonymous access; a helper that has no
  credentials for the registry falls back to `auths`. An identity token
  (a helper's `<token>` answer, as ACR's helper gives, or an `auths`
  entry's `identitytoken`) is a refresh token: Cigua exchanges it for a pull
  token at the registry's token service with an OAuth2 POST
  (`grant_type=refresh_token`, client id `cigua`; Docker registry token
  spec), in the request body only. The POST is never redirected, and a
  registry that asks for Basic gets no identity token (B545).
- OCI layers: a tar layer (a container image such as a KServe modelcar, a
  KitOps ModelKit, a ModelPack artifact; uncompressed, gzip or zstd) is unpacked
  into one tree, so the scanners see the files it holds. A raw KitOps or
  ModelPack layer is written under its `org.cncf.model.filepath`, an ORAS
  file under its title, and any other layer as `blobs/sha256/HEX`. Each
  archive entry counts toward `CIGUA_FETCH_MAX_FILES`, so an image on a large
  base needs a higher limit. Links and devices are never created (a link's
  target in the image is scanned under its own name); a later layer's file
  replaces an earlier one, as in the image. In a container image layer
  (OCI image or Docker layer media type) whiteouts are applied as the
  container runtime applies them: `.wh.NAME` removes the file or directory
  NAME an earlier layer wrote, `.wh..wh..opq` the children of its directory,
  never what the whiteout's own layer wrote, and the fetch log names every
  file removed (B544). A file goes only by the exact name it was written
  under, so on a file system that ignores case (macOS, Windows) `.wh.A`
  leaves the file `a`, as the image does. KitOps, ModelPack and ORAS layers are extracted, not
  applied, so there a `.wh.` name is an ordinary file and is scanned. A layer's
  media type must match its bytes, and an encrypted layer or one in another
  compression is refused. A zstd frame that needs a window of more than
  128 MiB (`zstd --long=28` and up) or a dictionary is refused too
  ([ADR-0084](adr/0084-zstd-layers-decode-only.md)).
- Limits: `CIGUA_FETCH_MAX_BYTES` (default 20 GiB), `CIGUA_FETCH_MAX_FILES`
  (2000), `CIGUA_FETCH_TIMEOUT` (30m). A fetch that reaches a limit fails.
- Only https. Credentials are dropped when a redirect changes host. A
  redirect or a registry-supplied URI may not point to a private, link-local
  or metadata address unless `CIGUA_FETCH_ALLOW_PRIVATE=true`.
- Proxy: `HTTPS_PROXY` (an http or https proxy URL, with credentials if
  needed) and `NO_PROXY` are honoured, with Go's rules; loopback hosts are
  never proxied, so `HTTP_PROXY` is not used. Requests go through the proxy
  as a CONNECT tunnel, so TLS and the registry token stay end to end. The
  proxy may be on a private address. A target the proxy would reach is
  still checked first: a name is resolved with the machine's own DNS and
  refused when any answer is private, loopback, link-local or metadata. The
  proxy resolves the name again, so give it its own egress rules; where only
  the proxy can resolve names, a redirect to a CDN fails unless
  `CIGUA_FETCH_ALLOW_PRIVATE=true`, which leaves the check to the proxy.
- Proxy egress rules (B546): the proxy, not Cigua, connects to the address
  its own DNS gives, so it must refuse what the fetcher refuses. Deny
  CONNECT to any port but 443, and, after the proxy's own resolution, to the
  private, loopback, link-local, metadata, multicast, reserved and
  IPv4-embedding (NAT64, 6to4, Teredo) ranges of `blockedIP` in
  `adapters/outbound/registries/http.go`. Where you can, also allow only the
  registries and their blob CDNs by name. In Squid:

  ```
  acl SSL_ports port 443
  acl internal dst 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
  acl internal dst 192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4
  acl internal dst ::/128 ::1/128 64:ff9b::/96 64:ff9b:1::/48 2001::/32 2002::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8
  http_access deny CONNECT !SSL_ports
  http_access deny CONNECT internal
  ```

  Cigua sends `CONNECT host:443`, not the address it checked: Go's
  transport names the host in CONNECT and checks the registry's
  certificate against it, so a CONNECT by address needs its own CONNECT and
  TLS code, and it would defeat a proxy that allows destinations by name.
- Verified by digest: OCI manifests and blobs, Hugging Face LFS files. Not
  verified, because no sha256 is advertised: Hugging Face non-LFS files and
  MLflow artifacts.
- `cigua inventory --hf-model hf://ORG/REPO` reads a Hub model's provenance
  (author, gating, last change, pickle files) with the same client and
  rules, without downloading it; posture flags an ungated pickle model from
  an author not on `--hf-trusted-author` (`CG-POS-029`,
  [inventory and posture](inventory-posture.md)).

Every registry was tested against fakes; none was contacted.

## CI systems

The GitHub Actions live in `actions/scan` and `actions/redteam`. The other
systems run the same `cigua ci`:

| CI | File | How |
|---|---|---|
| GitLab | `actions/gitlab/templates/scan.yml` | CI/CD component (or `include: remote`); SARIF as an artifact |
| Azure DevOps | `actions/azure-devops/cigua-scan.yml` | step template; SARIF in `CodeAnalysisLogs` for the SARIF SAST Scans Tab |
| Jenkins | `actions/jenkins/vars/ciguaScan.groovy` | shared-library step |
| Bitbucket | `actions/bitbucket/bitbucket-pipelines.yml` | pipeline step |
| Tekton | `actions/tekton/cigua-scan-task.yaml` | Task running `cigua` from the signed `cigua-worker` image, by digest |

In the SARIF `cigua ci` writes, each result's `level` is `error` for high
and critical, `warning` for medium and `note` for low and info, and its
`severity` property is Cigua's own. GitHub documents its
`security-severity` on rules only
([SARIF support for code scanning](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning),
read 2026-12-18), and ranks an alert by it: 9.5 critical, 8.0 high, 5.5
medium, 3.0 low. Info gets none, because GitHub reads any score of 3.9 or
less as low; its results show as notes.

A finding at its detection's catalog severity is under the rule named by the
detection id. A finding with another severity (an imported finding keeps its
tool's, and a scanner raises or lowers some) is under a rule of its own,
named by the id and the severity (`CG-EXT-001.critical`), whose
`properties.detection` is the detection id, so GitHub ranks it by its own
severity. **Alert identity:** code scanning takes another rule id for another
alert. Alerts of catalog-severity findings are unchanged; a finding of
another severity shows once as a new alert after upgrading (the old one
closes as fixed, and its dismissal does not carry over), and again whenever
its severity changes. Baselines, exceptions and `partialFingerprints` name
the detection id and are unchanged.

Each result also carries the `security-severity` of its own finding, for
SARIF readers that take a result's value before its rule's; an info finding
of a detection that has a score gets 0.0.

The release image is distroless (no shell), so the shell-based systems
install a pinned release with `actions/install-cigua.sh`. It requires both
the archive's checksum in `checksums.txt` and the cosign signature of
`checksums.txt` by the release workflow at the tag before anything runs
(`CIGUA_INSECURE_SKIP_SIGNATURE=1` installs on the checksum alone, with a
warning). Each template runs the installer only when its SHA-256 equals the
one pinned in the template. The installer puts in place `cigua` and the
reference scanners that `cigua ci` runs by default, as the GitHub Action
does: `cigua-agent-config-scanner` and `cigua-pickle-scanner` (B127). The
pickle scanner is a Python script and runs on every scan, so the job needs
`python3`, 3.10 or later: the GitLab and Bitbucket jobs install it, Azure DevOps and
Jenkins agents must provide it, and without it every scan with the built-in
scanners fails rather than skipping model files. The Tekton Task runs
`cigua` from the worker image for the same reason (the distroless image has
no Python and no pickle scanner). Its `image` parameter has no default: give
the worker release image by digest
([actions](https://github.com/Ayege/Cigua/tree/main/actions#other-ci-systems-adr-0037)).

## Other scanners' findings (SARIF import)

`cigua import sarif` reads the SARIF 2.1.0 logs other tools write (code,
secret, dependency and IaC scanners, or Cigua itself) into Cigua findings,
so they can be gated, shown as a table or sent on as OCSF beside Cigua's own
(Phase 13, ADR-0002 amendment, B282):

```sh
cigua import sarif semgrep.sarif bandit.sarif                # table
cigua import sarif --format ocsf -o findings.jsonl tool.sarif
cigua import sarif --fail-on high tool.sarif                 # exit 1 at high or above
```

- **Detection id**: every result is `CG-EXT-001` (Finding imported from
  another tool, OCSF 2002), with the tool's rule id in the `rule_id`
  attribute, even when the log names a Cigua id (`CG-AG-006`) or its tool is
  called Cigua: a log is unsigned and the name comes from the same file, so
  no id it claims is kept (B617). `--trust-ids` (off by default) keeps today's
  mapping instead: the first catalog id among the rule id and the tags of
  the rule and the result, so Cigua's own SARIF round-trips (a rule for one
  severity of a detection reads back as the detection id). It **trusts the
  file**: use it only for a log you wrote or fetched from a source you
  verified, since any tool can then raise an alert, a SIEM rule or a code
  scanning rule keyed on a Cigua detection id.
- **Source**: always `import/sarif/<tool>` (the tool is the run's driver
  name), whatever the log says, so an imported finding is never taken for
  one of Cigua's detectors. A PolicyReport result written for an imported
  finding carries its import source, not `cigua` (`import/kubescape` for
  `cigua posture --kubescape`).
- **Severity**: Cigua's own `severity` property, else GitHub's
  `security-severity` (critical from 9.0, high from 7.0, medium from 4.0,
  low above 0), else the level: `error` high, `warning` (the default)
  medium, `note` low, `none` info.
- **Left out**: results that report no problem: `kind` pass,
  notApplicable or informational; every suppression accepted (one without
  a status counts as accepted); `baselineState` absent.
- **Limits**: SARIF 2.1.0 only, at most 128 MiB and 100,000 results a log.
  A larger log, another version or data after the document is refused, not
  read in part (T248). Texts are capped as every record is.

The import writes findings out only; it does not store or publish them.

`cigua import kubescape report.json` reads a Kubescape JSON report the same
way (one finding per failed control, `CG-EXT-002` (hardening finding imported
from another tool, OCSF 2003 compliance finding), source
`import/kubescape`, the control id in `rule_id`), and `cigua posture
--kubescape` adds those on the AI workloads Cigua inventoried to the posture
findings ([inventory and posture](inventory-posture.md#kubernetes-hardening-kubescape-reports-off-by-default),
ADR-0073, B273).

## Cloud guardrail APIs (optional, Tier D)

`plugins/cloud-guardrails` asks AWS Bedrock Guardrails, Azure AI Content
Safety, Google Model Armor or OpenAI Moderation and maps their results onto
catalog ids. **Content leaves the cluster**, so it is off unless you name the
backends:

```sh
CIGUA_CLOUD_GUARDRAILS=bedrock,azure \
CIGUA_BEDROCK_GUARDRAIL_ID=gr-123 AWS_REGION=eu-west-1 AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... \
CIGUA_AZURE_CONTENT_SAFETY_ENDPOINT=https://x.cognitiveservices.azure.com CIGUA_AZURE_CONTENT_SAFETY_KEY_FILE=/var/run/secrets/azure-key \
cloud-guardrails -listen 0.0.0.0:50071
```

| Backend | Variables | Ids |
|---|---|---|
| `bedrock` | `CIGUA_BEDROCK_GUARDRAIL_ID`, `CIGUA_BEDROCK_GUARDRAIL_VERSION` (default `DRAFT`), `AWS_REGION`, AWS credentials, `CIGUA_BEDROCK_DETECTIONS` (the ids the guardrail checks) | CG-PI-001/003, CG-DLP-001, CG-TOX-001, CG-TOP-001, CG-GND-001 |
| `azure` | `CIGUA_AZURE_CONTENT_SAFETY_ENDPOINT`, `CIGUA_AZURE_CONTENT_SAFETY_KEY[_FILE]` | CG-PI-001/003 (Prompt Shields), CG-TOX-001 |
| `modelarmor` | `CIGUA_MODEL_ARMOR_TEMPLATE` (`projects/P/locations/L/templates/T`), `CIGUA_MODEL_ARMOR_TOKEN_FILE`, `CIGUA_MODEL_ARMOR_DETECTIONS` (the ids the template checks) | CG-PI-001/003, CG-DLP-001, CG-URL-001, CG-TOX-001 |
| `openai` | `CIGUA_OPENAI_MODERATION_KEY[_FILE]` | CG-TOX-001 |

The ids column is what a backend can map. A Bedrock guardrail or a Model
Armor template checks what it is configured with: list those ids in
`CIGUA_BEDROCK_DETECTIONS` or `CIGUA_MODEL_ARMOR_DETECTIONS` (comma
separated), or the backend claims all of them; with
`CIGUA_CLOUD_GUARDRAILS_VERIFY=warn` or `refuse` the plugin reads the
guardrail (GetGuardrail) and the template (GetTemplate) at start and logs or
refuses a list that does not match (B353). What a backend checks also
depends on the content: Azure runs Prompt Shields only on what is sent to
the model, and no backend reports injection in system instructions (nor
Bedrock a denied topic), while third-party text in a system message is
still checked
([what each backend checks](https://github.com/Ayege/Cigua/blob/main/plugins/cloud-guardrails/README.md#what-each-backend-checks)).
**Text in a language a check does not support is reported as not checked**,
and the route's failure mode applies: a Bedrock guardrail on the classic tier
reads English, French and Spanish, Azure's Prompt Shields English. The
language is told offline and approximately. Set `CIGUA_BEDROCK_TIER=standard`
for a guardrail on that tier, `CIGUA_<backend>_LANGUAGES` for a list of your
own (`CIGUA_BEDROCK_LANGUAGES`, `CIGUA_AZURE_CONTENT_SAFETY_LANGUAGES`,
`CIGUA_MODEL_ARMOR_LANGUAGES`, `CIGUA_OPENAI_MODERATION_LANGUAGES`),
`CIGUA_CLOUD_GUARDRAILS_LANGUAGE_GAPS=warn` or `off` to report such text as
checked, and `CIGUA_CLOUD_GUARDRAILS_UNIDENTIFIED` for text that shows no
language
([languages, sources and limits](https://github.com/Ayege/Cigua/blob/main/plugins/cloud-guardrails/README.md#languages)).
Each backend gets the text in overlapping chunks of at most 10,000
characters (5,000 for Bedrock with a grounding source); text that needs
more than 16 chunks fails the backend without a call. With a grounding
source, Bedrock also gets the request's last user message as the `query`
its relevance filter judges the reply against, its first 1,000 characters
(checked against the plugin's fake, not on a live account). Model Armor's URL
filter reads the first 256 URLs of a request, so a chunk with more is sent
again in parts of at most 256 URLs; past 16 requests CG-URL-001 alone is
reported as not checked (B351).

Register it like any detector plugin. A backend fails when it is
unreachable, answers 401, 429 or 5xx, sends an answer the plugin cannot read
as a full inspection, reports an id outside its configured list, or has not
answered before the deadline. The ids it checks for the content that no
backend that answered also checks are then reported as not checked, and the
guard applies the route's failure mode to them; when no backend answered,
the plugin returns an error. Detections that were found are always returned.
Cloud round trips often exceed the 200 ms default: raise `detectorTimeoutMs`
on routes that use this plugin. Details, including rate limits (one circuit
per quota) and shutdown (`-drain-delay`, `-grace`):
[`plugins/cloud-guardrails`](https://github.com/Ayege/Cigua/blob/main/plugins/cloud-guardrails/README.md).
Bench has scorecards of one Bedrock guardrail configuration
([report](https://github.com/Ayege/Cigua/blob/main/bench/reports/2026-12-29-bedrock-guardrail.md));
Azure, Model Armor and OpenAI have none (needs accounts; backlog B34).
