# Integrations: SIEM, alerting, ticketing, frameworks and CI

Phase 11 (ADR-0037). Every integration is an adapter, a configuration file or
a thin hook over the Scan API: the decision always comes from the same
SecurityProfile, Rego bundle and detectors. LLM providers have their own page:
[providers](providers.md).

## SIEM

Cigua emits OCSF findings and decisions as CloudEvents (`guard.sink`,
`worker.sink`, `store.sink`). The OpenTelemetry Collector (contrib
distribution) forwards them; the pipelines are configuration in
[`deploy/otel/siem/`](https://github.com/Ayege/Cigua/tree/main/deploy/otel/siem),
one file per destination, merged with repeated `--config` flags:

```sh
otelcol-contrib --config base.yaml --config splunk.yaml --config sentinel.yaml
# then point Cigua's sink at the collector:
helm upgrade cigua deploy/helm/cigua --set guard.sink=http://cigua-siem:8088/events
```

| SIEM | File | Path |
|---|---|---|
| Splunk Enterprise / Cloud | `splunk.yaml` | HTTP Event Collector, sourcetype `ocsf:cigua` |
| Elastic Security | `elastic.yaml` | Elasticsearch index `cigua-ocsf` |
| Datadog Cloud SIEM | `datadog.yaml` | Datadog Logs |
| Microsoft Sentinel | `sentinel.yaml` | workspace-based Application Insights (AppTraces in the Sentinel workspace) |
| Google SecOps | `secops.yaml` | Cloud Logging, ingested by a SecOps feed |
| AWS Security Lake | `securitylake.yaml` | OCSF JSON staged in S3; an AWS-side step writes Parquet into the custom source |

Each log record's body is the CloudEvent JSON with the OCSF finding in
`data`, so SIEM parsers read OCSF fields directly. `hack/e2e/siem.sh` checks
that one finding reaches the Splunk, Elastic and Datadog intake APIs (fakes);
CI runs it whenever these files change. Sentinel and Security Lake are
indirect paths today (backlog B30).

## Alerts, on-call and tickets

Alert rules (ADR-0030, [search](query.md#alerts)) deliver to these channel
types: `webhook`, `slack`, `pagerduty`, `cloudevents`, and since ADR-0037:

| Type | Sends | Settings |
|---|---|---|
| `teams` | Adaptive Card to a Teams workflow webhook | `urlEnv` |
| `opsgenie` | Opsgenie alert, dedup key as `alias`, priority from severity | `routingKeyEnv` (API key), optional `url` (EU region) |
| `jira` | Jira issue (REST v2) | `urlEnv` (site), `project`, `issueType` (default Task), `labels`, `headersEnv: {Authorization: ...}` |
| `github` | GitHub issue | `repo: owner/name`, `labels`, `headersEnv: {Authorization: ...}` |
| `servicenow` | Incident (Table API), dedup key as `correlation_id` | `urlEnv` (instance), `headersEnv: {Authorization: ...}` |

Alerts carry the rule, counts, the query, the dedup key and a link, never
prompt or tool content (T170). A rule fires once per cooldown, so a ticket
channel opens at most one ticket per rule per cooldown.

## Agent frameworks (API intercept)

When an app calls the model or its tools directly instead of through the
gateway, it can ask the guard through the Scan API. `pip install cigua-sdk`:

```python
from cigua_sdk.scan import CiguaScan
cigua = CiguaScan("http://cigua-guard:8080", api_key=os.environ["CIGUA_API_KEY"],
                  agent="spiffe://acme.dev/ns/support/sa/bot", session=task_id)
```

The client fails closed by default (`fail_open=False`): if the guard is
unreachable the hook blocks. Match the profile's failure mode.

| Framework | Hook | Notes |
|---|---|---|
| Any Python tool | `@guard_tool(cigua)` (`cigua_sdk.integrations.generic`) | AgentPolicy decides before the call; the result is inspected as TOOL_RESULT. CrewAI, AutoGen/AG2, Semantic Kernel or plain code |
| LangChain / LangGraph | `CiguaCallbackHandler(cigua)` | prompts, tool messages, tool calls and replies; callbacks cannot rewrite text, so a redact verdict blocks |
| OpenAI Agents SDK | `cigua_input_guardrail`, `cigua_output_guardrail` | a block trips the guardrail |
| LiteLLM proxy | `cigua_sdk.integrations.litellm_guardrail.CiguaGuardrail` | `pre_call` redacts messages, `post_call` inspects the reply |
| Claude Agent SDK | `cigua_hooks(cigua)` | `UserPromptSubmit`, `PreToolUse` (deny), `PostToolUse` (withholds a poisoned tool output); register with `on_failure="block"` so a failing hook blocks |

The hooks hold no logic of their own. They are tested against the frameworks'
documented interfaces with stand-ins, not against installed frameworks.

## CI systems

The GitHub Actions live in `actions/scan` and `actions/redteam`. The other
systems run the same `cigua ci`:

| CI | File | How |
|---|---|---|
| GitLab | `actions/gitlab/templates/scan.yml` | CI/CD component (or `include: remote`); SARIF as an artifact |
| Azure DevOps | `actions/azure-devops/cigua-scan.yml` | step template; SARIF in `CodeAnalysisLogs` for the SARIF SAST Scans Tab |
| Jenkins | `actions/jenkins/vars/ciguaScan.groovy` | shared-library step |
| Bitbucket | `actions/bitbucket/bitbucket-pipelines.yml` | pipeline step |
| Tekton | `actions/tekton/cigua-scan-task.yaml` | Task running the signed release image directly |

The release image is distroless (no shell), so the shell-based systems
install a pinned release with `actions/install-cigua.sh`, which checks the
archive against `checksums.txt` (and its cosign signature when cosign is on
PATH) before anything runs.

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
| `bedrock` | `CIGUA_BEDROCK_GUARDRAIL_ID`, `CIGUA_BEDROCK_GUARDRAIL_VERSION` (default `DRAFT`), `AWS_REGION`, AWS credentials | CG-PI-001/003, CG-DLP-001, CG-TOX-001, CG-TOP-001, CG-GND-001 |
| `azure` | `CIGUA_AZURE_CONTENT_SAFETY_ENDPOINT`, `CIGUA_AZURE_CONTENT_SAFETY_KEY[_FILE]` | CG-PI-001/003 (Prompt Shields), CG-TOX-001 |
| `modelarmor` | `CIGUA_MODEL_ARMOR_TEMPLATE` (`projects/P/locations/L/templates/T`), `CIGUA_MODEL_ARMOR_TOKEN_FILE` | CG-PI-001/002/003, CG-DLP-001, CG-URL-001, CG-TOX-001 |
| `openai` | `CIGUA_OPENAI_MODERATION_KEY[_FILE]` | CG-TOX-001 |

Register it like any detector plugin. If every named backend fails, the
plugin returns an error and the profile's failure mode applies. There is no
scorecard yet (needs accounts; backlog B34).
