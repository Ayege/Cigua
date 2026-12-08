# SIEM pipelines

OpenTelemetry Collector (contrib distribution) configuration that forwards
Cigua's OCSF CloudEvents to a SIEM (maturity plan 11.3, ADR-0037). There is no
Cigua code here and no extra binary: only collector components that ship in
`otelcol-contrib`, plus cloud-side templates for the two destinations that
need them.

```sh
CIGUA_SIEM_AUTHORIZATION="Bearer $TOKEN" otelcol-contrib --config base.yaml --config splunk.yaml --config sentinel-dcr.yaml
kubectl -n cigua-system create secret generic cigua-siem --from-literal=authorization="Bearer $TOKEN"
helm upgrade cigua deploy/helm/cigua --set guard.sink=http://cigua-siem:8088/events \
  --set guard.sinkHeaders.Authorization.secret=cigua-siem --set guard.sinkHeaders.Authorization.key=authorization
```

`base.yaml` is always first. It holds the `webhook_event` receiver, which
accepts only senders that present the `Authorization` header in
`CIGUA_SIEM_AUTHORIZATION` (the collector does not start without it), and the
`file_storage` extension every exporter queues on (`CIGUA_SIEM_QUEUE_DIR`:
mount a volume that outlives the pod). Each destination file adds one exporter
and one pipeline.

The guard, the worker and the Bench job send the header from a Secret:
`guard.sinkHeaders`, `worker.sinkHeaders` and `bench.sinkHeaders` map a header
name to a Secret key, for their own `sink` only (B46). The chart passes each
value in a variable and names them in `CIGUA_SINK_HEADERS_ENV`
(`Authorization=CIGUA_SINK_HEADER_0`), the way an alert channel's
`headersEnv` names its variables; outside the chart, set the two variables
yourself. A publisher stops at start when a named variable is empty or a value
holds a control character (a trailing newline from `--from-file`).

### Moving the credential out of the sink URL

Before B46 the only way to authenticate a sink was credentials in its URL
(`http://cigua:$TOKEN@cigua-siem:8088/events`), which Go sends as Basic
auth. That still works, but the token sits in the Helm values and in every
release revision. To move it:

1. Create a Secret holding the header value the collector already expects,
   so the collector does not change:
   `kubectl create secret generic cigua-siem --from-literal=authorization="Basic $(printf 'cigua:%s' "$TOKEN" | base64)"`.
2. In one `helm upgrade`, remove `cigua:$TOKEN@` from `guard.sink` (and
   `worker.sink`, `bench.sink`) and set the matching `sinkHeaders`. A
   publisher refuses an `Authorization` header next to credentials in its
   URL, so both cannot linger.
3. Rotate the token: the old one stays readable in the release history
   (`helm get values --revision N`, the `sh.helm.release.v1.*` Secrets). Put
   the new value in the collector's `CIGUA_SIEM_AUTHORIZATION` and the
   Secret, then restart the publishers, which read the Secret at start.

| File | Destination | Path |
|---|---|---|
| `splunk.yaml` | Splunk Enterprise / Cloud | HTTP Event Collector |
| `elastic.yaml` | Elastic Security | Elasticsearch index |
| `datadog.yaml` | Datadog Cloud SIEM | Datadog Logs |
| `secops.yaml` | Google SecOps | Cloud Logging, read by a SecOps feed |
| `sentinel-dcr.yaml` | Microsoft Sentinel | OTLP into a Data Collection Rule; table `OTelLogs` |
| `sentinel-eventhub.yaml` | Microsoft Sentinel | Event Hubs into a Data Collection Rule; custom table `CiguaOcsf_CL` |
| `sentinel.yaml` | Microsoft Sentinel | Application Insights (`AppTraces`); the older, indirect path |
| `securitylake-firehose.yaml` | AWS Security Lake | CloudWatch Logs, then Firehose writes Parquet into the custom source |
| `securitylake.yaml` | AWS Security Lake | JSON staged in S3 for a conversion job of your own |

Two files that restate `service.extensions` (`sentinel-dcr.yaml`,
`sentinel-eventhub.yaml`) must not be loaded together: lists replace each other
when the collector merges `--config` files.

## Microsoft Sentinel

**What the collector can and cannot do.** The contrib distribution (checked at
v0.166.0) has three Azure exporters: `azuremonitor` (Application Insights),
`azuredataexplorer` and `azureblob`. None of them calls the Logs Ingestion
API, so the collector cannot post rows straight into a custom table. Two
documented paths do go through a Data Collection Rule:

| | `sentinel-dcr.yaml` | `sentinel-eventhub.yaml` |
|---|---|---|
| Hop into Azure | Data Collection Endpoint, OTLP over HTTP | an event hub (Kafka endpoint) |
| Collector components | `otlphttp` exporter, `azure_auth` extension | `kafka` exporter, `azure_auth` extension, `transform` processor |
| Table | `OTelLogs` (built in); `Body` is the CloudEvent JSON | `CiguaOcsf_CL` (custom), OCSF fields as columns |
| Query with | the function in `azure/cigua-ocsf.kql` | the table |
| Azure status | generally available | Preview; workspace on a commitment tier or dedicated cluster; 64 KB per event |
| Azure template | `azure/sentinel-otlp-dcr.json` | `azure/sentinel-eventhub-dcr.json` |

So: `sentinel-dcr.yaml` is direct (collector to DCE to DCR to the workspace,
no Application Insights) but not a custom table; `sentinel-eventhub.yaml`
reaches a custom table but through an event hub. A Logs Ingestion API exporter
in contrib would give both at once; there is none today.

### OTLP into a DCR (`sentinel-dcr.yaml`)

1. Deploy `azure/sentinel-otlp-dcr.json` in the workspace's region:
   ```sh
   az deployment group create -g <rg> --template-file azure/sentinel-otlp-dcr.json \
     --parameters logAnalyticsWorkspaceResourceId=<workspace resource id>
   ```
2. Grant the collector's identity **Monitoring Metrics Publisher** on the DCR
   (`dataCollectionRuleId` output).
3. Set `AZURE_MONITOR_OTLP_LOGS_ENDPOINT` to
   `<logsIngestionEndpoint>/datacollectionRules/<dataCollectionRuleImmutableId>/streams/Microsoft-OTLP-Logs/otlp/v1/logs`.
   Microsoft's article gives the URL with `Microsoft-OTLP-Logs` while its DCR
   template declares the stream `Microsoft-OTel-Logs`; if Azure answers 404,
   try the other spelling.
4. Set `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` (or switch
   the extension to workload or managed identity).
5. Save `azure/cigua-ocsf.kql` as the workspace function `CiguaOcsf`.

### Event Hubs into a custom table (`sentinel-eventhub.yaml`)

1. Create an Event Hubs namespace (Standard or higher) and an event hub, and a
   data collection endpoint in the workspace's region.
2. Deploy `azure/sentinel-eventhub-dcr.json` (table and DCR) in the
   workspace's resource group, with `workspaceName` and `endpointResourceId`.
3. Grant **Azure Event Hubs Data Receiver** on the event hub to the DCR's
   identity (`dataCollectionRulePrincipalId` output), and **Azure Event Hubs
   Data Sender** to the collector's identity.
4. Associate the DCR with the event hub (the association is created in the
   event hub's region):
   ```sh
   az rest --method put \
     --url "https://management.azure.com<event hub resource id>/providers/Microsoft.Insights/dataCollectionRuleAssociations/cigua-ocsf?api-version=2021-09-01-preview" \
     --body '{"properties":{"dataCollectionRuleId":"<dataCollectionRuleId output>"}}'
   ```
5. Set `EVENTHUBS_NAMESPACE`, `CIGUA_EVENTHUB` and the `AZURE_*` variables.

## AWS Security Lake

A custom source must be Parquet, one OCSF class per source, under
`ext/<source>/region=<region>/accountId=<account>/eventDay=<YYYYMMDD>/`, in
objects written no more often than every five minutes. The collector cannot
produce that: `awss3` has no Parquet marshaler and `awskinesis` only sends
OTLP, Zipkin or Jaeger encodings. `securitylake-firehose.yaml` therefore sends
the bare OCSF JSON to a CloudWatch Logs group, and
`aws/securitylake-firehose.cfn.yaml` has Amazon Data Firehose do the rest:
decompress, extract the message, convert to Parquet with a Glue table as the
schema, and write the partitioned prefix.

1. Register the custom source (Security Lake console, or):
   ```sh
   aws securitylake create-custom-log-source --source-name cigua --source-version 1.0 \
     --event-classes DETECTION_FINDING \
     --configuration 'crawlerConfiguration={roleArn=<Glue crawler role>},providerIdentity={externalId=<id>,principal=<this account id>}'
   ```
   Security Lake creates the `ext/cigua/` prefix, a Glue crawler and the table
   you query. The crawler role and its policies are in the Security Lake user
   guide ("Collecting data from custom sources").
2. Deploy the template in the same account and Region:
   ```sh
   aws cloudformation deploy --stack-name cigua-ocsf-securitylake --capabilities CAPABILITY_IAM \
     --template-file aws/securitylake-firehose.cfn.yaml \
     --parameter-overrides SecurityLakeBucket=aws-security-data-lake-<region>-<id> SourceName=cigua
   ```
3. Attach the `CollectorPolicyArn` output to the collector's role and set
   `AWS_REGION` and `CIGUA_OCSF_LOG_GROUP` (the `LogGroupName` output).
4. Check the first delivery after five minutes: objects appear under
   `ext/cigua/region=.../accountId=.../eventDay=.../`; anything under
   `cigua-firehose-errors/` is a record Firehose could not convert.

The Glue table (`detection_finding`) lists exactly the fields Cigua emits for
OCSF class 2004 (`adapters/present/ocsf/ocsf.go`): `class_uid`, `class_name`,
`category_uid`, `category_name`, `activity_id`, `activity_name`, `type_uid`,
`severity_id`, `severity`, `status_id`, `status`, `time`, `message`,
`metadata`, `finding_info`, `resources`, `action_id`, `action`,
`disposition_id`, `disposition`, `confidence_score`, `evidences` and
`unmapped` (kept as JSON text because it is free-form). Change the template
when the presenter changes.

Limits to know:

- **OCSF version.** Cigua emits OCSF 1.8.0 (`metadata.version`). The Security
  Lake user guide says custom sources support OCSF 1.3 and earlier. The fields
  listed above all exist in Detection Finding 1.3, but the version string is
  1.8.0; run AWS's OCSF validation tool on a sample before relying on
  subscribers that check it.
- **One class per source.** Only Detection Findings are sent. Vulnerability
  (2002) and Compliance (2003) findings need their own source, Firehose stream
  and Glue table.
- **eventDay** is the UTC day Firehose received the record, not the finding's
  `time`; they differ only for events that cross midnight in the buffer.
- **Compression** is Snappy: Firehose's Parquet serializer has no zstandard,
  which Security Lake prefers.
- **Writing role.** The Firehose role writes with its own S3 permissions in
  the lake's account. Security Lake also creates a provider role
  (`AmazonSecurityLake-Provider-cigua-<region>`) for a third party to assume;
  Firehose cannot assume it.

## What has been checked

- Every file parses as YAML or JSON, and `hack/e2e/siem.sh` checks statically
  that each pipeline authenticates senders, queues on disk and retries. With
  Docker or `otelcol-contrib` it also runs the collector against fakes of the
  Splunk, Elastic and Datadog intake APIs.
- Component names and settings were read from the v0.166.0 component
  documentation and the Microsoft and AWS documentation cited in each file.
- **Not checked:** the Sentinel and Security Lake pipelines have not been
  started in a collector, and the ARM and CloudFormation templates have not
  been deployed. Treat them as reviewed drafts until you have run them once.
