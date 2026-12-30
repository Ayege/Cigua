# SIEM pipelines

OpenTelemetry Collector (contrib distribution) configuration that forwards
Cigua's OCSF CloudEvents to a SIEM (maturity plan 11.3, ADR-0037). There is no
Cigua code here and no extra binary: only collector components that ship in
`otelcol-contrib`, plus cloud-side templates for the two destinations that
need them and a Kubernetes manifest for the collector ([On
Kubernetes](#on-kubernetes)).

```sh
CIGUA_SIEM_AUTHORIZATION="Bearer $TOKEN" otelcol-contrib --config base.yaml --config tls.yaml --config splunk.yaml --config sentinel-dcr.yaml
kubectl -n cigua-system create secret generic cigua-siem --from-literal=authorization="Bearer $TOKEN"
helm upgrade cigua deploy/helm/cigua --reuse-values --set guard.sink=https://cigua-siem.cigua-system.svc:8088/events \
  --set guard.sinkHeaders.Authorization.secret=cigua-siem --set guard.sinkHeaders.Authorization.key=authorization \
  --set guard.sinkCA.configMap=cigua-siem-ca
```

`base.yaml` is always first. It holds the `webhook_event` receiver, which
accepts only senders that present the `Authorization` header in
`CIGUA_SIEM_AUTHORIZATION` (the collector does not start without it), and the
`file_storage` extension every exporter queues on (`CIGUA_SIEM_QUEUE_DIR`:
mount a volume that outlives the pod). Each destination file adds one exporter
and one pipeline.

`tls.yaml` comes second whenever Cigua reaches the collector over a network
(B128): without it the shared header and the findings cross the network in
clear. It serves the receiver with `tls.crt` and `tls.key` from
`CIGUA_SIEM_TLS_DIR` (default `/etc/otelcol/tls`, a `kubernetes.io/tls`
Secret), TLS 1.2 or later, and reads them again every hour, so a renewed
certificate needs no restart. Plain http to a TLS receiver gets 400. The
publishers trust the collector's CA with `guard.sinkCA`, `worker.sinkCA` and
`bench.sinkCA` (a Secret or ConfigMap key, mounted and named in
`CIGUA_SINK_CA_FILE`); outside the chart, set `CIGUA_SINK_CA_FILE` to the PEM
bundle. Cigua's images trust only public CAs, so a private CA needs it. The
publisher checks the certificate's chain and host name, re-reads the bundle
on every new connection (to rotate a CA, publish the old and the new one
together first), and refuses to start when the file is missing or holds no
certificate, or when the sink is not `https://`.

`mtls.yaml` comes third when the receiver should also authenticate Cigua's
publishers by a certificate (B370, opt in). It sets `client_ca_file`
(`CIGUA_SIEM_CLIENT_CA_DIR/ca.crt`, default `/etc/otelcol/client-ca`, read
again when it changes), so the receiver completes a handshake only with a
client whose certificate chains to that CA; the shared header stays required,
and a sender needs both. The CA is the whole boundary: the receiver does not
match a certificate's name or SPIFFE id, so every certificate of that CA may
post. Use a CA that signs only the publishers (a cert-manager Issuer of its
own), and give each publisher a certificate: `guard.sinkClientCert`,
`worker.sinkClientCert` and `bench.sinkClientCert` take `{secret: NAME}`, a
Secret with `tls.crt` and `tls.key` (a cert-manager Certificate's), mounted
read-only and named in `CIGUA_SINK_CERT_FILE` and `CIGUA_SINK_KEY_FILE`
(outside the chart, set them to PEM files); they need `*.sinkCA`, and the
publisher refuses to start with only one of the two files, with a pair that
does not load, or for an http sink. The files are read again for each new
connection. The findings store's alert channel cannot present a certificate:
with `mtls.yaml` it no longer reaches the collector. On Kubernetes, add the
component: `components: [mtls]` (the folder `mtls/`) in a kustomization that
lists this folder as a resource, after creating the Secret
`cigua-siem-client-ca` with the key `ca.crt`.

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
| `securitylake-firehose.yaml` | AWS Security Lake | OCSF 1.3 to CloudWatch Logs, then Firehose writes Parquet into the custom source |
| `securitylake.yaml` | AWS Security Lake | JSON staged in S3 for a conversion job of your own |

Two files that restate `service.extensions` (`sentinel-dcr.yaml`,
`sentinel-eventhub.yaml`) must not be loaded together: lists replace each other
when the collector merges `--config` files.

## On Kubernetes

`kustomization.yaml` runs the collector in Cigua's namespace (B128).
`kubernetes/collector.yaml` holds a Deployment, its Service on 8088, a
PersistentVolumeClaim for the queue and a NetworkPolicy; the kustomization
puts this folder's configs in the ConfigMap `cigua-siem-config` (its name
carries a hash, so a changed config rolls the pod). TLS is always on: the
collector loads `tls.yaml` and mounts the `kubernetes.io/tls` Secret
`cigua-siem-tls`, and the pod does not start without it.

1. Issue a certificate for the Service name
   (`cigua-siem.cigua-system.svc`) from your CA: a cert-manager Certificate
   with `secretName: cigua-siem-tls`, or
   `kubectl -n cigua-system create secret tls cigua-siem-tls --cert=tls.crt --key=tls.key`.
   Give the publishers the CA:
   `kubectl -n cigua-system create configmap cigua-siem-ca --from-file=ca.crt`.
2. Put the settings in the Secret `cigua-siem-env`: `CIGUA_SIEM_DESTINATION`
   (a destination file without `.yaml`; the collector does not start
   without it), `CIGUA_SIEM_AUTHORIZATION` and that destination's variables:

   ```sh
   kubectl -n cigua-system create secret generic cigua-siem-env \
     --from-literal=CIGUA_SIEM_DESTINATION=splunk \
     --from-literal=CIGUA_SIEM_AUTHORIZATION="Bearer $TOKEN" \
     --from-literal=SPLUNK_HEC_URL=https://http-inputs-example.splunkcloud.com/services/collector --from-literal=SPLUNK_HEC_TOKEN="$HEC" \
     --from-literal=SPLUNK_INDEX=cigua
   ```

   For more than one SIEM, add `--config` arguments with a kustomize patch.
3. `kubectl -n cigua-system apply -k deploy/otel/siem`
4. Point Cigua at it, in a values file:

   ```yaml
   guard:
     sink: https://cigua-siem.cigua-system.svc:8088/events
     sinkHeaders: {Authorization: {secret: cigua-siem, key: authorization}}
     sinkCA: {configMap: cigua-siem-ca}
     networkPolicy:
       egressTo:
         - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: knative-eventing}}
         - podSelector: {matchLabels: {app.kubernetes.io/name: cigua-siem}}
   ```

   The guard's NetworkPolicy lets it reach only what egressTo lists; a list
   replaces the default, so keep the knative-eventing entry if you use it.
   The worker and the Bench job may reach any pod in the namespace.

The collector's NetworkPolicy admits only the guard, the worker, the Bench
job and the store (an alert channel) on 8088, and lets it reach DNS and 443.
Add your SIEM's port when it is not 443 (Splunk Enterprise HEC 8088,
Elasticsearch 9200, Event Hubs over Kafka 9093). It runs one replica that is
replaced, not rolled (`Recreate`): the queue is a file the collector locks.
The image is the contrib collector v0.166.0 that `hack/e2e/siem.sh` runs,
pinned by digest; the pod runs as user 10001 with a read-only root
filesystem and no service account token.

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
the bare OCSF JSON, written down to OCSF 1.3 (below), to a CloudWatch Logs
group, and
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

Security Lake custom sources take OCSF 1.3 and earlier, and Cigua emits 1.8.0
(`adapters/present/ocsf/ocsf.go`), so `transform/ocsf_1_3` changes each
finding for this destination only; the other destinations get 1.8.0:

| Field | As Cigua emits it | As Security Lake gets it |
|---|---|---|
| `metadata.version` | `1.8.0` | `1.3.0` |
| `finding_info.product` | the product | removed (not in 1.3; `metadata.product` holds the same) |
| `action_id` of a redaction | `4` (Modified) | `99` (Other); `action` stays `Modified` |

The Glue table (`detection_finding`) lists exactly the fields that are left:
`class_uid`, `class_name`,
`category_uid`, `category_name`, `activity_id`, `activity_name`, `type_uid`,
`severity_id`, `severity`, `status_id`, `status`, `time`, `message`,
`metadata`, `finding_info`, `resources`, `action_id`, `action`,
`disposition_id`, `disposition`, `confidence_score`, `evidences` and
`unmapped` (kept as JSON text because it is free-form). When the presenter
changes, `go test ./adapters/present/ocsf` fails until
`testdata/finding-events.jsonl` is rewritten (`-update`); then
`hack/e2e/siem.sh` checks the new records against the OCSF 1.3 attributes in
`testdata/ocsf-1.3-detection-finding.json` and against the Glue columns
(`testdata/check_securitylake.py`), and says what the mapping or the template
misses.

Limits to know:

- **OCSF version.** The records are checked against the published 1.3 schema,
  not with AWS's OCSF validation tool; run it on a first Parquet object.
- **The staging path is not mapped.** `securitylake.yaml` stages the
  CloudEvent with its 1.8.0 finding; your conversion job writes it down to
  1.3.
- **Order.** Security Lake asks for records ordered by time within an object;
  Firehose writes them as they arrive.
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
  Splunk, Elastic and Datadog intake APIs. An event accepted while all three
  are down is delivered when they are back; when the collector is killed
  during the outage, Splunk and Elastic still get it from the disk queue and
  Datadog does not (the exporter had it in memory; run on 2026-12-28).
- `hack/e2e/siem.sh` serves the receiver with `tls.yaml` and a throwaway
  CA, and checks that plain http and a missing header are refused.
  `hack/e2e/siem-k8s.sh` applies the Kubernetes manifest on kind and checks
  that a pod labeled as a Cigua publisher gets its event accepted over TLS,
  that a client without the CA does not trust the collector, that any other
  pod cannot connect, that a pod under the collector's policy reaches DNS and
  port 443 and no other port, and that the collector does not start without
  `CIGUA_SIEM_DESTINATION` or its TLS Secret. It runs with kind's own network
  plugin and, with `CNI=calico`, with Calico (both passed on 2026-12-29,
  Kubernetes 1.37.0, Calico v3.33.1). `TestSinkPublisherTrustsOnlyTheSinkCA` checks the publisher's
  `CIGUA_SINK_CA_FILE`: chain, host name and a rotated bundle; the sink
  publisher with the header and the CA was also run once, by hand, against
  the TLS collector.
- `hack/e2e/siem.sh` also runs a second collector with `mtls.yaml` (v0.166.0, in Docker): a certificate of the client CA with the header is accepted, no certificate and a certificate of another CA fail the handshake, and a valid certificate without the header gets 401. `TestSinkPublisherPresentsAClientCertificate` checks the publisher: the certificate reaches a receiver that requires one, one from another CA does not, a renewed pair in the same files is used, and a half-set pair stops it at start. The `mtls` kustomize component was rendered with `kubectl kustomize`, not applied on a cluster.
- `hack/e2e/siem.sh` runs the collector's `validate` on `base.yaml` with each
  destination file, with made-up values.
- `hack/e2e/siem.sh` runs `securitylake-firehose.yaml` against a fake
  CloudWatch Logs with made-up AWS keys, posts the presenter's events and
  checks that each Detection Finding arrives once as an OCSF 1.3 record that
  fits the Glue table, and that nothing else arrives (run on 2026-12-29 with
  the v0.166.0 binary; CI runs it with the image).
- Component names and settings were read from the v0.166.0 component
  documentation and the Microsoft and AWS documentation cited in each file.
- **Not checked:** nothing has been sent to Azure or AWS, the Sentinel
  pipelines have not exported a record, and the ARM and CloudFormation
  templates have not been deployed or linted. Treat them as reviewed drafts
  until you have run them once ([what to confirm](../../../docs/live-testing-and-training.md#step-10-what-the-live-siem-run-must-confirm)).
  The manifest's NetworkPolicy has been run on kindnet and Calico, not on
  Cilium, and the cert-manager Certificate is not part of the e2e run.
