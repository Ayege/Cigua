# deploy

| Path | What |
|---|---|
| `helm/cigua/` | Helm chart (CRDs in `crds/` serve `cigua.dev/v1beta1` and deprecated `v1alpha1`; apply them before `helm upgrade`, see [compatibility](../docs/compatibility.md#upgrading)): operator, guard, worker, Coraza detector, CRDs, NetworkPolicies, PodDisruptionBudgets, default SecurityProfile, PrometheusRule, KEDA (tested on kind: `hack/e2e/phase8-helm.sh`). Secure defaults: `guard.requireAgentPolicy: true`; the Scan API refuses calls until `guard.apiKeysSecret` is set; approvals need `guard.approverKeysSecret`; `broker.enabled` adds the credential broker and `guard.credentialRoutes` the routes whose upstream credential the guard injects; `image.requireDigest: true` refuses tag-only images; `console.enabled` adds the web console, which refuses to render without `console.identityHeader` and admits only `console.allowFrom` (the gateway) through its NetworkPolicy; `bench.enabled` adds a nightly CronJob running `cigua bench check` against the detector plugins, publishing `bench_regression` events on a failed gate (ADR-0035); `store.feedback.maskEndpoint` points the store's feedback API at an ml-detectors plugin that also masks names and places |
| `gateway/envoy-gateway/` | Envoy Gateway v1.10: ext_proc guard, JWT identity, rate limits, provider failover (validated against CRDs) |
| `envoy/` | Standalone Envoy with ext_proc (phase 4 e2e) |
| `spire/` | ClusterSPIFFEID identities for agents, MCP servers, guard |
| `sandbox/` | Example gVisor and Kata RuntimeClasses for agents that execute code (posture rule `CG-POS-016`); examples only |
| `falco/` | Falco rules for AI workloads (validated with `falco -V`) |
| `custodian/` | Cloud Custodian AI inventory policies (validated with `custodian validate`) |
| `otel/` | OTel Collector config for zero-code traffic discovery (OBI spans) |
| `otel/siem/` | OTel Collector (contrib) pipelines that forward Cigua's OCSF CloudEvents to Splunk, Elastic, Datadog, Sentinel, Google SecOps and AWS Security Lake; one file per SIEM, merged with `--config`. The receiver accepts only senders that present the `Authorization` header in `CIGUA_SIEM_AUTHORIZATION` (the collector does not start without it), and every exporter queues on disk (`file_storage` in `CIGUA_SIEM_QUEUE_DIR`, default `/var/lib/otelcol/file_storage`: mount a persistent volume) and retries, so a SIEM outage or a restart does not lose events ([integrations](../docs/integrations.md#siem), ADR-0037; checked by `hack/e2e/siem.sh` in CI) |
| `grafana/` | Grafana dashboard for guard metrics |
