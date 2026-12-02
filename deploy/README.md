# deploy

| Path | What |
|---|---|
| `helm/thureon/` | Helm chart: operator, guard, worker, Coraza detector, CRDs, NetworkPolicies, default SecurityProfile, PrometheusRule, KEDA (tested on kind: `hack/e2e/phase8-helm.sh`) |
| `gateway/envoy-gateway/` | Envoy Gateway v1.10: ext_proc guard, JWT identity, rate limits, provider failover (validated against CRDs) |
| `envoy/` | Standalone Envoy with ext_proc (phase 4 e2e) |
| `spire/` | ClusterSPIFFEID identities for agents, MCP servers, guard |
| `falco/` | Falco rules for AI workloads (validated with `falco -V`) |
| `custodian/` | Cloud Custodian AI inventory policies (validated with `custodian validate`) |
| `otel/` | OTel Collector config for zero-code traffic discovery (OBI spans) |
| `grafana/` | Grafana dashboard for guard metrics |
