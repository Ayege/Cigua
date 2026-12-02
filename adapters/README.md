# adapters

Interface adapters (ADR-0003). They depend on `core/ports`, never the reverse.

- `inbound/`: grpc, http Scan API, cli, ext_proc, k8s reconcilers.
- `outbound/`: plugin runtime, opa, knative, otel, cosign, k8s, oci,
  intel (OSV threat-intel source and registry-name snapshots, ADR-0011),
  store (file stores, including the advisory cache and alert suppressions),
  events (CloudEvents and alert channels: webhook, Slack, PagerDuty), credentials (credential
  broker sources, Phase 17), containment (Tetragon, Falco and NetworkPolicy
  rendering), audit (hash-chained audit log), evidence (compliance evidence
  collectors).
- `present/`: OCSF, SARIF, CycloneDX, PolicyReport, CLI table/JSON.

Starts in Phase 1 (presenters, plugin runtime).
