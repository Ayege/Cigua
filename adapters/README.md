# adapters

Interface adapters (ADR-0003). They depend on `core/ports`, never the reverse.

- `inbound/`: grpc, http Scan API, cli, ext_proc, k8s reconcilers.
- `outbound/`: plugin runtime, opa, knative, otel, cosign, k8s, oci.
- `present/`: OCSF, SARIF, CycloneDX, PolicyReport, CLI table/JSON.

Starts in Phase 1 (presenters, plugin runtime).
