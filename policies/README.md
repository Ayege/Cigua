# policies

- `rego/`: the single Rego bundle (runtime verdicts, tool-call decisions (including the information-flow rule in `flow.rego`, ADR-0016, and task grants), custom model rules, posture rules, CI gates) with `opa test` unit tests. Phase 1.
- `schemas/`: JSON Schemas of typed rule inputs, generated from the Go types the use cases build (`tool_call_input.json` from `core/app.ToolCallInput`; regenerate with `CIGUA_UPDATE_SCHEMAS=1 go test ./adapters/outbound/opa -run TestSchemasMatchTypes`, never edit). A package-scope `schemas` METADATA annotation makes OPA type-check the rules against them at load (ADR-0040).
- `kyverno-templates/`: templates the operator renders into Kyverno ClusterPolicies from `ScanPolicy`/`SecurityProfile`. Users never hand-write Kyverno. Phase 3.
