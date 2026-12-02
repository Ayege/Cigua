# policies

- `rego/`: the single Rego bundle (runtime verdicts, tool-call decisions (including the information-flow rule in `flow.rego`, ADR-0016, and task grants), custom model rules, posture rules, CI gates) with `opa test` unit tests. Phase 1.
- `kyverno-templates/`: templates the operator renders into Kyverno ClusterPolicies from `ScanPolicy`/`SecurityProfile`. Users never hand-write Kyverno. Phase 3.
