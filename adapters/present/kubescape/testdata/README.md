# Kubescape report fixture

`report.json` is a Kubescape JSON report (`kubescape scan --format json`)
written by hand for `TestImport` (B273). Kubescape is neither vendored nor
run.

- Its shape is the one Kubescape v4.0.21 writes, read from the source at that
  tag (github.com/kubescape/kubescape): `writeConfigurationJSON` in
  `core/pkg/resultshandling/printer/v2/jsonprinter.go` (the top-level keys,
  `results` sorted by resource id, `resources` with the raw objects),
  `ResultWithSeverity` and `ResourceAssociatedControlWithSeverity` in
  `printer/v2/utils.go` (`controls[]` with `severity` and `evidence`), and
  the types they embed: `resourcesresults.ResourceAssociatedControl` and
  `apis.StatusInfo` in github.com/kubescape/opa-utils v0.0.318, and
  `armotypes.PosturePaths` in github.com/armosec/armoapi-go v0.0.730.
  A resource id is `<group>/<version>/<namespace>/<kind>/<name>`
  (`Workload.GetID` in github.com/kubescape/k8s-interface v0.0.221).
- The control ids, names and score factors are those of
  `printer/v2/testdata/mock_summaryDetails.json` at v4.0.21; severities follow
  `apis.ControlSeverityToString` (9 and up critical, 7 high, 4 medium, 1 low).
  C-0034 carries no `severity`, as in reports from versions before the printer
  added it, so its severity comes from its score factor.
- The cluster, workloads and values are invented. The test checks that the
  environment value `value-from-the-object`, like every other value from
  `evidence` or `resources`, reaches no finding.
