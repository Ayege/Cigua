# Perses dashboard (unsupported example)

`cigua-dashboard.yaml` is the Cigua guard dashboard as a
[Perses](https://perses.dev) `Dashboard` resource: verdicts by action, fired
detections by id, inspection latency p95, detector failures, LLM tokens per
second, LLM cost per hour, the flow-control hit rate, approvals per session,
how long approvals wait for a human, and the detector scores (mean per id
and route, p50 and p90 per id) that show score drift.

**This is an example, not a supported component.** Perses is a CNCF Sandbox
project, and Cigua ships only Graduated or Incubating projects in its chart
and core (ADR-0001, maturity plan 11.3). The supported dashboard is
[`deploy/grafana/cigua-dashboard.json`](../../deploy/grafana/cigua-dashboard.json);
its PromQL is the source of truth, so change that file first and copy the
query here. Nothing in `deploy/helm` installs or references Perses.

```sh
percli project create cigua        # the dashboard's metadata.project
percli apply -f examples/perses/cigua-dashboard.yaml
```

The queries name no datasource, so they use the project's default
`PrometheusDatasource` (or the global one): point it at the Prometheus that
scrapes the guard.

The resource follows the Perses dashboard specification (`kind: Dashboard`,
`spec.panels`, `spec.layouts` with a 24-column `Grid`) and the
`TimeSeriesChart` and `PrometheusTimeSeriesQuery` plugin schemas. It has not
been loaded into a running Perses or checked with `percli lint`; do that
before relying on it.
