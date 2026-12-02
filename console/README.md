# console

Cigua has two front ends over the same data:

- **Built-in web console** (ADR-0025): `cigua ui` locally, or the Helm chart's `cigua-console`. Code lives in `adapters/inbound/console` (pages) and `adapters/outbound/consoledata` (data). See [docs/console.md](../docs/console.md).
- `backstage-plugin-cigua/`: Backstage frontend plugin (ADR-0008) showing AI inventory, posture findings and red-team campaigns from the cluster.

Dashboards for guard metrics: `deploy/grafana/cigua-dashboard.json`.
