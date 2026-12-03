# console

Cigua has two front ends over the same data:

- **Built-in web console** (ADR-0025, ADR-0033): `cigua ui` locally, or the Helm chart's `cigua-console`. Code lives in `adapters/inbound/console` (pages) and `adapters/outbound/consoledata` (data). See [docs/console.md](../docs/console.md).
- `backstage-plugin-cigua/`: Backstage frontend plugin (ADR-0008), 0.2.0, with tabs that mirror the console: overview, posture, inventory and register, red team, coverage, approvals (read-only), agents (policies, quarantines, grants) and findings. Cluster data comes through the Kubernetes proxy; coverage comes from the console's `/api/v1/coverage` (API token) and findings from `cigua-store` (query key), each through a Backstage proxy entry.

Dashboards for guard metrics: `deploy/grafana/cigua-dashboard.json`.
