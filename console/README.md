# console

Cigua has two front ends over the same data:

- **Built-in web console** (ADR-0025, ADR-0033): a page for every backend capability (respond, protect, test and measure, govern), global search, and record and asset pages. `cigua ui` locally, or the Helm chart's `cigua-console`. Code lives in `adapters/inbound/console` (pages) and `adapters/outbound/consoledata` (data). See [docs/console.md](../docs/console.md).
- `backstage-plugin-cigua/`: Backstage frontend plugin (ADR-0008), 0.3.0, with tabs that mirror the console: overview, posture, inventory and register, red team, coverage, approvals (read-only), agents (policies, quarantines, grants), findings, alerts (rules and suppressions, read-only), tool calls, routes, supply chain, threat intel, plugins, benchmarks and the attack library. Cluster data comes through the Kubernetes proxy; coverage and the newer tabs come from the console's read-only `/api/v1/` JSON (API token), and findings and alerts from `cigua-store` (query key), each through a Backstage proxy entry. With `consoleUrl` set, ids and names link to the console's detail pages. Every table searches, filters and exports CSV or JSON.

Dashboards for guard metrics: `deploy/grafana/cigua-dashboard.json`.
