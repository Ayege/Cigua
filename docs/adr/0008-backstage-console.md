# ADR-0008: Backstage as the console

- Status: Accepted; amended by [ADR-0025](0025-built-in-console.md) (built-in console alongside the plugin)
- Date: 2026-12-01

## Context

Phase 8 needs a console for inventory, posture and red-team results. Building
a bespoke web UI adds a frontend stack, auth and hosting to maintain.

## Decision

Ship a **Backstage** (CNCF Incubating; allowed with this ADR per ADR-0001)
frontend plugin, `console/backstage-plugin-thureon`. It reads Thureon's CRDs
(`AIAsset`, `RedTeamCampaign`) and PolicyReports through the Backstage
Kubernetes proxy, so it needs no Thureon backend, database or extra
credentials. Metrics dashboards ship as a Grafana dashboard
(`deploy/grafana/thureon-dashboard.json`) over the guard's Prometheus metrics.

## Consequences

- Organizations without Backstage use `kubectl`, PolicyReport viewers, Grafana
  and SIEM exports (OCSF via CloudEvents).
- The plugin targets the legacy frontend system (`@backstage/core-plugin-api`
  1.13), still the most widely deployed; a new-frontend-system variant is an
  open item. Type-checked against `@backstage/core-components` 0.18.16.
