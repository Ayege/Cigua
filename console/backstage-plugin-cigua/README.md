# Backstage plugin: Cigua

Cigua's second front end (ADR-0008, ADR-0025), for teams that already run
Backstage. It reads the same data as the built-in console. Each tab loads its
own source, so one failing source shows a warning in its tab and never blanks
the page. Every table has search, select filters on the columns worth
narrowing, and an export menu (CSV or JSON of the rows that match, every
page; cells starting with `=`, `+`, `-` or `@` are neutralized for
spreadsheets).

| Tab | Shows | Source |
|---|---|---|
| Overview | AI assets, failing posture findings, failing red-team gates, pending approvals, active quarantines, coverage counts | all of the below |
| Posture | PolicyReport `cigua-ai-posture` results, failing first (filter by result, severity, namespace) | Kubernetes proxy |
| Inventory | `AIAsset`s with the AI system register: owner, EU AI Act risk tier, data categories, approval expiry (expired is flagged) | Kubernetes proxy |
| Red team | `RedTeamCampaign`s: risk, baseline and the difference, attacks succeeded, last run, gate | Kubernetes proxy |
| Coverage | Every catalog id rated from the best Bench scorecard. Ids without a scorecard are "not measured", never covered (ADR-0018) | `/cigua-console` proxy |
| Approvals | `ToolApproval`s, pending first. Read-only: decide in the Cigua console or with `cigua approvals` | Kubernetes proxy |
| Agents | Active `AgentQuarantine`s (kill switch), `AgentPolicy`s, live `AgentGrant`s | Kubernetes proxy |
| Findings | Search of the findings store with the query grammar ([docs/query.md](../../docs/query.md)), plus saved views | `/cigua-store` proxy |
| Alerts | Alert rules, firing first, and active suppressions (ADR-0030). Read-only: change suppressions with `cigua suppressions` | `/cigua-store` proxy (the store needs `store.alerts`) |
| Tool calls | Calls by tool, MCP server and agent (1h to 30d) with blocked and held counts, and calls after untrusted content or off the plan | `/cigua-console` proxy (the console needs the store) |
| Routes | Each GatewayPolicy with per-route coverage (runtime ids, ready plugins) and what weakens it | `/cigua-console` proxy |
| Supply chain | Malicious packages in inventory, ScanPolicies, skill and MCP server trust, AI artifacts, supply-chain checks | `/cigua-console` proxy |
| Threat intel | Cached OSV advisories and the inventoried packages they affect | `/cigua-console` proxy (Helm `intel.enabled`) |
| Plugins | CiguaPlugins: ready, verified, pinned, detection ids meeting target | `/cigua-console` proxy |
| Benchmarks | Every Bench scorecard, latest marked | `/cigua-console` proxy |
| Attack library | Every red-team probe and the id it tests | `/cigua-console` proxy |

The last seven tabs read the console's read-only JSON (`/api/v1/routes`,
`/supply-chain`, `/intel`, `/tool-calls`, `/plugins`, `/benchmarks`,
`/library`). The console builds them with the same code as its pages, so the
plugin and the console never disagree, and the existing `/cigua-console`
proxy entry and API token cover them. Record and asset pages stay in the
console (the API token never reads records): set `consoleUrl` to the
console's browser URL and finding ids, assets, routes, agent policies,
campaigns and detection ids link to their console pages, which ask for the
console's own sign-in.

```tsx
// packages/app/src/App.tsx
import { CiguaPage } from '@cigua/backstage-plugin-cigua';
<Route path="/cigua/*" element={<CiguaPage cluster="production" consoleUrl="https://cigua.example.com" />} />
```

The route needs the trailing `/*`: tabs are sub-routes. `consoleUrl` is
optional; without it ids are plain text.

## Kubernetes access

The Kubernetes plugin's service account needs read access:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: backstage-cigua-read
rules:
  - apiGroups: [cigua.dev]
    resources: [aiassets, redteamcampaigns, agentpolicies, toolapprovals, agentquarantines, agentgrants]
    verbs: [get, list]
  - apiGroups: [wgpolicyk8s.io]
    resources: [policyreports]
    verbs: [get, list]
```

`ToolApproval`, `AgentQuarantine` and `AgentGrant` exist when the guards use
the Kubernetes state store (`guard.state: kubernetes`, ADR-0027; the Helm
default).

## Backstage proxy entries

Coverage, Findings and Alerts go through the Backstage proxy. The proxy adds the
bearer token server side, so no Cigua token reaches the browser. Without an
entry, its tab explains how to add it.

```yaml
# app-config.yaml
proxy:
  endpoints:
    # Coverage: the Cigua console's read-only JSON API (GET /api/v1/coverage).
    /cigua-console:
      target: http://cigua-console.cigua-system.svc
      headers:
        Authorization: Bearer ${CIGUA_CONSOLE_API_TOKEN}   # one of the console's CIGUA_CONSOLE_API_TOKENS
      allowedMethods: [GET]
    # Findings and Alerts: the findings store (GET /v1/export, /v1/alerts, /v1/suppressions).
    /cigua-store:
      target: http://cigua-store.cigua-system.svc
      headers:
        Authorization: Bearer ${CIGUA_QUERY_KEY}           # a read-only query key from CIGUA_QUERY_KEYS
      allowedMethods: [GET]
```

Use a read-only query key, never an approver or application key.

**NetworkPolicy:** the chart admits only known peers to the console and the
store. Add the Backstage backend pods to the Helm values `console.allowFrom`
and `store.allowFrom`, for example:

```yaml
console:
  allowFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: backstage}}
      podSelector: {matchLabels: {app.kubernetes.io/name: backstage}}
store:
  allowFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: backstage}}
      podSelector: {matchLabels: {app.kubernetes.io/name: backstage}}
```

Type-check: `npm install && npm run tsc`.

## Dependency advisories

`package.json` overrides `prismjs` to 1.30 (react-syntax-highlighter's `refractor` asks for 1.27, which has an open advisory). The four `react-router` 6.x advisories have no fix in the 6.x line, and `@backstage/core-plugin-api` peers `react-router-dom` ^6.30.2 only, so `osv-scanner.toml` ignores them with a reason and an expiry (this plugin imports nothing from react-router; the Backstage host supplies it, and the dependency is for type-checking only). Drop the ignores when Backstage accepts react-router-dom 7.
