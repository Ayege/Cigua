# Backstage plugin: Cigua

Cigua's second front end (ADR-0008, ADR-0025), for teams that already run
Backstage. It reads the same data as the built-in console. Each tab loads its
own source, so one failing source shows a warning in its tab and never blanks
the page.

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

```tsx
// packages/app/src/App.tsx
import { CiguaPage } from '@cigua/backstage-plugin-cigua';
<Route path="/cigua/*" element={<CiguaPage cluster="production" />} />
```

The route needs the trailing `/*`: tabs are sub-routes.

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

Coverage and Findings go through the Backstage proxy. The proxy adds the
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
    # Findings: the findings store (GET /v1/export).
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
