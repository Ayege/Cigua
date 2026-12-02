# Console

Cigua has a built-in web console ([ADR-0025](adr/0025-built-in-console.md)).
It shows coverage, approvals, agents, inventory and posture, red teaming, and
detector quality. Its only action is approving or denying a held tool call.
The [Backstage plugin](../console/backstage-plugin-cigua) remains available
as a second front end.

![Overview (dark mode)](assets/console-overview.png)

The console follows the system's light or dark setting and uses the [Cigua color system](brand.md).

![Overview (light mode)](assets/console-overview-light.png)

## Run it locally

```sh
cigua ui --config examples/guard/config            # profiles, agent policies, campaigns from YAML
# Cigua console: http://127.0.0.1:8090/?token=…     # open this URL once
```

| Flag | Purpose |
|---|---|
| `--config DIR` | Local mode: SecurityProfile, AgentPolicy and RedTeamCampaign YAML |
| `--cluster` | Cluster mode: CRDs and PolicyReports through your kubeconfig (read-only) |
| `--scan-api URL` | A cigua-guard Scan API, for the approvals page. Set `CIGUA_CONSOLE_APPROVER_KEY` to an approver key (`CIGUA_APPROVER_KEYS` on the guard) |
| `--prometheus URL` | Guard verdict and detection counts for the last 24 hours |
| `--scorecards DIR` | Bench scorecards (default `bench/scorecards`) for the coverage view |
| `--identity-header`, `--groups-header`, `--approver-groups` | Gateway mode (below) |

## Pages

| Page | Shows |
|---|---|
| Overview | Detection coverage, posture failures, latest red-team risk, guard verdicts, gaps to close |
| Approvals | Held tool calls with their exact arguments; approve once or deny, with a reason |
| Agents | AgentPolicies (allow, require approval, deny, A2A peers) and SecurityProfiles |
| Inventory & posture | AIAssets and PolicyReport results (cluster mode) |
| Red teaming | RedTeamCampaigns: risk score, attack success, schedule |
| Detectors & coverage | Every catalog id rated from the best Bench scorecard: meets target (F1 ≥ 90%, FPR ≤ 1%), below target, not measured, or deterministic. Never green without evidence ([ADR-0018](adr/0018-coverage-honesty.md)) |

![Approvals](assets/console-approvals.png)

![Detectors and coverage](assets/console-detectors.png)

## In the cluster

```sh
helm upgrade --install cigua deploy/helm/cigua \
  --set console.enabled=true \
  --set console.approverGroups=security-oncall \
  --set console.approverKeySecret=cigua-console-key \
  --set console.prometheus=http://prometheus-operated.monitoring:9090
```

- **Expose it only through the gateway with OIDC.** For example, use an
  Envoy Gateway `SecurityPolicy` with `oidc` that forwards the user and groups
  as `x-auth-request-email` and `x-auth-request-groups`, and **overwrites**
  any client-supplied values. The chart refuses to render without
  `console.identityHeader`.
- RBAC is read-only: `get` and `list` on Cigua CRDs and PolicyReports.
- The pod runs with the restricted security context. Scorecards ship in the
  image at `/usr/share/cigua/scorecards`.

## Security

| Control | How |
|---|---|
| Authentication | Local: loopback only, a one-time token swapped for an HttpOnly, Secure, SameSite=Strict cookie. Cluster: trusted gateway identity header only |
| Authorization | Only users in `--approver-groups` can decide approvals (local mode: the local user) |
| CSRF | A per-user HMAC token on every POST, plus an Origin check |
| XSS | `html/template` escaping; CSP `default-src 'none'` with no inline script or style |
| Framing, caching | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` |
| Audit | Every decision is logged with the console user. The Scan API records the console's approver key, with the user in the reason (`[console:<user>]`) |

## Limits

- Recent individual verdicts are not listed: the guard keeps no per-request
  history. Use Prometheus (aggregates) and the SIEM (OCSF findings) until the
  Phase 18 session store exists.
- The coverage view is measured per detection id from Bench scorecards. It
  does not yet know which detectors a given route runs. Route-level coverage
  comes with ADR-0018's `cigua coverage`.
