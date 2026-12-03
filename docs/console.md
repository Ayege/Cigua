# Console

Cigua has a built-in web console ([ADR-0025](adr/0025-built-in-console.md),
[ADR-0033](adr/0033-console-pages-and-api-tokens.md)). It shows:
- what needs a decision: approvals, findings, the decision log,
  quarantines and grants;
- what is protected: agents, inventory and posture, red teaming, and
  detector coverage;
- the governance record: compliance evidence and the audit log.

Its only action is approving or denying a held tool call. The
[Backstage plugin](../console/backstage-plugin-cigua) is a second front end
with the same tabs.

![Overview (dark mode)](assets/console-overview.png)

The console follows the system's light or dark setting and uses the [Cigua color system](brand.md).

![Overview (light mode)](assets/console-overview-light.png)

## Run it locally

```sh
cigua ui --config examples/guard/config            # profiles, agent policies, campaigns from YAML
# Cigua console: http://127.0.0.1:8090/?token=…     # open this URL once
```

Every source is optional. A page whose source is missing tells you which flag
turns it on.

| Flag | Purpose |
|---|---|
| `--config DIR` | Local mode: SecurityProfile, AgentPolicy and RedTeamCampaign YAML |
| `--cluster` | Cluster mode: CRDs, PolicyReports, AgentQuarantines and AgentGrants through your kubeconfig (read-only) |
| `--scan-api URL` | A cigua-guard Scan API, for approvals and the quarantine list. Set `CIGUA_CONSOLE_APPROVER_KEY` to an approver key (`CIGUA_APPROVER_KEYS` on the guard) |
| `--store-api URL` | The findings store (a guard with `-store-dir`, or `cigua-store`), for findings, the decision log and agent timelines. Set `CIGUA_CONSOLE_QUERY_KEY` to a read-only query key (`CIGUA_QUERY_KEYS` on the store) |
| `--prometheus URL` | Guard verdict and detection counts, and verdicts per hour, for the last 24 hours |
| `--scorecards DIR` | Bench scorecards (default `bench/scorecards`) for the coverage pages |
| `--compliance DIR` | Evidence reports written by `cigua compliance report -o DIR`: one report directory, or a directory of them |
| `--audit DIR`, `--audit-key FILE` | The audit log (a directory or `s3://` location) and the public key(s) trusted for its checkpoints. Without a key, only the hash chain is verified, and the page says so |
| `--identity-header`, `--groups-header`, `--approver-groups` | Gateway mode (below) |
| `CIGUA_CONSOLE_API_TOKENS` | Comma-separated read-only tokens for `GET /api/v1/coverage` (Backstage plugin) |

## Pages

| Page | Shows |
|---|---|
| Overview | Detection coverage, posture failures, latest red-team risk, guard verdicts and verdicts per hour, pending approvals, quarantined agents, gaps to close |
| Approvals | Held tool calls with their exact arguments and argument digest, most urgent first; approve once or deny, with a reason. Recent decisions (approved, denied, used) and who made them |
| Findings | Search over stored findings with the [query language](query.md), saved views (`catalog/views.yaml`), facets that narrow the query, and CSV, OCSF or SARIF downloads |
| Activity | The decision log (same search, over decisions). With an agent id: the agent's timeline, which shows decisions, the control that decided, flow facts (tainted arguments, off-allowlist destinations, off-plan calls) and the findings of the same requests |
| Quarantines & grants | Agents under the kill switch and live task grants, with the audited commands that change them (read-only) |
| Agents | AgentPolicies, inventoried agents that no policy covers (`CG-POS-010`), and SecurityProfiles. Each policy's page shows its rules, profile, the quarantines and grants of its agents, and links to their timelines |
| Inventory & posture | AIAssets (filter by kind, search), the AI system register (owner, EU AI Act tier, data, approval and its expiry, what is missing) and PolicyReport results with remediation (filter by result and severity) |
| Red teaming | RedTeamCampaigns by risk: gate, risk compared with the baseline, attack success rate. Each campaign's page shows its configuration and conditions |
| Detectors & coverage | Every catalog id rated from the best Bench scorecard: meets target (F1 ≥ 90%, FPR ≤ 1%), below target, not measured, or deterministic. It is never green without evidence ([ADR-0018](adr/0018-coverage-honesty.md)). Filter, sort and page. Each id's page shows its OWASP and ATLAS mappings, every scorecard that measures it, the framework controls it serves, and the profile rules for it |
| Compliance evidence | Each report's controls as evidence, gap or not applicable, with the gaps named, whether it is signed, and the disclaimer. It never says "compliant" ([ADR-0021](adr/0021-oscal-compliance-evidence.md)) |
| Audit log | Whether the hash chain verifies, how far signed checkpoints cover it, transparency-log anchors, and the newest entries |

Every list works without JavaScript: filters, sorting and pages are plain
links and GET forms. Data is cached for 15 seconds; the header says when it
was read.

![Approvals](assets/console-approvals.png)

![Detectors and coverage](assets/console-detectors.png)

![An agent policy](assets/console-agents.png)

![Compliance evidence](assets/console-compliance.png)

## In the cluster

```sh
helm upgrade --install cigua deploy/helm/cigua \
  --set console.enabled=true \
  --set console.approverGroups=security-oncall \
  --set console.approverKeySecret=cigua-console-key \
  --set store.enabled=true --set store.queryKeysSecret=cigua-query-keys \
  --set console.queryKeySecret=cigua-console-query-key \
  --set console.prometheus=http://prometheus-operated.monitoring:9090
```

- **Expose it only through the gateway with OIDC.** For example, use an
  Envoy Gateway `SecurityPolicy` with `oidc` that forwards the user and groups
  as `x-auth-request-email` and `x-auth-request-groups`, and **overwrites**
  any client-supplied values. The chart refuses to render without
  `console.identityHeader`.
- **Only the gateway can reach the pod.** With `networkPolicies.enabled`
  (the default), the `cigua-console` NetworkPolicy admits only
  `console.allowFrom`, which defaults to the `envoy-gateway-system`
  namespace. Set it if your gateway runs elsewhere. Otherwise any pod could
  set the identity header itself.
- With `store.enabled`, the console searches `cigua-store` with the query key
  in `console.queryKeySecret` (key `key`).
- RBAC is read-only: `get` and `list` on Cigua CRDs (including
  AgentQuarantines and AgentGrants) and PolicyReports.
- The pod runs with the restricted security context. Scorecards ship in the
  image at `/usr/share/cigua/scorecards`.

### For the Backstage plugin

Put read-only API tokens (16 characters or more, comma-separated) in a Secret
under the key `tokens`. Set `console.apiTokensSecret` to that Secret and add
the Backstage backend to `console.allowFrom` and `store.allowFrom`. The
plugin's README has the proxy configuration.

## Security

| Control | How |
|---|---|
| Authentication | Local: loopback only, a one-time token swapped for an HttpOnly, Secure, SameSite=Strict cookie. Cluster: trusted gateway identity header only, behind a NetworkPolicy that admits only the gateway |
| Authorization | Only users in `--approver-groups` can decide approvals (local mode: the local user). Every signed-in user can read every page |
| API tokens | Read-only and accepted on `/api/v1/` only (coverage). They cannot open pages or decide |
| CSRF | A per-user HMAC token on every POST, plus an Origin check |
| XSS | `html/template` escaping; CSP `default-src 'none'` with no inline script or style |
| Spoofed messages | The message after a decision is a signed, per-user, one-time cookie; nothing is read from the URL |
| Framing, caching | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` |
| Keys | The approver and query keys stay on the server. The query key is read-only |
| Audit | Every decision is logged with the console user. The Scan API records the console's approver key, with the user in the reason (`[console:<user>]`) |

## Limits

- Findings, decisions and timelines need the findings store (ADR-0028).
  Without it, use Prometheus (aggregates) and the SIEM (OCSF findings).
- Grants are listed in cluster mode only. A single guard with in-memory
  state does not publish them.
- The coverage view is measured per detection id from Bench scorecards. It
  does not yet know which detectors a given route runs. Route-level coverage
  comes with ADR-0018's `cigua coverage`.
- There is no per-page authorization. Restrict who the gateway admits.
