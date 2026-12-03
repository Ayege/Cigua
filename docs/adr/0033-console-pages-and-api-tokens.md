# ADR-0033: Console pages for stored data, and read-only API tokens

- Status: Accepted (amends ADR-0025)
- Date: 2026-12-02

## Context

ADR-0025 gave the console six pages over CRDs, scorecards, Prometheus and
pending approvals. Since then Cigua has gained data the console did not
show:
- the findings and decisions store with one query language (ADR-0028);
- the activity timeline (ADR-0029);
- shared quarantines and grants (ADR-0027);
- compliance evidence reports and the audit log (ADR-0021).

The console's docs still said individual verdicts could not be listed.

Three more problems:
- The Backstage plugin (ADR-0008) showed only inventory, posture and
  campaigns. Coverage is computed from the catalog and Bench scorecards,
  which are not in the cluster, so the plugin could not show it.
- In cluster mode, any pod that could reach the console Service could set the
  trusted identity header itself.
- The approvals page showed `?flash=` text from the URL, so a crafted link
  could make it show "approved".

## Decision

1. **New pages.** Each is read-only and works with no JavaScript:
   - **Findings:** search with the ADR-0028 grammar, facets, saved views,
     and CSV, OCSF or SARIF downloads.
   - **Activity:** the decision log, and one agent's timeline.
   - **Quarantines & grants:** each page shows the CLI command that changes
     them.
   - **Compliance evidence:** reads report directories written by
     `cigua compliance report`. The disclaimer is shown, and "compliant" is
     never used.
   - **Audit log:** the hash chain and signed checkpoints are verified on
     every load. Without a trusted key, only the chain is verified, and the
     page says so.
   - **Detail pages:** for a detection id, an agent policy and a campaign.

   Lists filter, sort and page with GET parameters. Charts use CSS height
   classes, because the CSP forbids inline styles.
2. **The console holds no data and no logic of its own.**
   - Search goes through the store's `/v1/export` (CSV) and `/v1/facets`.
     The server's field registry and presenters therefore decide the columns
     and rendering.
   - The OSCAL reader lives next to its writer (`adapters/present/oscal`).
   - Audit verification is `app.AuditTrail.Verify`.
3. **New optional sources:**
   - `--store-api` with a read-only query key (`CIGUA_CONSOLE_QUERY_KEY`);
   - `--compliance DIR`;
   - `--audit DIR` with `--audit-key`.

   In cluster mode, quarantines come from the guard, or from
   AgentQuarantine resources without a Scan API. Grants come from AgentGrant
   resources, and RBAC adds `get` and `list` on both. A source that is not
   configured shows how to configure it, never an error.
4. **Pages read only what they show.** Each page names the snapshot sources
   it needs. Each source is cached for 15 seconds, so moving between pages
   does not query Kubernetes or Prometheus every time. The header shows when
   the data was read.
5. **Read-only API tokens** (`CIGUA_CONSOLE_API_TOKENS`, 16 characters or
   more):
   - They are accepted only on `/api/v1/`. Today that is
     `GET /api/v1/coverage`, the same view as the detectors page.
   - They cannot open pages or decide approvals.
   - A gateway that forwards its own bearer token to the pages does not
     interfere, because tokens are checked only on `/api/`.
   - The Backstage plugin reads coverage through a Backstage proxy entry
     that carries a token. It reads findings through a proxy entry to
     `cigua-store` that carries a query key.
6. **NetworkPolicy.** With `networkPolicies.enabled`, only `console.allowFrom`
   may reach the console. The default is the `envoy-gateway-system`
   namespace. This closes the forged-header path.
7. **Signed flash.** The message after a decision travels in a short-lived,
   HttpOnly cookie, HMAC-signed for the user. `?flash=` is gone.
8. **Error pages.** 401, 403, 404, 400 and 502 are styled pages that say
   what to do. A 401 explains how to sign in for each mode.
9. **Backstage plugin 0.2.0.** The plugin has tabs that mirror the console.
   Approvals stay read-only there: deciding happens in the console or with
   `cigua approvals`.

## Consequences

- One console covers every surface Cigua stores. The "no per-request
  history" limit is gone wherever the store runs.
- Every signed-in user can read findings, the decision log and the audit
  log. Evidence and decisions hold no content (SEC-09), but who may open the
  console now matters more. Restrict it at the gateway (T156).
- One new authentication path, API tokens, with a deliberately small scope
  (T154).
- Installs whose gateway is not in `envoy-gateway-system` must set
  `console.allowFrom`, or the console becomes unreachable.
- The Backstage plugin must be mounted at `/cigua/*` for its tabs.

## Alternatives considered

- **Have the operator write a coverage PolicyReport for Backstage.** This
  keeps the plugin on the Kubernetes proxy only. But it moves the coverage
  computation into the operator and duplicates the console's preview logic
  until `cigua coverage` (ADR-0018) runs in-cluster. Worth revisiting then.
- **Let Backstage call the console through the gateway's OIDC.** Service
  calls to an interactive OIDC gateway are awkward and differ per gateway.
- **Write actions for quarantines and grants in the console.** That breaks
  ADR-0025's single action. The read-only pages show the audited CLI
  commands instead.
