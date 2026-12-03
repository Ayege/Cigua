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
10. **Alerts and data sources** (added with ADR-0030):
    - **Alerts & suppressions** reads the store's `GET /v1/alerts` and
      `GET /v1/suppressions` with the same read-only query key. Like
      quarantines, it is read-only and shows the audited
      `cigua suppressions` commands. Backstage gets the same tab.
    - **Data sources** lists each source, whether it is connected, where it
      reads (user info and query strings removed from URLs; keys never
      shown) and the flag that connects it.
    - **The overview starts with "Needs attention"**: what a person should
      act on, most severe first, each linked to the page that handles it.
    - `/decisions?q=` redirects to `/activity?q=`, so alert links built
      with the console as `-alert-link-base` open the decision log.
11. **A page for every backend capability** (amendment, 2026-12). Each
    capability the backend keeps now has a read-only page:
    - **Tool calls** facets the decision log over `kind:tool_call` by tool,
      server and agent (completion plan M3.3).
    - **Routes** rates each GatewayPolicy: per-route coverage from its
      profile and the scorecards, and the settings that weaken it (M3.4).
    - **Supply chain** joins ScanPolicies, trust decisions (SkillTrust, or
      the local trust store), inventoried artifacts, malicious-package
      matches and supply-chain posture results (M3.5).
    - **Threat intel** reads the `cigua intel sync` cache and matches it
      against inventory with `app.MatchAdvisories`, the same function the
      scanners use (M3.9).
    - **Plugins**, **Benchmarks** and the red-team **Attack library** show
      CiguaPlugins, every scorecard, and the built-in probes.
    - **Record pages** (`/findings/{uid}`, `/decisions/{uid}`) show one
      record's fields and its full OCSF or JSON record (M3.1). Record ids
      must match `^[A-Za-z0-9._:-]{1,128}$` before they reach a query.
    - **Asset pages** and **audit filters** (M3.7).
    - **Global search** in the header redirects to the page that answers
      it. Every target is a fixed path with the query in an escaped
      parameter, so it cannot redirect off the console.
    - The overview lists the sources still to connect.

    The console still has one action (approvals). New reads are the trust
    store, the intel cache and four more CRD kinds; RBAC stays `get` and
    `list`. A page whose template fails now returns a 500 instead of a
    half-drawn page.

    Follow-ups that close the first version's limits:
    - **Local inventory.** `cigua ui --inventory PATH` runs the same
      discovery and posture rules as `cigua inventory` and `cigua posture`
      in the console process (injected as a `Discoverer`, so consoledata
      stays free of the scanners and the policy engine), cached for 5
      minutes.
    - **Route coverage knows what is deployed.** Only runtime ids count
      (posture and artifact-scan ids are not route coverage). An id measured
      on a plugin counts only when a ready CiguaPlugin reports it or carries
      the scorecard's detector name; `cigua-*` detectors run in the guard.
      Without a plugin list the check is skipped and the page says so.
      Ids are filtered by protocol: the catalog's `directions` (now set on
      the agent ids too) are matched against what the route's protocols
      carry (MCP: tool calls and results; A2A: prompts and responses;
      LLM_CHAT and unknown protocols: all four).
    - **Threat intel in the cluster.** The worker syncs OSV advisories for
      the AI package watchlist into the intel volume
      (`-sync-advisories`, Helm `intel.syncAdvisories`), plus packages the
      operator lists (`intel.advisoryPackages`); the console mounts the
      volume read-only. The worker is not given Kubernetes access to read
      inventoried packages: a store component with cluster read rights is a
      larger target than a curated list is a burden.
    - **Backstage 0.3.0** gets the new pages as tabs through read-only JSON
      on the console (`/api/v1/routes`, `/supply-chain`, `/intel`,
      `/tool-calls`, `/plugins`, `/benchmarks`, `/library`), built by the
      page code. API tokens read more than coverage now (T154): trust
      decisions, advisories and tool-call counts, never records. Records
      and assets open in the console through links (`consoleUrl`), under
      the console's own sign-in.

12. **Filters and downloads on every list** (amendment, 2026-12). One
    filter bar (search, selects, chips, "N of M match") on every list
    page, the URL holding the state. Every table downloads as CSV or JSON
    (`?format=csv|json&table=NAME`): the page wrapper asks the page's view
    for its tables, and `paginate` returns every row for a download, so a
    file holds exactly what the page's filters match across all pages.
    Filters run in the page handlers, after the builders the JSON API
    shares, so `/api/v1/` stays unfiltered. Downloads never carry approval
    arguments, probe prompts or credentials, and CSV cells are neutralized
    against formula injection (T167). The Backstage tables get search,
    select filters and the same CSV/JSON export of the rows they match,
    with no new dependency (material-table's export menu).

13. **Pages that say what to do next** (amendment, 2026-12-03, from the
    [console UX specification](../console-ux-spec.md)). Still one action
    and no script:
    - Denying an approval needs a reason; the console refuses before it
      calls the guard. Expired and already-decided approvals get their own
      message.
    - Approvals can reload every 30 seconds (`?watch=1`, a `<meta
      refresh>`), only while nothing is waiting, so typed text is never
      lost. A decision's redirect keeps the mode: the target is one of two
      fixed paths.
    - Commands are filled in with the values the page shows, through one
      quoting function (T174).
    - A mistyped query field gets the closest name from the field registry
      (`app.FindingFields`, `app.DecisionFields`: no new source).
    - Global search no longer picks the first of several objects with the
      same name; it lists them above the findings search.
    - Threat intel warns when the cache is over 7 days old.
    - Under 1000 px the navigation folds behind a checkbox toggle.

    - Approving a call to a tool classed `privileged` takes two steps. The
      marker is the policy's own `toolClasses` (ADR-0016), so there is no
      new field. The first POST renders the call alone and decides nothing;
      the second carries `confirm=1`. Both pass the CSRF and approver
      checks. Only an explicit class counts: an unclassified tool is
      privileged to the guard (fail closed), but a confirm step on every
      call would be clicked through. The approvals page now reads
      AgentPolicies (`NeedConfig`). The step is a guard against a slip, not
      a control: the guard, not the console, decides what an approval
      allows.
    - A firing alert rule shows when its cooldown ends; shadow plugins are
      marked; search queries over 2,000 characters are refused before the
      store is called.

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
