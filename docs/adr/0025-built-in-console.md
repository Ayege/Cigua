# ADR-0025: A built-in web console

- Status: Accepted (amends ADR-0008; amended by ADR-0033)
- Date: 2026-12-02

## Context

ADR-0008 chose a Backstage plugin as the only console, to avoid a frontend
stack, auth and hosting. That leaves two problems:
- Teams without Backstage have no console. They are left with `kubectl`,
  Grafana and their SIEM.
- There is nowhere to act or to see the honest state of protection:
  - no approval inbox for held tool calls;
  - no coverage view (ADR-0018);
  - no per-id detector quality.

## Decision

1. **Ship a small console inside Cigua:**
   - `cigua ui` runs it locally (developers, demos).
   - The Helm chart can run it as `cigua-console` (cluster). It is off by
     default.
   - The Backstage plugin stays: it is a second front end over the same data.
2. **No new stack:**
   - Go `html/template`, server-rendered.
   - CSS and logo embedded in the binary.
   - No JavaScript, no npm, no database.
3. **Data it reads** (`adapters/outbound/consoledata`, read-only):
   - CRDs and PolicyReports through the Kubernetes API (cluster mode), or a
     config directory (local mode);
   - Bench scorecards;
   - Prometheus aggregates;
   - pending approvals from the Scan API.

   A source that fails becomes a page warning, never an error page.
4. **One action:** approve or deny a held tool call, through the Scan API with
   an approver key (`CIGUA_CONSOLE_APPROVER_KEY`). The Scan API records the
   console's key as the approver. The human is recorded in the reason
   (`[console:<user>]`) and in the console's structured audit log.
5. **Authentication (ADR-0012):**
   - **Local:** loopback only. A random token is printed once
     (`?token=…`) and swapped for an HttpOnly, Secure, SameSite=Strict
     cookie. The redirect goes only to known pages.
   - **Cluster:** behind the gateway's OIDC. The console trusts only
     `--identity-header` and `--groups-header`, which the gateway overwrites.
     The chart refuses to render without an identity header.
   - `cigua ui` refuses a non-loopback listen address without one.
   - Approvers are the users in `--approver-groups`.
6. **Hardening:**
   - strict CSP (`default-src 'none'`, no inline script or style);
   - `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store`;
   - an HMAC CSRF token per user on every POST, plus an Origin check;
   - template auto-escaping of all CRD and finding content;
   - read-only RBAC (`get`, `list` on Cigua CRDs and PolicyReports);
   - the chart's restricted security context.
7. **Pages:**
   - **Overview:** coverage, posture failures, red-team risk, guard
     verdicts.
   - **Approvals.**
   - **Agents:** AgentPolicies and profiles.
   - **Inventory and posture.**
   - **Red teaming.**
   - **Detectors and coverage:** a preview of ADR-0018 from Bench
     scorecards.

## Consequences

- Every user gets a console, and the coverage and approval workflows have a
  home.
- Cigua maintains a few hundred lines of templates and CSS. No frontend
  toolchain enters the repo.
- Recent individual verdicts are not shown yet: the guard does not keep them.
  Prometheus aggregates and SIEM cover this until Phase 18's session store.
- Human attribution on approvals goes through the reason field until the Scan
  API supports acting on behalf of a user.

## Alternatives considered

- **Backstage only (ADR-0008):** excludes most teams.
- **A single-page app with its own backend:** a frontend toolchain, auth and
  a database to maintain, for the same pages.
- **Grafana only:** fine for metrics, but no approvals and no coverage logic.

## Amendment (2026-12-29): the referrer policy is `same-origin`

Decision 6 named `no-referrer`. A browser sends `Origin: null` on a form
post from a page with that policy, so the Origin check refused every decision
made in a browser; the tests posted the forms without a browser and passed.
The console now sends `Referrer-Policy: same-origin`: its own forms name their
origin, and nothing is sent to another site. The CSRF token and the Origin
check are unchanged, and an opaque `null` origin is still refused.
`hack/console-check.sh` decides calls in a real browser.
