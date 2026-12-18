# ADR-0052: Console information architecture and design system

- Status: Accepted
- Date: 2026-12-08

## Context

The console ([ADR-0025](0025-built-in-console.md),
[ADR-0033](0033-console-pages-and-api-tokens.md)) grew one page at a time.
By Phase 11 it had 22 pages in a flat sidebar, and every page used the same
grid of equal cards. Each page was correct but hard to read:

- The overview had eight cards of equal weight. Cards whose source was not
  connected showed `—`, so a reader could not tell "zero" from "not
  measured". Setup cards repeated the Data sources page.
- Severity was a colored word on some pages and a colored dot on others.
  Red and green also marked things that were neither failing nor verified.
- Findings showed the full OCSF columns. Narrowing a search meant editing
  the query by hand.
- Approvals listed held calls in arrival order. Nothing said how long was
  left before a call expired, or why the guard held it.
- Pages used ADR numbers, flag names and configuration fields as labels.

The console has to stay a server-rendered page under a strict CSP: no
inline style or script, no build step, no JavaScript framework.

## Decision

1. **Each page answers one question,** stated in the line under its title.
   The page shows the answer first and large. Supporting detail is smaller
   and sits below it or in a side column. Panels are not nested, and
   each section has at most one primary button.
2. **Navigation is grouped by job:** Respond (approvals, findings, alerts,
   activity, tool calls, access control), Protect (agents, inventory,
   supply chain, threat intel), Test (red teaming, coverage) and Govern
   (compliance, audit log). Routes, benchmarks and plugins sit under
   More. Settings (the data sources page) is at the foot. Approvals and
   findings carry a count: pending calls, and critical or high findings of
   the last 24 hours. The header shows the mode and role ("Local ·
   Approver") with a sentence that says what that role can do.
3. **Shared components, in one place** (`ui.go`, `templates/_ui.html`,
   `static/console.css`):
   - severity is always an icon, a word and a color;
   - status uses four tones: red for failures, green only for verified
     passing, amber for warnings, gray for not measured;
   - meters, an empty line (one sentence and one action), filter chips,
     a "+ Filter" menu, time ranges and a side panel.

   Icons are CSS masks, and chart geometry lives in SVG attributes.
   No inline style is needed.
4. **A gap is never green, and "not measured" is never a zero.** Coverage
   counts only detections that meet a measured target or are rule-based
   ([ADR-0018](0018-coverage-honesty.md)), and the not-measured count sits
   in the panel's header. A panel whose source is not connected says so;
   it does not show 0 or `—`. Posture with no inventory says **Not
   measured**, never 0%.
5. **Filter state lives in the URL.** Views, chips, include and exclude
   ("is not"), time ranges (1h to 30d, and a custom range), grouping,
   columns, density and the open side panel (`?open=`) are all query
   parameters. Every number links to the records it counts.
6. **Tables have at most six columns, and each row fits on one line.**
   Details open in a side panel, so the list keeps its place.
7. **Plain words.** Labels are in sentence case and use no ADR numbers,
   flags or configuration fields. Those go under "Technical details".
   Times read "5m ago" or "in 20m".
8. **The overview** shows Needs attention (the first item's button is the
   primary one; good news is one quiet line), posture as a score with
   failures by severity, findings of the last 7 days by severity, coverage,
   and the riskiest assets. Setup is one slim strip with the next source
   to connect. A person can hide it; a cookie (`cigua_setup_hidden`,
   `POST /setup/hide`, CSRF-checked) keeps it hidden for a year.
9. **Findings** has default views and the filter bar. Its table shows
   severity, title, asset, verdict and age; Display adds source or removes
   columns, groups rows and sets density. A side panel shows the record.
   Suppress, false positive and quarantine are shown as the audited
   commands, filled in.
10. **Approvals** is a queue sorted by time left. Each call shows the
    tool, the agent, the tool's class, the exact arguments, "Why was this
    held?" and Approve once or Deny. A denial needs a reason. Calls that
    expire within 5 minutes are announced at the top. The views are All
    waiting, Expiring within 1 hour, Privileged tools and Decided by me.

Nothing in this decision changes an API, the meaning of a field, a
finding or rule id, or who may approve. The console's only action is still
approving or denying a held call; every other change goes through the
audited command line.

## Consequences

- One component per concept: a new page uses the severity, status, filter
  and empty-state parts and gets the same keyboard, contrast and
  light/dark behavior.
- Without JavaScript there are no keyboard shortcuts (j/k, ⌘K), no column
  reordering, no bulk selection, and filter forms need a submit button.
  Adding a small script is an open decision (feature backlog B335, B621).
- Some requested views need data the findings store does not have: an
  owner, a status, an environment, an assignee. They wait for store fields
  (B337) and are not faked from other fields.
- The other pages move to these rules one at a time. Until then they keep
  their card layout and share only the header, navigation and severity and
  status components.
- Screenshots in `docs/assets/` and the console guide are regenerated with
  each page.
