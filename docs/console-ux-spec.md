# Console UX specification

A screen-by-screen spec of the Cigua console, written to be turned into
wireframes and a component library. It covers every workflow the console
serves, every page, the states each page needs, edge cases and the exact
words on screen.

How to read it:
- Routes, layouts, leads, setup cards, empty states and error pages are the
  console as built ([console.md](console.md), ADR-0025, ADR-0033), with the
  text taken from the templates.
- Lines under **Edge cases** were checked against the templates on
  2026-12-03 and reworded or built where they differed.
- **Proposed** marks a change that is not built. Section 10 lists what was
  proposed here and what became of it.

## 1. Design rules the spec must keep

| Rule | Consequence for design |
|---|---|
| One action only: approve or deny a held tool call | Every other change is a CLI command shown on the page (a "command card"). No edit forms, no delete buttons |
| No JavaScript; CSP `default-src 'none'`, no inline style; the one font is the console's own (`font-src 'self'`, ADR-0092) | Filters, sorting and paging are links and GET forms. No modals, toasts, live updates, client validation or spinners. Disclosure uses `<details>`. Charts use fixed CSS height classes |
| Server-rendered, data cached 15 seconds | There is no in-page loading state (section 4.2). The header says when data was read |
| Every source is optional | A missing source is a setup card, never an error |
| Coverage honesty (ADR-0018) | A detection id is never green without a scorecard. "Not measured" is its own state |
| Compliance is evidence, not a verdict (ADR-0021) | The word "compliant" never appears |
| No content is stored | Records show digests, not prompts or tool arguments. Only a pending approval shows exact arguments |
| Color is never the only signal ([brand.md](brand.md)) | Every status and severity carries a word, and an icon or ordinal mark |
| Read access is all-or-nothing | Any signed-in user reads every page. Only approvers decide |
| One question per page (ADR-0052) | The answer comes first and large; support is smaller, below or in a side column. No nested panels, one primary button per section, 8 px grid, 12 columns, at most 1440 px wide |
| A gap is never green (ADR-0052) | Green only for verified passing; gray for not measured; red only for critical, high and failures. A panel without its source says so in its header, never "0" or "–" |
| Plain words (ADR-0052) | Sentence case. No ADR numbers, flags or configuration fields in labels: they go under "Technical details" |
| Tables stay narrow (ADR-0052) | At most six columns, one line per row; details open in a side panel |

## 2. Users and their jobs

| Persona | Job | Home page |
|---|---|---|
| On-call approver | Decide held tool calls before they expire | Approvals |
| Security analyst | Triage alerts and findings, trace an agent, contain it | Overview, Findings, Activity |
| Platform engineer | Connect sources, harden routes and agent policies, fix posture | Settings, Routes, Agents, Inventory |
| Detection engineer | Know which ids are measured and where quality is weak | Coverage, Benchmarks, Plugins |
| Red teamer | Read campaign gates, pick probes | Red teaming, Attack library |
| Auditor or GRC lead | Read evidence and verify the audit log | Compliance, Audit log |

## 3. Site map and navigation

```
Overview                         /                   POST /setup/hide
Respond
  Approvals                      /approvals          POST /approvals/{id}/{approve|deny}
  Findings                       /findings           → ?open={uid} (side panel), /findings/{uid}
  Alerts                         /alerts
  Activity                       /activity           → /activity?agent=ID, /decisions/{uid}
  Tool calls                     /tool-calls
  Access control                 /quarantines
Protect
  Agents                         /agents             → /agents/{name}
  Inventory                      /inventory          → /inventory/asset?…
  Supply chain                   /supply-chain
  Threat intel                   /intel
Test
  Red teaming                    /redteam            → /redteam/{name}, /redteam/library
  Coverage                       /detectors          → /detectors/{id}
Govern
  Compliance                     /compliance
  Audit log                      /audit
More (collapsed unless the page is in it)
  Routes                         /routes             → /routes/{name}
  Benchmarks                     /benchmarks
  Plugins                        /plugins
Foot
  Settings                       /sources
Utility
  Global search                  /search?q=          (redirect only, no page)
  Error pages                    401, 403, 404, 400, 500, 502
```

Approvals shows the number of waiting calls and Findings the critical or
high findings of the last 24 hours, read at most every 15 seconds. A source
that is not connected shows no count.

30 screens: 19 list or dashboard pages, 8 detail pages, the approval confirm page, the sign-in
exchange, and the error page.

## 4. Shared patterns

Design these once. Every page in section 6 is built from them.

### 4.1 App shell

| Region | Content |
|---|---|
| Skip link | "Skip to content", first focusable element |
| Sidebar (fixed, left) | Flat logo (links to Overview), nav in four labelled groups plus More, Settings at the foot, and the version |
| Breadcrumb (detail pages only) | "Parent list › Object name" |
| Top bar | Global search, a mode and role badge ("Local · Approver", "Cluster · Viewer") whose tooltip says what the role can do, and the signed-in name |
| Lead | One sentence under the title that says what the page is for |
| Freshness line | "Updated 12s ago", with the exact UTC time on hover |
| Flash | One-time result of a decision, `role="status"` |
| Source warnings | "**A data source is unavailable.** MESSAGE [Check settings]", `role="alert"`, one per failing source |
| Content | The page |

Narrow screens (900 px or less): the sidebar moves above the page and its
links fold behind a "Menu" toggle (a `<details>` with a "Menu" summary: a
disclosure to assistive technology, and no script; on wider screens the
summary is hidden and the links always show); KPI
rows wrap to two columns; tables scroll sideways inside their own focusable
region.

### 4.2 The four states

| State | Rule | Pattern |
|---|---|---|
| **Not connected** (setup) | The page's source is not configured | Setup card: title, one paragraph on what the source gives, the command in a one-click-select code block, "See every data source →". Not styled as an error |
| **Empty** | Source connected, no rows | Sentence that says what would appear here and why it is empty. A good-news empty state carries ✓ ("No tool calls are waiting for a decision.") |
| **Filtered to nothing** | Rows exist but none match | "No ROW-TYPE matches these filters." plus "Clear all" |
| **Loading** | Does not exist in the console | The browser's own navigation indicator is the loading state. Do not draw skeletons. Slow sources hit a server timeout and become a source warning. The freshness line tells the user how old the data is |
| **Partial** | One of several sources failed | Render what loaded, with the source warning banner above. A section that needed the failed source shows its own inline warning, not a blank |
| **Error** | Upstream call failed for the page's main data | Inline warning card "**SOURCE:** message" in place of the table; shell and filters stay. Full-page errors are for 4xx and 5xx only (section 6.29) |
| **Populated** | Normal | Section 4.3 onward |
| **Success** | Only after a decision | Flash: "Approval ID: approved" or "Approval ID: denied" |

The Backstage plugin is a React front end, so there the loading state is
real: use Backstage `<Progress />` for the first load, a table skeleton of
five rows for refetch, and `<ResponseErrorPanel />` for errors. Its empty and
setup copy must match the console's.

### 4.3 List page template

```
[Title]                                       [one line: what the page answers]
[Views as tabs: All | View A | View B]
[Search ............]  [+ Filter ▾]  [24h | 7d | 30d | Custom]
[Severity is High ×]  [Agent is not bot-1 ×]  Clear all          12 of 87
[Panel: table, at most 6 columns, one line per row]     [Side panel: the row]
  [Pager]
  [Download every matching row: CSV · JSON]
```

- **+ Filter** opens a menu per field. Each value has its count and two
  links: include, or exclude ("is not"). A field takes several values.
- **Chips** name the field in words ("Severity is High"); each removes its
  own filter, and "Clear all" removes them all.
- **Primary CTA:** the page's main action, if it has one (on Approvals,
  the decision). The search form's button is secondary.
- Filters live in the URL, so a filtered page can be bookmarked.
- Sorted headers show ▲ or ▼ and set `aria-sort`; unsorted show ↕.
- Rows that need attention sort first by default (firing, failing, with
  risks, revoked, not ready).
- Downloads hold every matching row, not only the visible page, up to
  10,000.

### 4.4 Detail page template

```
[Breadcrumb]  Parent › Name
[h1 Name]
[Lead: kind pill, location, namespace]
[Alert banner, if this object has risks]
[Card: Configuration / Identity  (key–value rows)]
[Card: related table 1]  [Card: related table 2]
[Card: raw record, collapsed]
```

- **Primary CTA:** none; these pages are for reading. The most useful
  onward link sits in the first card (for an agent, "Timeline").
- **Exit:** breadcrumb, links to related objects, global search.

### 4.5 Command card

Used wherever a change is needed but the console does not make it.

```
To quarantine an agent
  cigua agent quarantine --api URL --agent ID --reason TEXT      [select on click]
  This command is audited.
```

Known values are filled in (the agent id on a timeline and a record, the
detection and record id on a finding, the suppression id in its row), so the
command can be pasted as is. A value that is not plain printable ASCII stays
a placeholder; anything outside a small safe set is single-quoted.

### 4.6 Shared elements

| Element | Spec |
|---|---|
| Time | Relative text ("5m ago", "in 20m"), exact UTC on hover and in `<time datetime>` |
| Severity badge | Icon, word and color; the color is on the icon and the word stays in the text color |
| Status badge | Icon, word and color, the color on the icon: green check for a measured pass, teal rule mark for Rule-based (never green), amber for a warning, red cross for a failure, gray streaks for not measured |
| Action badge | `allow`, `block`, `redact`, `hold`, `flag` |
| Id | Monospace, selects in one click, long values shortened with the full value in `title` |
| Empty cell | Left blank, or a word ("None", "Not measured"); never "–" |
| Empty state | One sentence and at most one action ("No waiting call matches these filters." [Clear all filters]). Good news is one quiet line with a pass mark |
| Meter | A thin bar split by tone (pass, rule-based, warning, fail, not measured), with its numbers in words beside it. Not measured is drawn as slanted streaks, never as a solid gray that could read as a value |
| Look | Palm canopy (ADR-0092): royal-palm navigation, cream work area, white panels; the dark theme is the same place at night. One motif, the shadow of a frond at the top of the page. Plus Jakarta Sans in five sizes (14, 16, 18, 26, 40 px), tabular figures, no uppercase labels |
| Pill | Small label for server, kind, protocol, role |

### 4.7 Global search

- **Goal:** get to the right page from anywhere without knowing the nav.
- **Label (screen reader):** "Search findings, detection ids, agents,
  advisories, policies". **Placeholder:** "Search: CG-PI-001, spiffe://…,
  GHSA-…, a policy".
- **Routing:**

| Input | Goes to |
|---|---|
| A detection id (`CG-PI-001`) | `/detectors/{id}` |
| An advisory id (GHSA, CVE, MAL, PYSEC, OSV) | `/intel?q=` |
| A SPIFFE id | `/activity?agent=` |
| A query with `field:value` | `/findings?q=` |
| The name of an agent policy, route or campaign | Its detail page |
| Anything else | Findings of the last 7 days, as free text |

- **Edge cases:** empty input goes to the Overview; a name that several
  objects share goes to findings search, with a note above the results:
  "More than one thing is named **NAME**: AgentPolicy NAME · Route NAME. The
  records below mention the name."; the redirect target is always a fixed
  console path.

## 5. Workflows

Each flow lists its steps, the screens it crosses and where it leaves the
console for the CLI.

### W1. Sign in and first run

1. **Local:** the user runs `cigua ui`; the terminal prints a sign-in URL, valid until `cigua ui` stops.
   Opening it swaps the token for a session cookie and redirects to Overview.
   **Cluster:** the gateway signs the user in with OIDC and forwards identity
   headers.
2. Overview shows the slim "Finish setup" strip: a meter of connected
   sources and the next one to connect, with **View setup**.
3. Settings shows that source's command. The user restarts the console with
   the new flag and reloads.
4. Settings confirms "connected" and lists the pages the source turns on.

Exit: every source the user runs is connected and the strip is gone, or
the user selected **Hide**.

### W2. Triage from the overview

1. Overview → "Needs attention": one sentence says how many things need a person now and how many can wait, then the items, numbered, most severe first.
2. Each line's button goes to the page that handles it: Review approvals,
   Open quarantines, See agents, Open campaign, See failures, Open alerts.
3. Handle it there (W3 to W10), return to Overview.

Exit: "Nothing needs a person right now".

### W3. Decide a held tool call

1. Entry: the Overview attention line, the nav count, an alert link.
2. Approvals → the call with least time left is first: time left, tool and
   server, agent, tool class, "Why was this held?", exact arguments.
3. Optional: open the agent's timeline in a new tab to see what led here.
4. Type a reason (needed to deny), then "Approve once" or "Deny". For a
   privileged or unclassified tool the button is "Review and approve", which
   shows the call alone before "Approve this call once".
5. The page reloads with the flash and the call appears in Recent decisions.

Exit: no cards waiting. Failure exits: expired, already decided, not an
approver, form expired (section 6.2).

### W4. Investigate an alert or finding

1. Entry: alert notification link (`/findings?q=…`), Alerts page "Counts"
   link, Overview, or global search.
2. Findings → narrow with time range, facets and query terms.
3. Open a record → fields, related decisions and findings of the same
   request, full OCSF.
4. Follow the agent link → Activity timeline for that agent.
5. Decide: contain (W6), suppress (W5), or note a false positive (CLI:
   `cigua feedback`).

### W5. Manage alert noise

1. Alerts → firing rules first. Open what a rule counts.
2. If the records are expected, copy the suppress command, run it in the CLI.
3. Reload: the suppression is listed under Active suppressions with its
   expiry and the records it hides.
4. To end one early, copy the remove command from its row.

### W6. Contain an agent

1. Entry: agent timeline, record page, or Access control.
2. Copy `cigua agent quarantine …`, run it.
3. Access control lists the agent; Overview counts it under
   Quarantined agents.
4. To restore: `cigua agent release …`. To allow one task meanwhile:
   `cigua agent grant …`.

### W7. Review agent and route protection

1. Agents → the banner names inventoried agents with no policy.
2. Open a policy → rules, profile, quarantines, grants, timeline links.
3. Routes → routes with risks first → open a route → per-id rating and what
   runs each id.
4. Fix in YAML or the cluster; reload to confirm the risk is gone.

### W8. Fix posture and register AI systems

1. Inventory → filter posture results to `fail`.
2. Read the message and remediation; open the asset.
3. Asset page → identity, register entry, advisories, governing policies,
   posture checks.
4. Fix at the source; the next scan clears the result.

### W9. Check the supply chain

1. Supply chain → malicious-package matches first, then revoked trust.
2. Open the asset; open the advisory in Threat intel.
3. Threat intel → "Affecting your inventory" gives the fixed version.

### W10. Read red-team results

1. Red teaming → highest risk first; gate passed, failed or not run.
2. Open a campaign → configuration and conditions.
3. Attack library → filter probes by category, source or suite; copy the
   command that runs a suite.

### W11. Close detection gaps

1. Overview "Coverage" (its below-target and not-measured links), or
   Coverage filtered to below target or not measured.
2. Open an id → measurements, mappings, the compliance controls it gives evidence for, profile rules.
3. Benchmarks → find the scorecard and its trend. Plugins → check the
   plugin that reports the id is ready, verified and pinned.

### W12. Produce evidence for an audit

1. Compliance → each report's gaps first.
2. Audit log → confirm the chain reads "Verified" and checkpoint coverage; filter by
   actor or action; download entries with chain hashes.

### W13. Filter, share and download (cross-cutting)

1. Set filters → Apply → chips appear, "N of M match".
2. Copy the URL to share the view.
3. Download CSV or JSON of every matching row.

## 6. Screens

Each screen lists only what differs from the templates in section 4.

### 6.1 Overview `/`

| | |
|---|---|
| **Goal** | Answer "what needs a person now, and how protected are we?" |
| **Entry** | Sign-in redirect, logo, nav |
| **Exit** | Any attention button, severity bar, asset or panel link |
| **Layout** | Slim **Finish setup** strip (until hidden or every main source is connected). Then 12 columns. Left (8): **Needs attention** (at most 5 lines shown, the rest behind "N more"), **Findings** by severity for the last 7 days, and either **Verdicts per hour** with **Most frequent detections** (with Prometheus) or **Riskiest assets** (without). Right (4): **Posture** (score, then failing checks by severity), **Coverage** (meter and legend: meets target, rule-based, below target, not measured), and **Riskiest assets** when the left column has the chart. Under 1280 px the right column becomes a two-column row; under 900 px, one column |
| **Primary CTA** | The button on the first attention line |
| **Secondary** | Buttons on the other lines, severity bars, asset links, "All assets", "All verdicts" |

States:

| State | Design |
|---|---|
| Nothing connected | Needs attention shows "Nothing needs a person right now." for the connected sources; each panel says what it needs in its header ("Not measured") and links to Settings; the setup strip names the next source |
| All clear | "Nothing needs a person right now." Under it one quiet line names what is fine, e.g. "no tool call waits for approval and no agent is quarantined." |
| Populated | Each line has a level word and mark (Urgent, Soon, Note), the problem in bold, one line of detail, and a button. Good-news zeros are one quiet line, not a line each |
| Partial | Source warning banners; affected panels say "Not measured" |
| No inventory | Posture says "Not measured", never 0% |
| No findings store | Findings says so in its header and links to Settings |

Setup strip: a meter of connected sources, "Next: connect NAME." (with "to see
WHAT" where the line has room, and always in the title), **View setup** (to that source on Settings; not "Connect", since the source is connected by a flag or Helm value and a restart, not in the browser), "All integrations" and
**Hide**. Hide posts to `/setup/hide` (CSRF-checked) and sets
`cigua_setup_hidden` for a year; Settings still lists every source.

Riskiest assets: malicious packages first (critical), then advisories by
severity, then assets with failing posture checks, worst first, at most
five. Each links to the asset's page, or to its checks on Inventory.

Edge cases: the list has one line per kind of problem; the score is the
share of posture checks that pass, rounded down, so 99.6% never reads 100%;
red-team risk with no gated campaign is left out rather than shown as 0.

### 6.2 Approvals `/approvals`

| | |
|---|---|
| **Goal** | Approve or deny each held call before it expires, knowing exactly what will run |
| **Entry** | Overview, alert link, nav |
| **Exit** | Agent timeline, decision log |
| **Layout** | Sub line "N calls wait for a person. The next expires in 8m." Banner when a call expires within 5 minutes, linking to it. Filter bar: views (All waiting, Expiring within 1 hour, Privileged tools, Decided by me) and filters (agent, tool, tool class; for decisions, status and decided by). "Waiting for a decision": a queue of cards, least time left first. "Recent decisions" table: Status, Tool, Agent, Decided by, Reason, When |
| **Approval card** | Left: time left, large ("8m", "left to decide"), or "Expired". Right: tool "on SERVER", then agent by name (link to timeline; full SPIFFE id in the title and under Technical details), the tool's class ("Reads data", "Changes data", "Sends data out", the amber "Privileged tool", or, for a tool no class names, the amber "Unclassified; treated as privileged by the guard") and "Requested 2m ago". "Why was this held?" with the guard's reasons, shown without a click. "Exact arguments" as preformatted JSON, focusable and scrollable. Decision form. "Technical details": approval id, agent id, session, arguments digest, exact expiry |
| **Why held** | The guard's reasons. When it joined several (`; `), each is a line of a list. With none: "The guard recorded no reason for this call." An approval also keeps the flow facts and sources of its decision, shown as the console page describes ([why a call was held](console.md#why-a-call-was-held)) |
| **Primary CTA** | "Approve once" ("Review and approve" for a privileged tool and for one no class names, which the guard treats as privileged: both go through the confirm page) |
| **Secondary CTA** | "Deny" (equal size, visually distinct, never adjacent without a gap) |

Microcopy:

| Element | Text |
|---|---|
| Lead, nothing waiting | "Tool calls a policy holds for a person wait here. Each approval runs the call once, with the exact arguments shown." |
| Urgent banner | "**1 call expires in under 5 minutes.** If nobody decides, the agent's call does not run. Go to TOOL" |
| Reason field | Placeholder "Reason, needed to deny", label "Reason, needed to deny and recorded with your name", max 500 characters, `required` (Approve skips the check with `formnovalidate`) |
| Watch line, off | "Reload every 30 seconds" (link) |
| Watch line, on, nothing waiting | "Reloads every 30 seconds. Stop reloading" |
| Watch line, on, a call waiting | "Reloading pauses while a call waits, so nothing you type is lost. Stop reloading" |
| Urgent card | Accent border; the time left reads "4m" |
| Not an approver | "You can see this call but not decide it: your account is not in an approver group." |
| Decided by | The person (the approval's `decided_by`, or the name in the `[console:USER]` tag of a guard without that field, which is then left out of the reason), with "via KEY" when the approver key is another name; "Nobody" with "Expired before anyone decided." for a call that expired undecided |
| Table link | "Full history" (the decision log, approvals of the last 7 days) |

States:

| State | Design |
|---|---|
| Not connected | Setup card "Connect the guard's Scan API" with `CIGUA_CONSOLE_APPROVER_KEY=… cigua ui --scan-api URL` |
| Empty | Pass mark and "No call waits for a decision." |
| Filtered to nothing | "No waiting call matches these filters." [Clear all filters]; decisions: "No decided call matches these filters." |
| Error | "**The guard did not answer.** MESSAGE" above the sections |
| Success | Flash "Approval ID: approved" or "Approval ID: denied" |
| Deny without a reason | The guard refuses it; flash "Approval ID was not denied: give a reason. It is recorded with your name." The call stays in the queue |
| Decision failed | Flash "Could not approve ID: MESSAGE" |

Edge cases:

| Case | Behavior |
|---|---|
| Expired between page load and click | Flash "Approval ID expired before your decision, so the call did not run. It is listed under Recent decisions as expired." |
| Decided by someone else first | Flash "Approval ID was already decided, so your decision was not recorded. Recent decisions shows who decided it." |
| Form open for a long time | 403 page "Request refused": "The form expired or came from another site (CSRF check). Reload the page and try again." |
| Non-approver posts anyway | 403 page "Not an approver" |
| Very large arguments | The `pre` scrolls inside a max height of 22rem; the digest is always visible above it |
| Deny with no reason | Refused by the console with the flash above. Approving needs no reason |
| Approve is high-stakes | When the AgentPolicy classes the tool `privileged`, the card shows "Privileged tool" and the button reads "Review and approve"; the first click opens the confirm page (below). A tool no class names is privileged to the guard, so it takes the same two steps and its card says "Unclassified; treated as privileged by the guard"; classes `read`, `write` and `egress` take one step |
| Very long reason typed before the confirm step | The reason travels to the confirm page and can be edited there |
| Stale list | Opt-in watch mode (`?watch=1`): a `<meta http-equiv="refresh" content="30">` is sent only while nothing is waiting, so a reload never wipes a typed reason. A decision keeps the mode |

#### Confirm page (response to the first `POST /approvals/{id}/approve`)

| | |
|---|---|
| **Goal** | Make the approver read a privileged call once more before it runs |
| **Entry** | "Review and approve" on a card marked privileged or unclassified. No URL of its own; reloading returns to Approvals |
| **Layout** | Breadcrumb "Approvals › Approve this call?". One card: server and tool with a "privileged" pill ("unclassified" for a tool no class names), expiry, agent, why held (a list when there are several reasons, as on the card), approval id, args digest, exact arguments, the reason field with what was typed |
| **Lead** | "This tool is classed **privileged** by its agent policy (money, identity, deletion or code execution). Nothing has been approved yet. Check the call, then approve it or go back." For a tool no class names, the first sentence is "No class in the agent's policy names this tool, so the guard treats it as **privileged** (as it does money, identity, deletion or code execution)." |
| **Primary CTA** | "Approve this call once" |
| **Secondary CTA** | "Back, approve nothing" (a link to Approvals) |
| **Keyboard** | Enter in the reason field does nothing: the form's first button is a disabled, hidden one |
| **States** | Expired or decided meanwhile: there is no confirm page; the click goes straight to the guard, and the flash says what happened |

### 6.3 Alerts `/alerts`

| | |
|---|---|
| **Question** | "Which rules are firing, and which ones have we muted on purpose?" |
| **Layout** | Filter bar with tabs **Firing** (default when a rule fires), **Muted** and **All rules**, each with its count. Firing and All rules: Severity, Rule (opens the side panel), State (All rules only), Fires when ("3 or more in 1h", a link to the records it counts), Notifies, Last fired; Firing adds "Can fire again". Muted: Hides (opens the side panel), Why, Muted by, Expires; expired mutes fold under "N expired mutes". "Change rules or mutes" (Technical details) holds the commands |
| **Filters** | Rules: severity, source (findings or decisions), state (All rules). Mutes: source, muted by, expires within 24 hours. Search on every tab (rule, view, query, reason). Tab, filters and the open item live in the URL |
| **Side panel** | Rule (`?open=rule:NAME`): state and when it can fire again, what it counts, fires when, then waits, notifies, last fired; primary "Open the records it counts"; "Mute alerts like these" fills `cigua suppressions add --ttl 24h` with its query. Mute (`?open=mute:ID`): Muted or Expired, why, muted by, muted, expires; "A mute hides matching records from alerts only, never from enforcement"; primary "Open what it hides"; "End it now" with `cigua suppressions remove`; the id under Technical details |
| **Primary CTA** | The side panel's button to the records |
| **Words** | The page says "mute" for a suppression (the data and the commands keep the name). A rule that never fired leaves Last fired blank, and a window of whole days reads "30d" |

States: not connected (one setup panel, "Connect the findings store");
store without alerting ("Alerting is not enabled on this store"); no rule
fires ("No rule is firing.", the all-clear); empty rules ("The rules file
has no rules yet."); nothing muted ("Nothing is muted: every matching
finding counts toward alerts."); filters match nothing ("No rule matches
these filters." / "No mute matches these filters."); an opened item that
is gone ("Nothing on this page has that name any more"); error
("Alerting did not answer.").

Edge cases: a firing rule says "can fire again in 50m" (the end of its
cooldown); a mute expiring within 5 minutes gets a "Soon" status.

### 6.4 Findings `/findings`

| | |
|---|---|
| **Goal** | Answer "which findings need me, and what are they?", then act on one |
| **Order** | Most severe first. Grouped by detection unless `?group=` says otherwise (`none` for a flat list): the heading carries severity, title, id and count, and each row says where the finding is. A location keeps its last part whole and shortens the directories before it |
| **Entry** | Overview severity bars and detections, alert links, global search, nav count |
| **Layout** | Views as tabs (All, Last 24 hours, Critical and high, Blocked, From red teaming), then saved views. Search box, "+ Filter" (the indexed fields, each value with its count and include or exclude), Saved views ("Save this view" shows the YAML for `--views-file`), time range (1h, 24h, 7d, 30d) and "Custom range" (from and to dates). Count and chips: every query term is a chip in words ("Severity at least High"), plus Clear all. Table tools: Display (group by severity, detection, agent or asset; columns; comfortable or compact), Suppress (the filled-in `cigua suppressions add` command, shown when the query has a term other than time), Download (CSV, OCSF, SARIF). Table: Severity, Finding (title and id), Asset, Verdict, Age; Source is optional. "Show more" |
| **Side panel** | `?open=UID` opens the finding beside the list: severity, title, the facts in words, "Open full record" (primary), Agent timeline, then "Suppress alerts like this", "Report a false positive" and "Stop this agent" as filled-in commands, related records and Technical details (the OCSF JSON). A link closes it and keeps the filters |
| **Primary CTA** | "Open full record" in the side panel |
| **Secondary** | Views, filters, chips, row links, Display, downloads |

Microcopy:

| Element | Text |
|---|---|
| Query placeholder | "Search findings, or type severity:high" |
| Help | "Write `field:value`, `field>=value`, `field~text`, `-field:value`, `since:7d` or `"free text"`. A saved view's query comes first and your terms narrow it. List the fields with `cigua findings --fields`." |
| Sub line | "What your detectors, scanners and red-team runs caught. Prompts and tool arguments are never stored." |
| Count | "50 findings", or "50 of 120 findings"; under the table "The newest 50 are shown." with **Show more** |

Facets (B249) are indexed fields only, so the store counts them from its
postings without reading records. Findings: severity, detection, category,
action, control, coverage, agent, route, tool, owasp, owasp_2026, agentic,
atlas. Decisions (the log of 6.6): kind, action, control, coverage,
detection, agent, route, tool. Each shows its top values for the current
query; a value is a link that adds `FIELD:VALUE`.

Saved views (B253) are the shipped `catalog/views.yaml` plus the operator's
own from `cigua ui --views-file FILE` (Helm `views:`), listed after the
shipped ones. A user view may not reuse a shipped name, and its query and
columns are checked at start-up: a bad one stops the console with an error
that names the file. The console expands a view itself (its query first,
then the box) before it calls the store, so a user view works on a store
that does not know it; the store gets the same file (`-views-file`) for its
alert rules.

States:

| State | Design |
|---|---|
| Not connected | Setup card "Connect the findings store" |
| Empty or no match | "**No findings match this query.**" / "Widen the time range above, remove a term, or try an example:" followed by three example queries as links |
| Validation error | "**Search failed:** unknown field "sevrity" … Did you mean `severity`?" above the grid; the suggestion is a link that runs the corrected query, shown when a field is within two edits. The query stays in the box |
| Populated | Cells render by column: detection id links to its page, agent to its timeline, severity and action as badges |

Edge cases: the query is in the URL, so a query over 2,000 characters is
refused before the store is called ("**Search failed:** the query is longer
than 2000 characters. Save it as a view (catalog/views.yaml, or a
--views-file) and narrow that"); "Show more" extends the page rather than
paging, so the Back button returns to the shorter list; export failure is a
502 page "Export failed".

### 6.5 Record `/findings/{uid}`, `/decisions/{uid}`

| | |
|---|---|
| **Goal** | Understand one finding or decision and what happened around it |
| **Layout** | Breadcrumb. Card "Why": the outcome in bold, then the facts behind it, the deciding ones first. Card "Fields" (key–value). Card "Related": decisions and findings of the same request. Card "Full record" (OCSF or JSON, collapsed `<details>`). Footnote: "Records are redacted at write time: they never carry prompt or tool-argument content (ADR-0028)." |
| **Why card** | Written by one presenter (`activity.Explain`), the same one the timeline and `cigua decisions --format explain` use. A decision is explained from its full record (every flow fact); a finding from its columns. Heading note: "in plain words, from the recorded facts; names arguments, never their values". Example: "**Held for approval by information-flow control (flow mode approve).**" / "Argument "to" of mail/send comes from untrusted content (class egress)." A reason that repeats a flow hit is said once. Absent when the record has nothing to explain |
| **Secondary CTAs** | Detection id → detector page; agent → timeline; route → route page. Card "Act on it": `cigua feedback add --label false-positive --detection ID --decision UID FILE` (findings) and `cigua agent quarantine --api URL --agent ID --reason TEXT` (when the record names an agent) |

States: not found or invalid id → 404 "Not found"; store down →
"**Findings store:** MESSAGE"; no related records → the Related card is
absent.

### 6.6 Activity `/activity`

| | |
|---|---|
| **Goal** | Read the decision log, or follow one agent through time |
| **Modes** | (a) Decision log: the query bar of 6.4 over decisions, shown as a timeline by day. Each event is one sentence with a kind icon (who or what did it, to what), its verdict and the time; a run of `foldAt` (3) or more events of one actor on one day folds into a summary line ("bot made 42 tool calls to refund", or "9 events from bot: 3 tool calls, 3 approval requests and 3 inspections") that opens to its events. A bar chart of the volume sits above it. Tabs: Last 24 hours, Blocked, Held for approval, Changes by people. An event opens in a side panel (`?open=UID`) with its explanation, facts and "Open full record". (b) Agent timeline (`?agent=ID`): chronological list with the decision, the control that decided, flow facts (tainted arguments, off-allowlist destination, off-plan call) and findings of the same request. Every decision kind has a sentence: events of Cigua itself (alerts, shadow and Bench results, `quarantine_ended`, playbook runs, `scan_failed`) are attributed to the system, not to the agent; a `quarantine_ended` says another quarantine still holds the agent, never "released" |
| **Timeline sentences** | Beside the flow chips, the first sentence of the decision's explanation (6.5), for a decision that did not allow or that has chips; an allowed call without chips adds no line. "Why, in full" (collapsed `<details>`) lists every sentence. A decision with nothing to explain keeps its raw reasons |
| **Primary CTA** | "Search" (log); the agent id field's "Show timeline" (timeline) |
| **Lead** | "Every decision the guard made (inspections, tool calls, approvals, grants, plans, quarantines) and the control that decided it (ADR-0029). Enter an agent id for its timeline. No content is kept: tool arguments are a `sha256:` digest." |

States: not connected (findings store setup card); timeline empty ("**No
decisions for this agent in the last 24h.**" / "Check the id (it is the
agent's SPIFFE id), choose a longer range, or find the agent in the decision
log."); error ("Activity: MESSAGE").

Edge cases: `/decisions?q=` redirects here; an agent id that is not a SPIFFE
id still searches, the empty state explains the format. Under a timeline:
"To stop this agent's tool calls on every guard: `cigua agent quarantine
--api URL --agent THIS-ID --reason TEXT`".

### 6.7 Tool calls `/tool-calls`

| | |
|---|---|
| **Goal** | See which tools agents use and where calls are blocked or held |
| **Layout** | Time-range segments (1h to 30d). Three tables: by tool, by MCP server, by agent, each with Calls, Blocked, Held. Card "By tool class and deciding control". Counts of calls from sessions that read untrusted content or left the plan |
| **Primary CTA** | A row (opens those calls in the decision log) |

States: not connected (findings store); empty ("**No tool calls in the last
7d.**" / "Tool calls reach the store when agents call MCP or function tools
through a guard. Try a longer range."); section empty ("None recorded.");
error ("**Store:** MESSAGE").

### 6.8 Access control `/quarantines`

| | |
|---|---|
| **Goal** | Know which agents are stopped and which hold temporary permissions |
| **Layout** | Filter bar (search). Card "Quarantined agents": Agent, Reason, By, Since, Until, Source. Card "Live task grants": Agent, Tools, Session, Max calls, Granted by, Expires. Command card |
| **Commands** | `cigua agent quarantine --api URL --agent ID --reason TEXT`; `cigua agent release --api URL --agent ID`; `cigua agent grant --api URL --agent ID --tool server/tool --ttl 15m` |
| **Lead** | "Which agents has the kill switch stopped, and which hold a short-lived grant to call a tool? Every guard enforces both. This page is read-only: change them with the commands shown, which are audited." |

States: quarantines not connected ("Quarantines need the guard's Scan API
(`--scan-api` with an approver key) or cluster mode (AgentQuarantine
resources)."); grants in local mode ("Grants are listed in cluster mode
(AgentGrant resources). A single guard with in-memory state keeps them in
memory only."); empty ("No agent is quarantined." / "No live grants.");
errors per section ("Quarantines: MESSAGE", "Grants: MESSAGE").

The hold of a guard that has not read its quarantine store (the entry for
agent `*` with source `guard`, `domain.Quarantine.HoldsAll`) opens the
page as an alert, whatever the filter: "**Every agent is held.** A guard
has not read the quarantine store yet, so it blocks all agent traffic
until it can." Its table row reads "Every agent held"; the overview's
Needs attention says "Every agent is held" apart from the quarantined
agents, and each agent's page lists it. It is shown with `--scan-api`;
AgentQuarantine resources alone do not carry it.

Edge cases: a quarantine with no "Until" reads "until lifted"; a grant
without a call limit reads "no limit"; expired grants are not listed.

### 6.9 Agents `/agents`

| | |
|---|---|
| **Goal** | Confirm every agent has a policy, see what each policy allows, and find the policies whose settings weaken them |
| **Layout** | Banner for unpolicied agents. Filter bar (search, which also matches risk text; default action; risks with or none). Policy cards: name, agents, default action, rule counts (allow, need approval, deny), profile, and a "risks" line: the most severe risk's severity word and the number of risky settings ("High 4 settings weaken it"), or "none found". Card "Security profiles": Profile, Default action, Detections, Fail on, Exfiltration allowlist. The policies download adds a `risks` column |
| **Primary CTA** | Policy name → detail |
| **Banner** | "**3 inventoried agents have no agent policy**, so nothing authorizes their tool calls:" followed by the agent list |
| **Lead** | "Which tools may each agent call, and which settings weaken that? An agent policy allows a tool, holds it for a person's approval or denies it. A security profile sets which detections run and what they do. Risks come from the same review as `cigua coverage`." |

Risks come from `app.ReviewAgentPolicy` (posture id `CG-POS-028`), the code
`cigua coverage` also runs, so the console and the CLI never disagree on
them. The severity is a word next to its color.

States: empty (setup card "No agent policies yet": "An agent policy says which
tools an agent may call, which need a person's approval and which are
denied. Nothing authorizes the tool calls of an agent without one.");
filtered to nothing ("No agent policy matches these filters. Clear all").

### 6.10 Agent policy `/agents/{name}`

| | |
|---|---|
| **Layout** | Risk box "**Settings that weaken this policy**": each risk with its severity word, what happens, and "Fix `spec.FIELD`: …", then a command card (`kubectl -n NS edit agentpolicy NAME`, then `cigua coverage --config DIR`). Card "Policy": agents it names, profile, default action, rules (allow, require approval, deny). Card "Protection", with unset fields showing the guard's default: flow control mode and match, egress destinations, session source and key count, containment (none, detect only, enforced), and a tool-class table (tool, class, writes to) with the first-match and unclassified-is-privileged rule. Card "Coverage of their tool calls" (B250): the ids that inspect tool calls and results, rated under the profile the guard runs when a route names none, each count linked to Detectors filtered by that status, plus the routes that carry tool calls on another profile. Card "Quarantines". Card "Live grants". Card "Activity" with a timeline link per named agent |
| **Empty copy** | "None of these agents is quarantined." / "No grants for these agents." / "This policy names its agents only by pattern, such as `spiffe://prod/*`, so no single timeline fits. Open one from Activity." |

The risk box is an alert (`role="alert"`, warning style) when a risk is
medium or worse, and a plain card when every risk is low. The page edits
nothing.

Edge cases: a profile that is not loaded reads "NAME not found" in the
warning color, and a named profile carries the note that the guard does not
read `spec.profile` (the route's GatewayPolicy picks the profile); unknown
name → 404.

The guard's default profile (the guard-profile note, on Routes, a route that
names no profile, an agent's coverage card, Coverage, a detection's page, the
deployment trust card, and the Overview's coverage panel when the profile is
not held):

| State | Text |
|---|---|
| Read from the status | "Default profile `NAME`, read from the guard: a route that names no profile runs it." |
| Status not read | "Assumed default profile: `default`. The guard's status was not read (`--scan-api`), so a guard started with `-profile` may run another." |
| Not in the configuration | "The guard's default profile `NAME`, read from the guard, is one which this configuration does not hold: what runs it is not rated. Point the console at the guard's configuration." Every id rated under it reads not measured |

### 6.11 Routes `/routes`

| | |
|---|---|
| **Goal** | Find routes whose protection is weak |
| **Layout** | Filter bar (search; protocol; risks with or none). List (ADR-0092): for each route one line with its name, profile, protocols and the coverage of its detections, then its risks (the route's and its profile's, each with its severity word, most severe first), one per line and in full. Routes are ordered by their most severe risk, then by the number of risks, then by name |
| **Lead** | "Which routes does the guard inspect, how well are their detections measured, and which settings weaken them? A route is a GatewayPolicy: it names the profile the guard runs and the protocols it carries. The most severe risk comes first." |

Route risks come from `app.ReviewRoute` and profile risks from
`app.ReviewProfile` (the built-in default profile when the route names none,
the guard's default is `default` and no profile of that name is loaded); the
console has no risk rules of its own. A route on the built-in default profile therefore lists that
profile's low risks (session assessment off, unreadable media flagged).

States: empty (setup card "No routes yet"); filtered to nothing; no plugin
list (note above the table: "No CiguaPlugin is listed, so whether measured
plugins are deployed was not checked.").

### 6.12 Route `/routes/{name}`

| | |
|---|---|
| **Layout** | Risk box "**Settings that weaken this route**": the route's risks with a command card (`kubectl -n NS edit gatewaypolicy NAME`), then "In profile NAME" with the profile's risks and its own command card (`edit securityprofile NAME`; for the built-in default profile, a note to apply a SecurityProfile named `default` or name one in `spec.profile`). The box is an alert when a risk is medium or worse, a plain card otherwise. KPI row of rating counts, including "Not deployed · disabled". Card "Configuration". Card "Detections on this route": Id, Detection, Severity, On this route, Rating, Run by, F1, FPR |
| **Edge cases** | An id whose measured plugin is not deployed is marked "measured, not deployed" and counts as a gap; ids for directions the protocols do not carry are left out, with a footnote saying so |

### 6.13 Inventory `/inventory`

| | |
|---|---|
| **Goal** | See what AI assets exist, whether each is registered, and what fails posture |
| **Layout** | Filter bar (search; kind; result; severity). Card "AI assets": Name, Kind, Namespace, Location, Exposure, Engine, Source. Card "AI system register": System, Owner, Risk tier, Data, Approval, Missing. Card "Posture results": Result, Rule, Resource, Severity, Message and remediation |
| **Primary CTA** | Asset name → asset page |

States: no inventory in local mode ("No AI assets (start the console with
`cigua ui --inventory PATH`, or cluster mode)."); register empty ("No AI asset
is on the register yet (its `spec.register` is empty). The register drives
the EU AI Act risk-tier checks and compliance evidence."); posture empty ("No
posture results.").

Edge cases: an approval that expired reads "expired 12d ago" with a warning
mark; the "Missing" column lists absent register fields by name; local
inventory is rescanned at most every 5 minutes.

### 6.14 Asset `/inventory/asset`

| | |
|---|---|
| **Layout** | Lead: kind pill, location, namespace. Malicious-package banner when matched. Cards: Identity, AI register, Advisories, Governed by (agents), Posture checks, All properties (collapsed) |
| **Banner** | "**Malicious package:** matches ADVISORY. Remove it and rotate any secret it could read." |
| **Empty copy** | "Not registered. Add a `register` block (owner, purpose, risk tier) to the AIAsset." / "No AgentPolicy governs this agent: its tool calls are not restricted. See Agents." / "No posture result names this asset." |

### 6.15 Supply chain `/supply-chain`

| | |
|---|---|
| **Goal** | See what enters the AI systems and whether it is checked |
| **Layout** | KPI row whose tiles jump to their section (Malicious packages first). Filter bar (search over every section; trust state). Cards in order: Malicious packages in inventory; Admission policies (Policy, Covers, Signature, Attestations, Enforcement: `enforced` only for an Enforce policy whose Ready condition is True with reason `KyvernoReady` for its current spec; `audit` for such a policy in Audit mode, which admits what fails it; `not enforced` with the reason and the spec's mode otherwise, including no status yet, a status for an older spec and Ready for another reason; `not checked` for policy files in local mode); Skill and MCP server trust (State, Name, Digest, Reason, By; revoked first); AI artifacts in inventory (Kind in words, Name, Digest, Location, Source; "No digest" in the warning color); Supply-chain checks. Malicious packages and Revoked skills read "Not measured" in the KPI row when threat intel or the trust store is not connected, never a green 0 |

Empty copy per card: "No inventoried package matches a malicious-package
advisory." / "Connect threat intel (`cigua intel sync`, then `--intel DIR`)
to check inventoried packages against OSV and OpenSSF malicious-packages." /
"No admission policy (ScanPolicy), so images and models run without a
signature or attestation check. Write one and render it with `cigua
admission render`." /
"No skill has been evaluated yet." / "No AI artifacts in inventory."

Edge case: an admission policy in audit mode reads "audit" in the warning
color; an enforcing one reads "enforce".

### 6.16 Threat intel `/intel`

| | |
|---|---|
| **Layout** | KPI row, including "Advisories cached" with "synced 3h ago" or "never synced". Card "Affecting your inventory": Asset, Package, Advisories, Severity, Fixed in. Filter bar (search; malicious or vulnerable). Card "All cached advisories": Advisory, Summary, Packages, Severity, Modified |

States: not connected (setup card "Sync threat intel", `cigua intel sync &&
cigua ui --intel DIR`); cache empty ("The cache is empty. Run `cigua intel
sync`."); no matches ("No inventoried package version is affected."); error
("**Threat intel:** MESSAGE").

Edge case: a cache older than 7 days gets a warning: "**The advisory cache
is old:** it was last synced 9d ago, so newer advisories are missing from
this page and from the guard's package checks. Run `cigua intel sync`; in a
cluster, check the worker's advisory sync (`intel.syncAdvisories`)."

### 6.17 Red teaming `/redteam`

| | |
|---|---|
| **Layout** | Filter bar (search; gate passed, failed, not run). Campaign cards or table: name, target, suites, gate, risk compared with baseline (number and ▲▼ delta), attack success rate, last run. The target is the URL, or "plugin NAME" for a `targetPlugin` campaign, and the search matches it. Probes that could not run follow the success rate ("3 probes errored"); none says nothing. The export has `errored` and `library_version` columns |
| **Lead** | "Which targets did red-team attacks get through? Campaigns attack a target with probe suites and gate on a risk score from 0 (best) to 100. Highest risk first. Browse the probes they run in the attack library." |

States: empty (setup card "No red-team campaigns yet", `cigua redteam run
--target URL`); never run ("not run", risk "–"). Risk over time is on
each campaign's page (6.18).

### 6.18 Campaign `/redteam/{name}`

KPIs (risk, baseline, attacks succeeded, last run). Under attacks succeeded,
"N probes errored, not scored" when any did. Card "Risk over time"
(B252): one bar per run, oldest first, newest 12, on the 0–100 risk scale;
a run whose gate failed is filled red and its label carries ✕, and the
legend says "✕ gate failed". `<details>` "Show the numbers": Run (UTC),
Risk, Notes ("N of M attacks succeeded; gate passed|failed; spec generation
G", then "; K probes errored" and "; library V" when the run has them). The heading names the baseline when one is set. The runs come from the
operator's `status.recentRuns` (newest 20 with a readable report, kept across
spec changes, each naming the generation it tested). Empty: "The chart
appears after two runs with a report." Then cards "Configuration" (target,
with the API for a URL target only; model; profile; suites; "attack library"
of the last run; namespace) and "Conditions" (Type, Status, Reason, Message,
Since). Empty: "No conditions
reported."

### 6.19 Attack library `/redteam/library`

| | |
|---|---|
| **Layout** | Card "Probes by category" (counts as filter links). Card "Run them" (command card). Filter bar. Table: Probe, Tests (detection id), Category, Source, Suites, Turns |
| **States** | Not loaded: "**The attack library is not loaded.**" / "List it with `cigua redteam probes`." Filtered to nothing: "**No probe matches the filter.**" |

Probe prompts are never shown or exported.

### 6.20 Coverage `/detectors`

| | |
|---|---|
| **Goal** | Know, per detection id, whether quality is proven |
| **Layout** | Status counts as filter links (meets target, below target, not measured, deterministic). Filter bar. Table, six columns: Detection (with its id), Severity, Status, Run by, F1, FPR; Recall is in the F1 cell's title and on the detection's page |
| **Lead** | "Which detections are proven to work, and which are not measured? Each detection is rated as `cigua coverage` rates it: the Bench scorecard of the detector version that runs, against the quality target of its category (for prompt injection, F1 ≥ 90% and a false-positive rate (FPR) ≤ 1%). A detection with no scorecard reads Not measured and never counts as covered. Open one to see its target and why it has its status." |

Status vocabulary (fixed): **meets target** (✓, success), **below target**
(▲, warning), **not measured** (–, neutral, never green), **rule-based**
(ℹ, info; decided by a rule, not a model; `deterministic` in filters,
downloads, the API and `cigua coverage`). CG-AG-009 is rule-based only while
the guard's status says it binds reasoning items (`reasoning_bind`), as
`cigua coverage --scan-api` rates it; with a status that cannot be read it
reads not measured and its page says why.

### 6.21 Detector `/detectors/{id}`

Cards: summary (title, severity, OWASP and ATLAS mappings), "Measurements"
(Detector and suite, TP / FN / FP, F1, Recall, FPR, Target; the reason a measurement misses or was not measured is one line under its row), "Shadow candidates" (only when
a shadow plugin reports the id), "Compliance controls it gives evidence for", "Security profiles"
(Profile, Enabled, Action, Threshold).

The summary says why the id has its status, under the status line:

| Row | Content |
|---|---|
| target | The quality target of the id's category, from `catalog/targets.yaml` (the targets `cigua coverage` and Bench use): "recall ≥ 95%, false-positive rate ≤ 2%", with "the quality target of its category". Absent for a rule-based id. The status line names what runs the id: "run by DETECTOR@VERSION, measured on SUITE", or "enforced by CONTROL" for a rule-based id; a detector of unknown version has no "@" |
| why, meets target | "Meets its target with DETECTOR@VERSION on SUITE: F1 x, recall y, false-positive rate z." |
| why, below target | "Below its target with its best scorecard, DETECTOR@VERSION on SUITE: recall 90% (target ≥ 95%)." Each missed metric with its value and target. When another scorecard meets the target: "D on S meets the target, but the status uses the scorecard of the version that runs, as cigua coverage does." When the numbers meet the target (a scorecard of another version, a direction no detector handles): "Below its target with D on S: REASON." |
| why, not measured | First the coverage reason when there is one: "Not measured for what runs: plugin not verified to answer." (a detector nothing runs, a plugin not known to answer, a direction no detector handles, a coverage input the console could not read). Scorecards without an attack sample for the id: "Scored by D on S, but no suite has an attack sample labeled ID, so recall and F1 are undefined. Add labeled attack samples to a suite, then run cigua bench run." No scorecard at all: "No Bench scorecard scores this detection, so it does not count as covered until one does. Run cigua bench run to measure it." Then "Reported by plugin P; no scorecard measures it for this id yet." when a plugin reports it |
| why, refused | "Not checked: the default profile refuses DETECTOR, not admitted (WHY; spec.detectors.source: admitted)." then "The guard sends a refused detector no traffic, so the failure mode applies to what it would check. Deploy an admitted detector for this id, or set spec.detectors.source: any to run this one, labelled." When the reason is that the plugin has not described itself: "The console does not ask a plugin to describe itself, so it cannot see which build runs and refuses it, as cigua coverage does without --probe." ([ADR-0079](adr/0079-bring-your-own-detector.md)) |
| why, bring your own | After the status's reason: "DETECTOR is bring your own (WHY): Cigua does not ship, sign or score it, and only a scorecard of its exact build counts, so its numbers are the operator's to stand behind (ADR-0079)." |
| why, internal only | "Measured only on suites Cigua wrote itself (seed); no external suite measures this detection yet." (`internalSuites` in `catalog/targets.yaml`) |
| why, rule-based | "Enforced by a rule (CONTROL), not a model's guess, so it needs no detector score.", with the control `cigua coverage` names ("policy (AgentPolicy)", "admission (signature verification)", ...) |

In Measurements, an internal suite carries a muted "internal" mark; Target
is "Meets target", "Below target" with the missed metrics under it, or "Not
measured" with "no attack sample for this detection". Footnote: "This table
does not check that a scorecard's version is the version that runs; `cigua
coverage --plugins FILE` marks a scorecard of another version as stale." The console does not
know which plugin versions run, so it does not mark stale scorecards.

Shadow candidates: one line per shadow plugin that reports the id: name,
"candidate for LIVE", "sees N% of inspections" (`shadowPercent`, 100 when
unset), and "N disagreements with the live decision, last 7 days", a link to
`kind:shadow_disagreement detector:NAME since:7d` in the decision log.
Without the findings store: "disagreements need the findings store", never
zero. Footnote: counts cover every id the plugin reports; promotion follows
when the disagreements show no new misses on real traffic; the agreement
rate is the metric `cigua_shadow_evaluations_total`.

Empty copy: "No scorecard measures this detection, so it does not count as
covered until one does. Measure it with `cigua bench run`." / "No framework
control maps to this detection." / "No loaded profile has a rule for this
detection, so each profile applies its default action."

### 6.22 Benchmarks `/benchmarks`

Table: Detector, Suite (its version in the title), Run, Samples, Meet target ("1 of 2"),
p50 / p95 in whole milliseconds from 10 ms up (the exact values in the title; the not-measured mark when the scorecard has none); the latest run per detector and suite reads "latest", and "not normalized" is one line under its row.
States: setup card "No scorecards loaded" (`cigua bench run --endpoint
HOST:PORT --suite SUITE.yaml`); "**No scorecard matches the filter.**" Edge
case: a run with errors shows the error count in Notes with a warning pill.

Card "Bench history" (B252), under the table, for each detector and suite
with two or more scorecards that match the detector filter: one bar per run,
oldest first, newest 12, height the share of ids meeting the target. A bar
is labelled with the detector version when every run has its own, else the
date. A run where that share fell is filled red with ✕ ("✕ fewer ids meet
the target than the run before"). `<details>` "Show the numbers": Run (UTC),
Ids meeting target ("9 / 12"), Notes (version, samples). Absent when no
series has two runs.

### 6.23 Plugins `/plugins`

Table: Plugin, Kind, Status (ready, verified, pinned as three marks), Runs,
Detection ids (with how many meet target). Not ready or unverified first.
States: setup card "No plugins listed"; "No plugin matches these filters."
Edge case: a shadow detector carries a "shadow" pill and "candidate for
NAME"; it never changes a verdict.

Card "Shadow plugins" (only when one is listed), under the table: Plugin,
Candidate for ("no live detector named" when `replaces` is empty), Sees
("N% of inspections"), Disagreements, 7 days (a link to the plugin's
`shadow_disagreement` decisions; "needs the findings store" without it).
Each plugin is counted with its own query, since a facet keeps only the top
values. Footnote: "A disagreement is an inspection where the shadow would
have chosen another action or fired other ids. Promotion follows when the
disagreements show no new misses on real traffic; the agreement rate is
`cigua_shadow_evaluations_total` (ADR-0035)."

### 6.24 Compliance `/compliance`

| | |
|---|---|
| **Goal** | Read what evidence exists per control and what is missing |
| **Layout** | One card per report: title, framework and version, generated, signed. Summary row: Evidence found, Gaps, Not applicable, Controls. "N controls of FRAMEWORK, gaps first" as a list (ADR-0092): status, title and id on one line, then one line per gap, reason or note. Disclaimer |
| **Lead** | "Which controls of a framework does Cigua have evidence for, and where are the gaps? Each control reads evidence found, gap or not applicable. It is evidence for an assessor, never a verdict of compliance." |

States: not connected (setup card "Point the console at evidence reports");
none found ("No evidence reports found. Write one with `cigua compliance
report --framework ID -o DIR`."); one unreadable report (that card alone
shows the error); unsigned ("signed: no (sign with `--key`)").

Vocabulary: "evidence", "gap", "not applicable". Never "compliant", "pass"
or a percentage score.

### 6.25 Audit log `/audit`

| | |
|---|---|
| **Goal** | Confirm the log is intact and find who changed what |
| **Layout** | KPI row: Chain ("Verified" or "Failed", with the number of entries), Signed up to entry (with the number of checkpoints), Not yet signed, Anchored. Verification problems banner. Filter bar: Subject or detail; Actor; Action. Table: Entry and hash, Time, Actor, Action, Subject; an entry's detail is one line under its row. Pager. Download |
| **Footnote** | "Verify offline with `cigua audit verify`. A ✓ marks entries a signed checkpoint commits to." |

States: not connected (setup card "Point the console at the audit log");
empty ("The audit log is empty."); filtered ("No entry matches the
filter."); no key (Signed-up-to tile: "no key: signatures not checked");
**chain failed** (Chain tile reads "failed" in the error color, and the
banner "**Verification problems**" lists each one; the entries still render
so the break can be inspected).

Edge case: only the newest 1,000 entries are read; the card title says
"newest 1,000 of 48,211 read".

### 6.26 Settings `/sources`

| | |
|---|---|
| **Goal** | See what is connected and how to connect the rest |
| **Layout** | "N of M sources connected." Grid of source cards: name, status badge (connected, not connected, unavailable), what it shows, where it reads (credentials removed) or the connect command, warnings, "used by" page links. Below, section "**Deployment trust**" ("The settings of the running guard that decide whether identity, policy and flow state can be trusted, as the guard reports them."): a risk box "**Settings that weaken this deployment**" (the route page's pattern: severity word, what happens, "Fix `CHART VALUE`: …", then "Change them in the chart values (or the guard's flags), then run `helm upgrade`."; an alert when a risk is medium or worse), and a card with one line per setting: ext_proc mTLS, Gateway id, Gateway headers, Identity header, Signed policy bundle (one per bundle, with signer, digest and signing time), Last refused reload, Plugin mTLS, Plugin identities, Guard replicas, State store, Flow store |
| **Lead** | "Which data sources is the console connected to, and how do you connect the rest? Every page reads one or more of them. Each is optional: a page whose source is missing says so and shows how to connect it. Connecting a source is not done in the browser: set the flag or Helm value shown on its card, then restart the console. Keys and credentials are never shown." |

Three card states: connected (✓), not connected (neutral, shows the
command), unavailable (✕, shows the error).

Deployment trust states, never green for what was not read:

| State | Text |
|---|---|
| No `--scan-api` | "No guard is connected: start the console with --scan-api to read how it is deployed." and every line "unknown" |
| Status not read (refused, older guard, outage) | "The guard's status could not be read: ERROR" and every line "unknown"; the Scan API source card reads unavailable |
| Replicas not known | "Guard replicas unknown (read from Prometheus (--prometheus))"; a memory store reads "memory, replicas unknown" |
| One replica seen, memory store | "memory, one replica seen" with no mark: "safe only if that is every replica; lost when it restarts" |
| Backend the console does not know | "unknown backend \"NAME\"" |

### 6.27 Sign-in exchange (local mode)

No page of its own. `/?token=…` sets the cookie and redirects to `/`. A
used, wrong or missing token gets the 401 page.

### 6.28 Backstage plugin

Same tabs, tables, filters and copy as the console, in Backstage
components. Differences: approvals are read-only ("Decide in the console or
with `cigua approvals`."); records, assets, routes, policies, campaigns and
detection ids link out to the console (`consoleUrl`); real loading and error
states (section 4.2); a missing proxy entry shows a setup card naming the
proxy key.

### 6.29 Error pages

Centered box: logo, "Error CODE", title, message, "Go to the overview",
version. No sidebar.

| Code | Title | Message |
|---|---|---|
| 401 | Sign in required | Local: "Open the URL that `cigua ui` printed when it started (it carries the sign-in token). Restarting `cigua ui` prints a new one." Cluster: "Sign in through your gateway to open the console." |
| 403 | Not an approver | "You are not in an approver group, so you can view approvals but not decide them." |
| 403 | Request refused | "The form expired or came from another site (CSRF check). Reload the page and try again." |
| 403 | Not allowed | "API tokens can read /api/v1/ only." |
| 404 | Page not found | "There is no console page at PATH." |
| 404 | Not found | Names the missing object: "No AgentPolicy is named NAME." / "No GatewayPolicy is named NAME." / "No RedTeamCampaign is named NAME." / "No AIAsset is named NAME." / "The detection catalog has no id ID." / "No finding has the id UID." / "That is not a record id." / "Records need the findings store (--store-api)." |
| 404 | No such download | "This page has no table named "NAME" to download." |
| 404 | Search is not configured | "Start the console with --store-api URL and a query key in CIGUA_CONSOLE_QUERY_KEY." |
| 400 | Bad request | "A decision must be approve or deny." / "Choose findings (csv, ocsf, sarif) or decisions (csv, json)." |
| 500 | This page could not be drawn | "The error is in the console log." |
| 502 | Export failed | The upstream error |

**Proposed:** the 401 and 404-object pages offer "Go back" as a second link
when a same-site referrer exists.

## 7. Microcopy rules

- Say what the thing is, then what to do. "No admission policy (ScanPolicy),
  so images and models run without a signature or attestation check. Write
  one and render it with `cigua admission render`."
- Use the words of the pages, not resource kinds or internal names: agent
  policy, route, admission policy, mute, Activity, rule-based. A resource
  kind may follow in brackets once, where a reader must find it in YAML.
  No ADR or backlog numbers in page text.
- Every count names its unit and agrees with it ("1 agent policy", "2 of 8
  without a digest"); never "(s)".
- Name the source of an error in bold, then the message: "**Scan API:**
  connection refused".
- Setup cards never say "error", "failed" or "missing".
- Use the product's nouns where a person acts on them (held, quarantined,
  grant, suppression, scorecard, detection). Resource kinds (AgentPolicy,
  GatewayPolicy, ScanPolicy) appear in plain words in labels ("agent
  policy", "route") and exactly under "Technical details" and in commands.
- Sentence case everywhere. No mid-dot separators in sentences, no "–" for
  an empty value, no ADR numbers or flags in labels.
- Buttons are verbs with their object: "Approve once", "Deny", "Fix
  posture", "Show more", "Clear all".
- Numbers: thousands separators, percentages to one decimal, risk as
  "N/100", plurals spelled out ("1 policy", "2 policies").
- Times are relative on screen and UTC on hover. Never local time.
- Never print a key, token, tool argument (outside a pending approval) or
  probe prompt.

## 8. Accessibility

- Landmarks: `aside` nav, `main`, breadcrumb `nav`, `role="search"` on every
  filter form.
- Every table has a caption (visually hidden), `scope="col"` headers and
  `aria-sort` on sorted columns.
- Wide tables sit in a focusable region labelled "NAME (scrolls sideways)".
- Flash is `role="status"`; warnings and errors are `role="alert"`.
- Link text is unique out of context: "Details of this record →", "Review:
  3 approvals waiting".
- Focus is always visible; `main` takes focus from the skip link.
- Contrast meets WCAG 2.2 AA in both themes (computed in
  [brand.md](brand.md)). Reduced motion is respected.

## 9. Component inventory

| Component | Variants | Used on |
|---|---|---|
| AppShell | local, cluster | All pages |
| SideNav, NavGroup, NavItem | default, current | All pages |
| Breadcrumb | – | Detail pages |
| TopBar, GlobalSearch, UserBadge | viewer, approver | All pages |
| Lead, FreshnessLine, ModeRoleBadge | local, cluster; viewer, approver | All pages |
| Flash | success, failure | Approvals |
| SourceWarning | – | Any page |
| SetupCard | – | Every page with an optional source |
| EmptyState | neutral, good news, filtered | Every list |
| InlineError | – | Every section with an upstream call |
| FilterBar, ViewTabs, FilterMenu, Chips, MatchCount, TimeRange | include, exclude; counted, plain | Every list |
| SearchForm, TimeRangeSegments, QueryHelp, Facets, ExampleQueries | – | Findings, Activity |
| DataTable, SortableHeader, ScrollRegion | default, numeric columns | Every list |
| Pager, ShowMore | – | Lists; search |
| ExportLinks | CSV and JSON; CSV, OCSF and SARIF | Every table |
| Card, KeyValueRows, Details | – | Detail pages |
| KpiTile, KpiRow | large, small; link, static; good, warning, bad, unknown | Compliance, Audit (until B339) |
| Meter, HBars (severity bars) | pass, warning, fail, not measured | Overview, Findings |
| SidePanel | open, closed (`?open=`) | Findings |
| SetupStrip | shown, hidden (cookie) | Overview |
| BarChart with numbers table | – | Overview |
| AttentionList, AttentionItem | urgent, warning, note | Overview |
| ApprovalCard, DecisionForm | default, urgent, privileged, read-only, confirm | Approvals |
| CommandCard, CodeSelect | static, prefilled | Alerts, Quarantines, Library, setup cards |
| SeverityBadge | critical, high, medium, low, informational | Many |
| StatusBadge | pass, fail, warning, info, not measured, and per-domain words | Many |
| ActionBadge, Pill, RiskPill | – | Many |
| CoverageBar | fraction plus bar | Routes |
| RelativeTime | past, future | Many |
| SourceCard | connected, not connected, unavailable | Settings |
| ReportCard, Disclaimer | signed, unsigned, unreadable | Compliance |
| ErrorPage | 400, 401, 403, 404, 500, 502 | – |

## 10. What was proposed, and what became of it

| # | Proposal | Where | Status |
|---|---|---|---|
| 1 | Require a reason to deny | Approvals | Built |
| 2 | No-script confirm step for destructive approvals | Approvals | Built for tools the AgentPolicy classes `privileged` and, since 2026-12-30, for tools no class names; an approval tool with no class is reported as `CG-POS-028` (B40 closed) |
| 3 | Clear expiry and already-decided messages | Approvals | Built |
| 4 | Timed reload | Approvals | Built as opt-in watch mode, paused while a call is waiting |
| 5 | Prefilled commands | Timeline, Alerts, Record | Built, with shell quoting (T174) |
| 6 | "Did you mean" for unknown query fields | Findings, Activity | Built |
| 7 | Cap attention lines at ten | Overview | Dropped: the list has at most nine lines |
| 8 | Stale intel cache warning | Threat intel | Built (over 7 days) |
| 9 | Collapsible navigation on small screens | Shell | Built (900 px or less) |
| 10 | Shared-name handling in global search | Search | Built |
| 11 | Protection settings and risks per AgentPolicy | Agents, Agent policy | Built (2026-12-07): Protection card, risks with a severity word, the field that fixes each and a command card; the same core review as `cigua coverage` (`CG-POS-028`) |
| 12 | Route risks from the core review | Routes, Route | Built (2026-12-07): route and profile risks from `app.ReviewRoute` and `app.ReviewProfile`, each with its fix command |
| 13 | Per-agent coverage | Agent policy | Built (2026-12-07) for tool calls and results under the default profile, with routes on other profiles linked (B250) |
| 14 | Risky settings on the overview | Overview | Built (2026-12-07) inside the agents line, so the list keeps at most nine lines |
| 15 | Plain-language "why" for decisions and findings | Record, Activity, CLI | Built (2026-12-07): one presenter (`activity.Explain`) for the record page, the timeline and `--format explain`; approvals list their reasons, but carry no flow facts to explain (B311) |
| 16 | Why an id is below target or not measured | Detector | Built (2026-12-07): the category target, each missed metric, suites with no attack sample, Cigua-only suites; stale scorecards are not detected here (B312) |
| 17 | Shadow plugins with disagreement counts | Plugins, Detector | Built (2026-12-07): a 7-day count per shadow plugin, linked to the decision log; needs the findings store |
| 18 | Feedback queue | — | Deferred (B313): the console has no feedback source |
| 19 | More facets | Findings, Activity | Built (2026-12-07): indexed fields only (B249) |
| 20 | Your own saved views | Findings, Activity, alert rules | Built (2026-12-07): `--views-file` and the Helm `views:` value (B253) |
| 21 | Trends | Campaign, Benchmarks | Built (2026-12-07) for risk over time and Bench history; posture drift is open (B252) |
| 22 | Deployment trust card (guard edge mTLS, signed policy, plugin mTLS, flow store) | Settings or Overview | Built (2026-12-28) on Settings, from `GET /v1/status` (ADR-0074), with the replica count from Prometheus |

One proposal is still open on the 401 and 404 pages: a "Go back" link when a
same-site referrer exists. The console sends `Referrer-Policy: same-origin`,
so its own pages send one.
