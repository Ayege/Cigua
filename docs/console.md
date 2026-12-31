# Console

Cigua has a built-in web console ([ADR-0025](adr/0025-built-in-console.md),
[ADR-0033](adr/0033-console-pages-and-api-tokens.md), design rules in
[ADR-0052](adr/0052-console-information-architecture.md)). It shows:
- what needs a decision: approvals, alerts and suppressions, findings, the
  decision log, quarantines and grants;
- what is protected: agents, inventory and posture, red teaming, and
  detector coverage;
- the governance record: compliance evidence and the audit log;
- which data sources are connected.

Its only action is approving or denying a held tool call. The
[Backstage plugin](../console/backstage-plugin-cigua) is a second front end
with the same tabs.

![Overview (light mode)](assets/console-overview-light.png)

The console's look is Palm canopy ([ADR-0092](adr/0092-console-palm-canopy-look-and-one-embedded-font.md)): a royal-palm navigation around a bright cream work area, in the [Cigua color system](brand.md). It follows the system's light or dark setting; the dark theme is the same place at night. A status colors its icon and its word stays text. Green means measured and passing; "Rule-based" is teal, and "Not measured" is drawn as slanted streaks so it never reads as zero.

Navigation is grouped by job: **Respond** (Approvals, Findings, Alerts,
Activity, Tool calls, Access control), **Protect** (Agents, Inventory,
Supply chain, Threat intel), **Test** (Red teaming, Coverage) and
**Govern** (Compliance, Audit log). Routes, Benchmarks and Plugins are
under **More**, and **Settings** (the data sources) is at the foot.
Approvals shows how many calls wait, and Findings the critical or high
findings of the last 24 hours. The header shows the mode and your role
("Local · Approver"); its tooltip says what the role can do.

![Overview (dark mode)](assets/console-overview.png)

## Run it locally

```sh
cigua ui --config examples/guard/config            # profiles, agent policies, campaigns from YAML
# Cigua console: http://127.0.0.1:8090/?token=…     # open this URL once
```

Every source is optional. A page whose source is missing tells you which flag
turns it on.

| Flag | Purpose |
|---|---|
| `--config DIR` | Local mode: SecurityProfile, AgentPolicy, RedTeamCampaign, GatewayPolicy, ScanPolicy and CiguaPlugin YAML |
| `--cluster` | Cluster mode: CRDs (including GatewayPolicies, ScanPolicies, CiguaPlugins and SkillTrusts), PolicyReports, AgentQuarantines and AgentGrants through your kubeconfig (read-only) |
| `--policy-namespaces NS[,NS]` | Cluster mode: the namespaces whose SecurityProfiles, AgentPolicies, GatewayPolicies and AgentQuarantines count, as the operator's `-policy-namespaces` (default `cigua-system`; ADR-0047, B217). The console reads these four kinds only there, so it shows what the guards enforce. The chart passes `operator.policyNamespaces` |
| `--scan-api URL` | A cigua-guard Scan API (`https`, or `http` to loopback; elsewhere `http` needs `CIGUA_ALLOW_INSECURE_HTTP=1`, as for `--store-api`), for approvals, the quarantine list and how the guard is deployed (`GET /v1/status`, [ADR-0074](adr/0074-guard-deployment-status.md): the deployment trust card on Settings, and what coverage is rated with). Set `CIGUA_CONSOLE_APPROVER_KEY` to an approver key (`CIGUA_APPROVER_KEYS` on the guard) |
| `--store-api URL` | The findings store (a guard with `-store-dir`, or `cigua-store`), for findings, the decision log, agent timelines, and alert rules and suppressions (store-mode worker with `-alerts`, ADR-0030). Set `CIGUA_CONSOLE_QUERY_KEY` to a read-only query key (`CIGUA_QUERY_KEYS` on the store) |
| `--views-file FILE` | Your own saved views, added after `catalog/views.yaml` in its format (`views:` with `name`, `collection`, `query`, `columns`). A shipped name is refused, and each query and column is checked at start-up; an error names the file and stops the console. Give the store the same file (`cigua-worker -views-file`) so alert rules can name your views. Env `CIGUA_CONSOLE_VIEWS_FILE`; Helm `views:` (B253) |
| `--prometheus URL` | Guard verdict and detection counts, and verdicts per hour, for the last 24 hours, and how many guard replicas it scrapes (`count(cigua_policy_bundles_unsigned)`), for the deployment trust card |
| `--scorecards DIR` | Bench scorecards for the coverage pages (default `$CIGUA_SCORECARDS`, else `bench/scorecards` in the working directory, else the image's `/usr/share/cigua/scorecards`, as `cigua coverage` finds them, B458). Used only if it is a directory |
| `--intel DIR` | The threat-intel cache written by `cigua intel sync` (default: the same directory `cigua intel` uses). Used only if it exists or the flag is given |
| `--inventory PATH` | Local mode: inventory this source tree and run the posture rules on it, as `cigua inventory` and `cigua posture` do (repeatable). Fills Inventory, Supply chain, Threat intel matches and asset pages without a cluster. Rescanned at most every 5 minutes |
| `--trust FILE` | The local trust store written by `cigua skill evaluate` (default `.cigua/trust.json`). Used only if it exists or the flag is given; cluster mode reads SkillTrust resources instead |
| `--compliance DIR` | Evidence reports written by `cigua compliance report -o DIR`: one report directory, or a directory of them |
| `--audit DIR`, `--audit-key FILE` | The audit log (a directory or `s3://` location) and the public key(s) trusted for its checkpoints. Without a key, only the hash chain is verified, and the page says so |
| `--identity-header`, `--groups-header`, `--approver-groups` | Gateway mode (below) |
| `CIGUA_CONSOLE_API_TOKENS` | Comma-separated read-only tokens for the `GET /api/v1/` JSON endpoints (Backstage plugin) |

## Pages

| Page | Shows |
|---|---|
| Overview | "What needs a person now, and how protected are we?" **Needs attention** first: a sentence that says how many things need a person now and how many can wait, then one numbered line per thing a person should act on, most severe first, each with a button to the page that handles it (pending approvals, quarantined agents, agents without a policy or, on the same line, AgentPolicies and routes with a high-severity risk, a failed red-team gate, failing posture checks, firing alert rules, expired register approvals, detection ids below target, active suppressions). The first button is the primary one, and what is fine is one quiet line. Beside it: **Posture** (the share of checks that pass, failures by severity; "Not measured" without an inventory), **Findings** of the last 7 days by severity (each bar opens them), **Coverage** (meets target or rule-based, with the not-measured count in the header), **Riskiest assets** (malicious packages, advisories, failing checks), and verdicts per hour with the most frequent detections when Prometheus is connected |
| Approvals | (Reads AgentPolicies for each tool's class.) A queue of held tool calls, least time left first. Each shows the time left, the tool and server, the agent by name, the tool's class, "Why was this held?" (on the card, with no click: see [below](#why-a-call-was-held)), the exact arguments (those a detector marked sensitive are masked), and **Approve once** (**Review and approve** for a privileged or unclassified tool) or **Deny**; the argument digest and ids are under Technical details. Calls expiring within 5 minutes are announced at the top. Views: All waiting, Expiring within 1 hour, Privileged tools, Decided by me; filters for agent, tool and tool class, and for decisions status and decided by. Recent decisions (approved, denied, used, expired) show who decided, with the approver key the guard recorded when it is not that person ("alice via console": the person is the approval's `decided_by`, or the `[console:USER]` tag in the reason on a guard that does not take that field; any approver key can write either), or "Nobody" for a call that expired undecided |
| Incidents | "Which records belong together, and how urgent is it?" ([ADR-0081](adr/0081-correlation.md) amendment 1; needs the findings store.) Computed on each view over the stored findings and decisions and the guard's approvals of the last 24 hours, 1 hour or 7 days; nothing is stored, so an incident has no status to set. One rule: an agent read untrusted content and flow control then held or blocked one of its tool calls. The list is by priority and downloads as CSV, JSON or OCSF Incident Findings (class 2005). An incident's page shows the priority with every reason that added points and every factor that was not evaluated, the assets (**touched** only when a record names the asset's id or digest, otherwise **possibly related** with the reason), the records with why each belongs, records that share only a session id the client chose (they count for nothing), and how the records are tied, as a drawing and as a list |
| Graph | "What is this tied to, and how do we know?" (`/graph?from=KIND:ID`, reached from an incident, a record of one, or an asset's page; not in the menu.) The entity, what relates to it and one step further, at most 200 entities, most severe first, the rest counted. The drawing is SVG made on the server, with no script: each box is a link that opens the graph around that entity, in reading order for Tab. The same content follows as two tables, Entities and Relations, each relation with **recorded** (joined on a key Cigua computed or a verified party set) or **suggested** (a name, a path, a client-chosen session id, a derived identity) and the evidence in words; **List only** shows the tables alone, and both download as CSV or JSON. No argument value or inspected text is shown |
| Alerts | "Which rules are firing, and which have we muted on purpose?" Tabs **Firing**, **Muted** and **All rules**, each with its count. A rule shows its severity, what it counts (a link to the records), the threshold and window ("3 or more in 1h"), its channels and when it last fired; a firing rule says when it can fire again. A mute shows what it hides, why, who muted it and when it expires ("Soon" within 5 minutes), and expired mutes fold away under the list. Selecting a rule or mute opens it in a side panel (`?open=rule:NAME`, `?open=mute:ID`) with one primary button to the records and the `cigua` command to mute or end the mute. Without a store, or a store without alerting, the page is one setup panel. Read-only: changes go through the audited `cigua alerts` and `cigua suppressions` commands |
| Tool calls | Every tool call an agent made in a time range (1h to 30d), grouped by tool, MCP server and agent, with how many were blocked or held for approval, the classes and controls that decided, and how many came from sessions that read untrusted content or left the plan. Each row opens those calls in Activity |
| Findings | Search over stored findings with the [query language](query.md). The list is most severe first and grouped by detection: one heading per detection (severity, title, id, count) and one row per place it was found, with the end of a long path always shown; Display, Group by, None gives the flat list. Views as tabs (Last 24 hours, Critical and high, Blocked, From red teaming), then saved views (`catalog/views.yaml` and your `--views-file`). "+ Filter" adds or excludes a value of an indexed field, with its count: severity, detection, category, action, control, coverage, agent, route, tool, OWASP (2025 and 2026), agentic (ASI) and ATLAS. Every query term is a removable chip; a time range (1h, 24h, 7d, 30d, custom dates); Display groups rows (severity, detection, agent, asset), picks columns and sets density; CSV, OCSF or SARIF downloads. The table shows severity, the finding and its id, asset, verdict and age. A row opens the finding in a side panel (`?open=`) with the suppress, false-positive and quarantine commands filled in; "Open full record" opens the record's page: why it happened in plain words (the outcome, then the facts behind it; arguments are named, never their values), its fields, its full OCSF record, and the decisions and findings of the same request |
| Activity | What happened, and who or what did it (ADR-0052). The decision log as a timeline by day: each event is a sentence ("bot called refund on billing", "amy approved a call to refund by bot") with a kind icon, the verdict and the time; a run of three or more like events of one actor in a day folds into one line ("bot made 42 tool calls to refund") that opens to its events; a bar chart above it shows the volume. The same query bar as Findings: tabs (Last 24 hours, Blocked, Held for approval, Changes by people), a search box, removable chips and a time range. Opening an event shows a side panel with its explanation, facts and a link to the full record; the kinds the guard added later are named too (`quarantine_ended`, response playbook runs and dry runs, `scan_failed`, delegated A2A calls), by Cigua itself, not by the agent. With an agent id: the agent's own timeline, with decisions, the control that decided, flow facts (tainted arguments, off-allowlist destinations, off-plan calls) and the findings of the same requests. A decision that did not allow, or that has flow chips, shows its first reason in plain words beside the chips; the explanation lists the rest, including the parent and root session of a call. The same sentences come from `cigua decisions --format explain` |
| Access control | Agents under the kill switch and live task grants, with the audited commands that change them (read-only). While a guard has not read its quarantine store it blocks every agent: the page then opens with "Every agent is held" whatever the filter, the overview's Needs attention says so apart from the quarantined agents, and each agent's page lists the hold (needs `--scan-api`) |
| Agents | AgentPolicies, inventoried agents that no policy covers (`CG-POS-010`), and SecurityProfiles. Each policy card says how many of its settings weaken it and how badly (`CG-POS-028`). Each policy's page shows those risks with the field and the command that fix them, its rules, a Protection card (flow control, egress destinations, session source, containment and tool classes, with the guard's default for unset fields), the coverage of its agents' tool calls (the ids on tool calls and results, rated under the profile the guard runs when a route names none, linked to Detectors), the quarantines and grants of its agents, and links to their timelines |
| Routes | Each GatewayPolicy with its profile and per-route coverage: how many runtime ids it runs that meet target, and what weakens it (`CG-POS-028`): the route's settings (fails open, a missing profile, MCP without OAuth, no rate or token limit, disabled detections, measured detections with no ready plugin) and its profile's (tool calls failing open, windowed streaming, session assessment off, unreadable media only flagged), each with a severity word, the most severe first; an admitted-only profile also lists each id left with no admitted detector, and a threshold looser than the scorecard's, as `cigua coverage` reviews them. Each route's page names the field and the command that fix each risk. Each route's page lists every runtime id with what runs it (the guard, or the ready plugins that report it) and marks ids whose measured plugin is not deployed. Ids that inspect only directions the route's protocols do not carry are left out |
| Inventory | Three tabs, each with its own search, filters and download. **Assets** (the default): every AIAsset, those with a problem first, with its kind, its problems (a malicious package, known vulnerabilities, failing posture checks, with the worst severity; "Not checked" when no posture check names it, never "none"), its owner on the register, whether its content is pinned by digest and what found it; filter by kind, problems, register state and source. **Register**: the AI system register (owner, EU AI Act tier, data, approval and its expiry, what is missing); filter by risk tier. **Posture checks**: PolicyReport results with remediation, failing and most severe first, each linked to the asset it names; filter by result and severity. Four counts above the tabs (assets, with a problem, failing checks, on the register) open the matching list. A link without `?tab=` that filters by result or severity opens Posture checks. A row has one link, to the asset's page: its failing checks with the fix for each, what it is in words (for an MCP server its transport, command, URL, package and whether a secret is in its config; for a model its format and signature; for a skill its trust state), its register entry, its advisories, the agent policies that govern it (an agent) or whose rules name it (an MCP server, with how many tools are allowed, held or denied), the other assets defined in the same file, links to its findings and tool calls, **Findings and incidents** (the findings that name the asset's id and the incidents that reach it, with a link to the graph around it), and every property |
| Supply chain | Packages in inventory that match a malicious-package advisory, admission policies (ScanPolicy: signature, attestations and whether it is enforced: `enforced` only when its Ready condition is True with reason `KyvernoReady` for its current spec and it is in Enforce mode, `audit` in Audit mode, `not enforced` with the reason otherwise, `not checked` for files in local mode; the same in the export and `GET /api/v1/supply-chain`), skill and MCP server trust decisions (revoked first), AI artifacts (models, MCP servers, skills, AGENTS.md, prompts) and whether each is pinned by digest, and the posture results of supply-chain rules (OWASP LLM03, ASI04) |
| Threat intel | The advisory cache (OSV and OpenSSF malicious packages): when it was synced, the inventoried packages it affects with the fixed version, and every advisory (search, malicious or vulnerable), malicious and most severe first |
| Red teaming | RedTeamCampaigns by risk: gate, risk compared with the baseline, attack success rate, probes that errored. A campaign against a `targetPlugin` shows "plugin NAME" as its target and is found by it. Each campaign's page shows its risk over time (one bar per run, newest 12, failed gates marked ✕, from the operator's `status.recentRuns`), the attack library of the last run, its configuration and conditions |
| Attack library | Every red-team probe: the detection id it tests, category, source, suites and turns, filterable, with the command that runs a suite |
| Coverage | Every catalog id rated with `app.ComputeCoverage`, as `cigua coverage` and the operator rate it (`consoledata.Source.Coverage`, `internal/wiring.CoverageFiles`): on the detectors that run (the built-in rules, the reference scanners and the plugins file given with `--plugins`; a plugin is not probed, so it is configured only), the Bench scorecard of the version that runs, and the controls the configuration makes deterministic (an AgentPolicy; in a cluster, a ScanPolicy that is Ready with reason `KyvernoReady` for its current spec), whether the guard behind `--scan-api` binds reasoning items (the same reading of its `GET /v1/status` that the deployment trust card shows, applied as `cigua coverage --scan-api` applies it, so both give CG-AG-009 one rating; it has no control when the status cannot be read; without `--scan-api` binding is assumed on), and the detector the default profile picks for an id with `detector: auto`, against the quality target of its category in `catalog/targets.yaml` (prompt injection: F1 ≥ 90%, FPR ≤ 1%; sensitive data: recall ≥ 95%, FPR ≤ 2%): meets target, below target, not measured, or rule-based (`deterministic` in `cigua coverage`, filters, downloads and the API). It is never green without evidence ([ADR-0018](adr/0018-coverage-honesty.md)). Filter, sort and page. Each id's page says why it has its status (the scorecard and suite, each missed metric against its target, scorecards with no attack sample for the id, suites Cigua wrote itself), and shows its target, its OWASP and ATLAS mappings, every scorecard that measures it, the shadow plugins that report it with their disagreements, the compliance controls it gives evidence for, and the profile rules for it. A scorecard of another version than the one that runs is stale, as in `cigua coverage`. When the plugins file or plugin index does not load, a warning says why and every id is not measured. The default profile's `spec.detectors.source` applies too, as `cigua coverage` applies it to the profile the guard runs when a route names none ([ADR-0079](adr/0079-bring-your-own-detector.md)): a detector Cigua does not admit is named with "(bring your own)" and the plugin index's reason, and under `admitted` an id whose only detectors the profile refuses is marked "refused" and not measured, and its page says why. The console does not ask a plugin to describe itself, so under `admitted` it refuses every Detector plugin of the plugins file as one whose build is not known, as `cigua coverage` does without `--probe`; a Scanner plugin is outside the switch, so it is labelled and never refused. A route's and an agent policy's coverage use their profile's `detector: auto` picks and `spec.detectors.source` |
| Benchmarks | Every Bench scorecard, newest first: detector and suite, samples and errors, how many ids meet target, latency, with the latest run of each detector and suite marked. Bench history charts, per detector and suite with two or more scorecards, the ids meeting target per run (newest 12), and marks ✕ a run where that share fell |
| Plugins | CiguaPlugins: ready, verified by the conformance kit, pinned by digest, and the detection ids each reports with how many meet target. Not ready or unverified first. Shadow plugins ([ADR-0035](adr/0035-detector-lifecycle.md)) are listed again with the live detector each is a candidate for, the share of inspections it sees, and its disagreements with the live decision over 7 days, linked to them in the decision log (the count needs the findings store) |
| Compliance | Each report's controls as evidence, gap or not applicable, with the gaps named, whether it is signed, and the disclaimer. It never says "compliant" ([ADR-0021](adr/0021-oscal-compliance-evidence.md)) |
| Audit log | Whether the hash chain verifies, how far signed checkpoints cover it, transparency-log anchors, and the newest 1,000 entries, filterable by actor, action and text |
| Settings | Each source: connected or not, where it reads (credentials removed), its errors, the pages that use it, and the flag that connects it. Below, **Deployment trust**: how the running guard says it is deployed, with the settings that weaken it ([below](#deployment-trust)) |

### Deployment trust

With `--scan-api`, Settings shows the running guard's settings from its
`GET /v1/status` ([ADR-0074](adr/0074-guard-deployment-status.md)): ext_proc
mTLS and whether a gateway id is set, whether gateway headers are trusted and
an identity header is set (`guard.identityHeader`; the status never names
it), each signed policy bundle with its signer, digest and signing time, the
last refused reload, plugin mTLS and pinned identities, and the state and
flow stores against the number of guard replicas. A box above the settings
lists what weakens the deployment, each with its severity and the chart value
that fixes it (the review is `app.ReviewDeployment`): plaintext ext_proc, an
identity header, unsigned policy or a refused reload, plaintext or unpinned
plugins, and a store in process memory with more than one replica.

Nothing is shown as safe that was not read. Without `--scan-api`, or when the
status cannot be read (no approver key, an older guard without the route, an
outage), every setting reads **unknown**, and the reason is shown. The replica
count comes from Prometheus, which must scrape each guard pod: a scrape
through a Service sees one series however many replicas run, so a memory
store with one replica seen carries no green mark, and without Prometheus the
count is unknown.

### The guard's default profile

A route that names no profile runs the guard's default profile: the one named
`default`, or another when the guard was started with `-profile NAME` (chart
`guard.defaultProfile`). With `--scan-api` the console reads its name from the
guard's `GET /v1/status` and rates such routes, an agent's coverage and the
Coverage pages under it. Without a guard it can read, it assumes the profile
named `default` and says so on those pages. When the guard's default profile
is not in the console's configuration (`--config`, or the policy namespaces),
nothing that runs it is rated: its ids read **not measured** with that
reason, and its routes carry the risk that the profile is not loaded, as
`cigua coverage --scan-api` refuses to report in that case. A route that names
a loaded profile is rated as that profile.

### Words on the pages

The pages use plain words; the command line, the API, filters in links and
downloads keep the resource and field names. They are the same things:

| On the pages | On the command line and in the API |
|---|---|
| Rule-based | `deterministic` (a coverage status) |
| Mute | suppression (`cigua suppressions`) |
| Activity | the decision log (`cigua decisions`, the `decisions` collection) |
| Agent policy | AgentPolicy |
| Route | GatewayPolicy |
| Admission policy | ScanPolicy |
| Security profile | SecurityProfile |
| Access control | the kill switch (quarantines) and task grants |

Kinds and categories read as words ("MCP server", "Prompt injection"), and
every count names its unit ("1 agent policy", "2 of 8 without a digest").

Every list works without JavaScript: filters, sorting and pages are plain
links and GET forms. Data is cached for 15 seconds; the header says when it
was read.

How the pages behave:
- **Search from any page.** The box in the header goes to the page that
  answers: a detection id opens its page, an advisory id (GHSA, CVE, MAL,
  PYSEC, OSV) the threat intel page, a SPIFFE id the agent's timeline, a
  query with `field:value` the findings search, and an agent policy, route
  or campaign name its page. Anything else searches findings of the last 7
  days.
- **The overview shows a slim setup strip** with how many sources are
  connected and the next one to connect, until the main sources are
  connected. **Hide** puts it away for a year (a cookie,
  `cigua_setup_hidden`, set by `POST /setup/hide` with the CSRF token);
  Settings lists every source either way.
- **Every page says what it is for** in a line under its title. Detail
  pages carry a breadcrumb and use the object's name as their title.
- **A missing source is a setup card**, not an error: what the source
  gives, the command that connects it, and a link to Settings. A panel
  whose source is missing says "Not measured" in its header, never 0 or
  `—`, and a gap is never green.
- **Times** read as "5m ago" or "in 20m"; the exact UTC time is in the
  `<time>` element and shows on hover.
- **Filters** show as chips above the list, in words ("Severity is
  High", "Agent is not bot-1"); each chip removes its filter, and "Clear
  all" removes them all. Sorted columns show their direction and set
  `aria-sort`.
- **Search** has quick time ranges (1h, 24h, 7d, 30d) and a custom range that
  replace the query's `since:` and `until:` terms, and example queries
  when nothing matches. A
  saved view is expanded by the console (its query, then yours) before the
  store is asked, so your own views work on any store.
- **Trends** (risk over time, Bench history) are bars on a fixed scale
  with no script; a marked bar carries ✕ as well as its color, and "Show
  the numbers" opens a table of every point.
- **Commands and ids** select in one click, for copying.
- **Accessibility:** a skip link, landmarks, table captions, labelled
  fields, visible focus, wide tables that scroll by keyboard, color never
  the only signal, and reduced motion respected.
- **What you can click looks like it.** Teal, underlined text is a link; a
  border is a button or a field; a small arrow opens a section. Text, codes
  and labels have neither. In the sidebar, a page has an icon and a white
  name, and a group's name is small and dim. A table row lights up under the
  pointer only when it holds a link.
- **Motion** needs no script (CSS cross-document view transitions). Between
  pages the sidebar and the top bar stay still, the marks of the current page
  and tab slide to their new place, the content blends from the old page into
  the new one without going dark in between, and a side panel slides in from
  the right and out again. Opening or closing a record keeps the list at its
  row. Every section and menu opens and closes smoothly, one menu at a time.
  What a browser supports differs: page changes and menus move in Chrome,
  Edge, Brave and Safari 18.2 or later, sections only in the first three, and
  a browser without a feature shows the result at once. Reduced motion turns
  all of it off.
- **A shared name is not guessed.** When an agent policy, a route or a
  campaign have the same name, the search opens findings that mention it
  and links each object above the results.
- **A mistyped field gets a suggestion.** "unknown field" errors on
  Findings and Activity offer the closest field ("Did you mean
  `severity`?") as a link that runs the corrected query.
- **Commands come filled in.** An agent's timeline and a record's page show
  `cigua agent quarantine` with the agent id; a finding's page shows
  `cigua feedback add` with its detection id and record id; each active
  suppression shows its `cigua suppressions remove` command. Values that
  are not plain printable ASCII are left as a placeholder, and anything
  outside a small safe set is single-quoted (T174).
- **A privileged or unclassified tool call is approved in two steps.** When the agent's
  AgentPolicy classes the tool as `privileged` (`toolClasses`, ADR-0016),
  the card says "Privileged tool", and "Review and approve" first shows the
  call alone on a page ("Nothing has been approved yet") with "Approve this
  call once" and "Back, approve nothing". Enter in that page's reason field
  approves nothing: only the button does. Denying always takes one step. A tool no
  class names takes two steps too, because the guard treats it as
  privileged: its card says "Unclassified; treated as privileged by the
  guard" and the confirm page says no class names it. Until 2026-12-30 such
  a call took one step, which made an unknown tool look safer than the
  guard's rule for it. Classify every tool (`read`, `write`, `egress`,
  `privileged`): the classes other than `privileged` are approved in one
  step, so approvers confirm only where it matters.
- **Approvals:** denying needs a reason (approving does not); the field
  is marked required and Approve skips the check. The guard is what refuses a
  blank reason, for the console as for every other caller, and the console
  shows the refusal. Deny is the form's first
  button, so Enter in the reason field denies and never approves. An expired or
  already-decided approval says what happened to the call. The page can
  reload itself every 30 seconds ("Reload every 30 seconds", `?watch=1`); the reload stops while a call is waiting, so a
  half-typed reason is never lost.
- **Alerts:** a firing rule says when its cooldown ends ("can fire again
  in 50m"). **Plugins:** a shadow detector carries a "shadow" mark and the
  detector it is a candidate for, and its disagreements link to the
  decision log. **Search:** a query over 2,000 characters
  is refused with a pointer to saved views. Long approval arguments scroll
  inside their card.
- **Threat intel warns when its cache is over 7 days old**, since an old
  cache reads as "no advisories".
- **Small screens** (900 px wide or less): the navigation folds behind a
  "Menu" toggle, which is a `<details>` element (announced as a
  disclosure, collapsed or expanded) and needs no script, the page is one
  column, and long names and arguments wrap or scroll inside their card.
  Under 1280 px the overview's side column becomes a row.
  `hack/console-check.sh` checks this, watch mode and the confirm page in
  headless Chrome.
- **No script.** Keyboard shortcuts (j/k, ⌘K), column reordering and bulk
  selection are not built (B335, B336).
- Alert links (`-alert-link-base` set to the console's URL) open the
  matching records: `/findings?q=…` directly, `/decisions?q=…` through a
  redirect to the decision log.

### Filters and downloads

Every list page filters with the same bar: default views as tabs, a
search box, a "+ Filter" menu for the fields worth narrowing (status,
severity, kind, protocol, gate, trust state, decision, rule state), where
a field takes several values or "is not", the active filters as removable
chips and "N of M". Filters live in the URL, so a filtered page can be
bookmarked or shared.

| Page | Filters |
|---|---|
| Routes | search, protocol, risks (with / none) |
| Plugins | search (name, image, detection id), kind, state (ready, not ready, unverified, not pinned) |
| Agents | search (policy, agent id, profile, tool, risk), default action, risks (with / none) |
| Red team | search (name, target, suite), gate (passed, failed, not run) |
| Approvals | views (all waiting, expiring within 1 hour, privileged tools, decided by me), search, agent, tool, tool class; status and decided by (decided calls only) |
| Alerts | tabs (firing, muted, all rules), search (rule, view, query, reason); rules: severity, source (findings or decisions), state (all rules only); mutes: source, muted by, expires within 24 hours |
| Quarantines | search (agent, reason, tool, who) over quarantines and grants |
| Supply chain | search over every section, trust state |
| Detectors, inventory, threat intel, benchmarks, attack library, audit | as before (search, selects, sort, paging) |

Every table can be downloaded as CSV or JSON from the link under it
(`?format=csv|json&table=NAME`). A download holds every row that matches
the page's filters, not only the page shown, up to 10,000 rows, and is
built by the same code as the page. The link carries every filter of the
bar: several values of a field, "is not" and the alerts tab. Findings and decisions still download
through the findings store (CSV, OCSF, SARIF). What a download never
holds: tool-call arguments of approvals, probe prompts and canaries,
credentials. CSV cells that start with `=`, `+`, `-` or `@` are prefixed
with `'` so a spreadsheet does not run them as formulas.

The images on this page are rendered from the sample data of
[guide 7](guides/07-console.md) with one command, `hack/console-shots.sh`: it
builds the binaries, runs `SCREENSHOTS=1 bash hack/docs/guides/07-console.sh`
and writes `docs/assets/console-*.png` and `docs/assets/guides/07-*.png` with
headless Chrome (Node 22 or later drives it). Run it again after a change to
the console or to the counts it shows (the script fails first if the guide's
text disagrees with the pages). Findings and alerts come from a store-mode
worker that scans `examples/vulnerable-agent-repo`. The Threat intel image
reads the cache in `bin/intel-cache` (`CONSOLE_INTEL=DIR` for another), which
the command syncs from OSV when it is not there, the only step that uses the
network; a second console reads it, so the other images show none. The image
shows the directory as it is named.

![Approvals](assets/console-approvals.png)

![Findings of the last 24 hours, most severe first and grouped by detection](assets/console-findings.png)

![Alerts: firing rules, mutes and all rules as tabs](assets/console-alerts.png)

![Tool calls by tool, server and agent](assets/console-tool-calls.png)

![Routes with per-route coverage and risks](assets/console-routes.png)

![Supply chain: admission policies and skill trust](assets/console-supply-chain.png)

![Threat intel: cached advisories](assets/console-intel.png)

![Coverage](assets/console-detectors.png)

![An agent policy](assets/console-agents.png)

![Compliance](assets/console-compliance.png)

## Why a call was held

The card and the confirm page say, for a held call:

- **what held it**: flow control (with its mode and `taint` or `explained`
  matching) or the AgentPolicy, then the reasons in the sentences of the record
  page;
- **the affected arguments**, by name, each with the content a matching value
  was first seen in: a tool's result (tool name and call id), a file or media
  part, another agent's message or a tool definition, with the time and its
  place among the session's sources. A file or other location that an earlier
  call was to write from untrusted content (a `writesTo` argument, or a
  redirection or `tee` in a command line) is named as that: the card says which
  call was to write it and where that call's values came from. An argument with
  no source says why: the policy or the allow list holds it, nothing the user
  said explains it, or no source was recorded for content that carries it;
- **what marked the session**, when a detector flagged content (ADR-0088): the
  detection id, the detector and that content;
- **what approving does**, from the tool's class alone.

No value and no content is in the explanation, names from the traffic are shown
as text and cut at 80 characters, and an argument a `sensitive_data` detector
reported is masked in the exact arguments too. An approval made before the guard kept this says "No detail recorded."
So does one that an older guard wrote back during a rolling upgrade: it drops
what it does not know, so the values the detail masked are then shown as they
are stored. The approval still covers the held call only, because it is bound
to a hash of that call and the detail is no part of it.
`GET /v1/approvals` and `cigua approvals list` carry the same as `explanation`
(words) and `held` (facts). The limits are in
[ADR-0016](adr/0016-agent-information-flow-control.md), amendment 13.

A refund held by flow control, from
[guide 7](guides/07-console.md#13-hold-a-call-for-what-the-agent-read): the
card, then the confirm page of a tool its policy classes `privileged` (a tool no class names gets the same page). The
Approvals picture under [Pages](#pages) shows a hold by the AgentPolicy over one
by flow control.

![A held refund: flow control names the account and order arguments as coming from a result of tool read_ticket](assets/guides/07-approvals-flow.png)

![Confirm page of the same refund with its explanation and exact arguments](assets/guides/07-confirm-flow.png)

## In the cluster

```sh
helm upgrade --install cigua deploy/helm/cigua --reuse-values \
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
- **Your own saved views** go in the `views:` value (a list in the
  `catalog/views.yaml` format). The chart renders them into the
  `cigua-views` ConfigMap and passes it to the console (`--views-file`)
  and to `cigua-store` (`-views-file`, so alert rules can name them); both
  roll when it changes. A shipped name or a bad query stops the pod with
  an error that names the file.

  ```yaml
  views:
    - name: team-refunds
      collection: decisions
      query: tool:refund since:7d
      columns: [agent, tool, action, control]
  ```
- RBAC is read-only: `get` and `list` on Cigua CRDs and PolicyReports. A
  ClusterRole covers RedTeamCampaigns, AIAssets, AgentGrants, ScanPolicies,
  CiguaPlugins and SkillTrusts. SecurityProfiles, GatewayPolicies,
  AgentPolicies and AgentQuarantines are read through a Role in each of
  `operator.policyNamespaces` (B217), so each one must exist before the
  install.
- With `intel.enabled`, the worker syncs OSV advisories for the AI package
  watchlist (`intel.syncAdvisories`, every `intel.interval`) into the intel
  volume, and the console mounts it read-only for Threat intel and the
  malicious-package check on Supply chain.
- The pod runs with the restricted security context. Scorecards ship in the
  image at `/usr/share/cigua/scorecards`.

### For the Backstage plugin

Put read-only API tokens (16 characters or more, comma-separated) in a Secret
under the key `tokens`. Set `console.apiTokensSecret` to that Secret and add
the Backstage backend to `console.allowFrom` and `store.allowFrom`. The
plugin's README has the proxy configuration.

The tokens read the console's JSON endpoints, each built by the same code as
its page: `/api/v1/coverage`, `/routes`, `/supply-chain`, `/intel`,
`/tool-calls?since=`, `/plugins`, `/benchmarks` and `/library` (lists capped
at 500 rows). Tokens never read records. To open a finding, asset, route,
agent policy, campaign or detection id from Backstage, set the page's
`consoleUrl` prop: those cells link to the console, which asks for its own
sign-in.

## Security

| Control | How |
|---|---|
| Authentication | Local: loopback only, a random token made at each start and swapped for an HttpOnly, Secure, SameSite=Strict cookie. The token is not single-use: whoever has the link can sign in until `cigua ui` stops, so treat it as a password. Cluster: trusted gateway identity header only, behind a NetworkPolicy that admits only the gateway |
| Authorization | Only users in `--approver-groups` can decide approvals (local mode: the local user). Every signed-in user can read every page |
| API tokens | Read-only and accepted on `/api/v1/` only (coverage, routes, supply chain, threat intel, tool calls, plugins, benchmarks, attack library). They cannot open pages, search records or decide |
| CSRF | A per-user HMAC token on every POST, plus an Origin check |
| XSS | `html/template` escaping; CSP `default-src 'none'` with no inline script or style; styles, images and the one font come from the console only |
| Spoofed messages | The message after a decision is a signed, per-user, one-time cookie; nothing is read from the URL. Download links keep only known filter parameters |
| Copied commands | Values put into a command (agent id, detection id, record or suppression id) are limited to printable ASCII, never start with `-`, and are single-quoted unless they are in a small safe set; otherwise the placeholder stays (T174) |
| Downloads | Same sign-in as the pages (API tokens cannot download). Approval arguments, probe prompts and credentials are never exported; CSV cells are neutralized against formula injection; at most 10,000 rows |
| Framing, caching | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Cache-Control: no-store` on every page and download (the console's own style sheet, icons and font, the same for everyone, are kept by the browser: their address holds a digest of the files, so a new version is a new address), `Referrer-Policy: same-origin` (no referrer goes to another site; with `no-referrer` a browser names the origin of the console's own forms `null`, and the Origin check refuses them) |
| Keys | The approver and query keys stay on the server. The query key is read-only. The console follows no redirect with either, so a key goes to the configured URL only |
| Deployment status | Every signed-in user sees on Settings what the guard's `GET /v1/status` says, weak settings included (T277): restrict who the gateway admits |
| Audit | Every decision is logged with the console user. The Scan API records the console's approver key as the approver and the user beside it, as `decided_by` on the approval, its audit record and its decision event. A guard whose `GET /v1/status` does not say `approval_decided_by` (an older one, or one the console cannot read) would ignore that field, so it gets the user in the reason instead (`[console:<user>]`). The console asks the status every 15 seconds at most: during a rolling upgrade a decision that an older replica answers after a newer one gave the status is recorded under the key only at the guard; the console's log still names the user |

## Limits

- Incidents and the graph are computed per view and are not stored, alerted
  on or sent to a playbook. They read at most 10,000 records of a kind and
  say when a bound was reached or a source failed. An agent's identity is
  tied to an inventoried workload only by a derived SPIFFE id, so an
  incident's assets read "possibly related" unless a finding names the
  asset's id. Posture results join an asset by `properties.asset_id`; a
  PolicyReport written before that property existed joins by name in
  Inventory and is not in the graph.
- Findings, decisions and timelines need the findings store (ADR-0028).
  Without it, use Prometheus (aggregates) and the SIEM (OCSF findings).
- Alerts and mutes (suppressions) need a store-mode worker with alert rules
  (`-alerts`, Helm `store.alerts`). A guard's own store mode serves search
  but not alerting.
- Grants are listed in cluster mode only. A single guard with in-memory
  state does not publish them.
- Route coverage counts runtime ids (not posture or artifact-scan ids) the
  route's profile does not disable. An id measured on a plugin counts only
  when a ready CiguaPlugin reports it or carries the scorecard's detector
  name; detectors named `cigua-*` run in the guard. A plugin the route's
  profile refuses (`spec.detectors.source: admitted`) runs nothing on the
  route, though its CiguaPlugin is ready. Without any CiguaPlugin
  listed, deployment is not checked and the page says so. Ids are filtered
  by the directions the route's protocols carry (MCP: tool calls and
  results; A2A: agent messages; LLM_CHAT: all four). Ids without catalog
  directions apply to every route, and an A2A-only check such as CG-AG-005
  still counts on chat routes, since chat also carries prompts and
  responses.
- The chart syncs advisories for the AI package watchlist
  (`catalog/ai-packages.yaml`) plus `intel.advisoryPackages`
  (`ECOSYSTEM:NAME`, worker `-advisory-packages`). It does not read the
  cluster's inventory (the worker has no Kubernetes access), so list the
  packages your MCP servers launch there, or run
  `cigua intel sync --path` against the source.
- Local inventory (`--inventory`) is a snapshot of the source tree, not a
  running cluster: it has no PolicyReports from the operator, so posture
  comes from the same rules run in the console process.
- Tool calls are counted from the decision log, so they need the findings
  store and guards that record decisions.
- There is no per-page authorization. Restrict who the gateway admits.
