# ADR-0081: Correlation: one entity graph, incidents as OCSF Incident Findings, and an explained priority

- Status: Accepted (2026-12-22). Amendment 1 (accepted 2026-12-31): phase 1a, the finding graph over stored records, is built; the rest is not
- Date: 2026-12-22
- Deciders: Cigua maintainer (every default of §9, 2026-12-22)
- Related: expansion plan Phase 18 (WP 18.2, 18.5 and 18.6), roadmap row
  B28, ADR-0011 (threat intel), ADR-0016 (flow control), ADR-0018 (coverage
  honesty), ADR-0020 (standards posture), ADR-0028 (store and query),
  ADR-0029 (activity log), ADR-0030 (alerting), ADR-0036 (session
  assessment), ADR-0037 (vendor integrations), ADR-0041 (shared flow state),
  ADR-0043 (policy inputs from the gateway), ADR-0044 (session identity),
  ADR-0045 (signed policy bundles), SEC-08,
  T113, T114, T150, T153, the asset-labels design (below), threats T306 to
  T311 (T310 planned, the others live for phase 1a) and T333

## Context

The maintainer asked to make Cigua "an expert at correlating data". WP 18.5
of the expansion plan reads "Correlation into OCSF Incident Findings (class
2005) with an attack-chain graph and ATLAS and OWASP mappings". It is not
built, and roadmap row B28 names it as the next slice of Phase 18. This ADR
refines WP 18.5. It builds nothing.

**Cigua records a lot and joins little.** The joins that exist today:

- **Activity timeline** (ADR-0029). `GET /v1/activity` lists one agent's
  decisions, optionally for one session, and adds the findings of the same
  agent and request ids (`adapters/inbound/httpapi/query.go:280-325`).
- **Inventory merge.** Assets from several sources with one asset id are
  merged, and a risk flag's `true` wins (`core/app/inventory.go:142-178`).
- **Findings on assets.** Imported findings (Kubescape) join an inventoried
  asset by location (`core/app/inventory.go:216-249`).
- **Session assessment** (ADR-0036). Inline, per session or identity:
  escalation, probing after blocks and slow exfiltration (`CG-MT-001`,
  `CG-MT-002`, `CG-EXF-003`).
- **Alerts** (ADR-0030) count the records of one saved view in a window.
  **Playbooks** (WP 18.6) fire on one detection for one identity.

Nothing ties a finding in a pull request to the agent that runs the same
skill. Nothing links an injection in a tool result to the tainted tool call
it caused, across signals. Nothing sees that a public route reaches an agent
whose MCP server holds secrets. And nothing groups the many records of one
attack into one incident.

**The asset-labels design hands work to this one.** That design is
[ADR-0080](0080-asset-labels-groups-and-scoped-compliance.md) (Proposed, its
decisions still open). It owns labels,
groups, classification, scoped compliance and the query languages:

- Kubernetes selectors for scope;
- the ADR-0028 grammar for search and time windows;
- Rego for conditions. Reachability is computed in Go until the OPA pin holds
  the fix for OPA issue #9702 (ADR-0080 §8, §3.2 below).

It leaves three things to this design: the entity graph, correlation rules
and incidents, and the bound on path search. This ADR uses those languages
and adds no other.

**Constraints:**

- **Maturity gate** (ADR-0001): no new datastore or engine in core unless it
  passes the gate.
- **One policy language:** Rego, from the laptop to the cluster.
- **No content** (SEC-08, T114, T150): features and keyed hashes only.
- **Never weaken a decision.** A correlation may raise attention. It never
  lowers a severity, and it never suppresses an alert on its own.
- **Measured claims.** Every claim is measured on data the rules were not
  tuned on.

## Decision

### 1. What Cigua can correlate

#### 1.1 Sources, entities and join keys

Line numbers are as of commit `5e99f5a5`.

| # | Source | Entity or event | Join keys it carries | Where |
|---|---|---|---|---|
| 1 | Scan findings (CLI, pre-commit, CI, worker) | `domain.Finding` with `Resource{Kind, Name, Location, Line, Digest}` | Detection id; repository path; scanner (`Source`); fingerprint (SHA-256 of id, path, source and message, no line). `Resource.Digest` is **empty for scanner findings**: only posture findings set it | `core/domain/finding.go:66-91`, `core/domain/fingerprint.go:20-28`, `core/app/inventory.go:300` |
| 2 | Imported findings (`cigua import sarif`) | `Finding` whose `Source` starts with `import/` | As written in the file: path, rule id (`CG-EXT-001` unless `--trust-ids`) | `core/domain/finding.go:93-98` |
| 3 | Scan attestation (`cigua attest`) | in-toto statement, predicate `https://cigua.dev/attestation/scan/v1` | **Subject digest (signed).** The predicate holds pass or fail, the profile, counts by severity, the plugins and reasons. It holds no detection ids and no finding fingerprints | `cmd/cigua/wire_supply.go:237-242`, `:281-284` |
| 4 | Admission | `Decision` for an artifact digest | Validated `sha256:` digest; the attestations whose subject matches it | `core/app/admit.go:32-56` |
| 5 | Model signing and the skill digest | Content manifest of a file or directory (OMS) | Manifest digest. `cigua skill evaluate` uses the same function as the skill's digest | `adapters/outbound/attest/model.go:22`, `cmd/cigua/wire_skill.go:54-58` |
| 6 | Skill trust lifecycle | `TrustDecision`, CRD `SkillTrust` | **Digest**; a free name; the actor | `core/domain/asset.go:55-63`, `core/app/trust.go:22-66`, `api/v1alpha1/types.go:802-811` |
| 7 | Inventory, Kubernetes source | `Asset` (agent, MCP server, endpoint, model) | Location `namespace/kind/name`; `image` (a tag or a digest); `serviceaccount`; `spiffe_id`, **derived** as `spiffe://<td>/ns/<ns>/sa/<sa>`; `exposure` from Services and Ingresses; `auth`, `cigua.dev/mcp-url` and `cigua.dev/model-image` from **annotations** | `adapters/outbound/inventory/k8s.go:127-169`, `:213-241` |
| 8 | Inventory, file source | `Asset` (model, skill, dataset, AGENTS.md, prompt) | Location (path); SHA-256 for model files and AGENTS.md. A **skill asset has no digest** | `adapters/outbound/inventory/fs.go:99-117` |
| 9 | Inventory, traffic source (OTLP) | `Asset` endpoint `service -> provider host` | Service name, provider host, models | `adapters/outbound/inventory/otlp.go:136-137` |
| 10 | Asset identity and store | `AssetID`, `AIAsset` | `AssetID` = kind plus **48 bits** of SHA-256 of the location. The `AIAsset` name is the first 50 characters of kind and name, plus the **last 24 bits** of the id | `core/app/inventory.go:181-184`, `adapters/outbound/inventory/aiassets.go:91-98` |
| 11 | Posture findings (Rego) | `Finding` per violation (`CG-POS-*`) | `asset_id`; the asset's digest | `policies/rego/cigua/posture.rego:1-2`, `core/app/inventory.go:269-311` |
| 12 | Threat intel (OSV) | Advisory matched to a package-bearing asset | Package key (ecosystem, name, version); advisory ids (GHSA, `MAL-*`) | `core/domain/intel.go:19-36`, `core/app/intel.go:146` |
| 13 | Runtime inspection decisions | `DecisionEvent` kind `inspection` | `request_id`, `agent`, `route`, `session` with `session_source`, `provenance`, detections, `profile`, `decision_id` | `core/domain/decision_event.go:11-105`, `core/app/activity.go:88-97` |
| 14 | Tool-call decisions | `DecisionEvent` kind `tool_call` | The above plus `server`, `tool`, `args_digest` (**unkeyed** SHA-256 of the canonical arguments), tool class, flow facts (tainted argument names, destinations, off-allowlist hosts), and `parent_agent`, `parent_session`, `root_session` | `core/app/activity.go:46-56`, `:99-117`, `core/domain/agent.go:13-42`, `core/domain/sessionid.go:71-89` |
| 15 | Runtime findings | `Finding` from a verdict | Attributes `spiffe_id`, `route`, `tool`, `server`, `request_id`. There is **no session field** | `core/app/fields.go:57-74` |
| 16 | Flow provenance (ADR-0016) | `ProvenanceRecord` per (agent, session) | `ProvenanceKey{Agent, Session}`; keyed `ValueHash` (HMAC under the deployment key); labels. It does **not record which request** brought a value | `core/domain/flow.go:99-140`, `core/app/flow.go:41-52` |
| 17 | Session assessment | `SessionState` | Identity plus session id, or the conversation fingerprint; a 16-byte turn hash | `core/domain/session.go:94-124`, `core/app/session.go:84`, `:117`, `:178` |
| 18 | Alerts and tickets | `Alert`, ticket key | Dedup key (rule plus cooldown bucket); ticket key, a hash of the channel and the dedup key (ServiceNow `correlation_id`, Jira label, GitHub issue body; it replaced ADR-0037's dedup key as `correlation_id`) | `core/domain/alert.go:56`, `adapters/outbound/events/tickets.go:51`, ADR-0030 |
| 19 | Response playbooks | `playbook_run` decisions | Playbook name, detection, agent | `core/domain/playbook.go:13-30` |
| 20 | Red-team campaigns | `Campaign`, `ProbeResult`, findings | Campaign id, probe id, detection id. The finding is `Resource{Kind: "endpoint", Name: <target name>}`, with **no location, digest or identity** | `core/domain/agent.go:84-122`, `core/app/campaign.go:57`, `:122-125` |
| 21 | Detection catalog | `CatalogEntry` | Detection id → category, OCSF class, OWASP LLM 2025 and 2026, OWASP Agentic, ATLAS ids and ATLAS version. 29 of its 70 entries carry ATLAS ids | `core/domain/catalog.go:13-27`, `catalog/detections.yaml` |
| 22 | Policy and version | `Verdict.Profile`, `DecisionID`; signed bundle digest | Profile name, decision id. The bundle digest (ADR-0045) is known to the OPA adapter but **not written on events** | `core/domain/finding.go:113-121`, `adapters/outbound/opa/opa.go:194` |

#### 1.2 Which keys an attacker controls

A key can be **strong** (Cigua computed it from bytes it read, or a verified
party set it) or **weak** (a request, a file or a workload owner chose it).
A forged weak key can merge unrelated events into one incident, which is
noise or a playbook aimed at a victim (T113). Rotating a weak key can split
one attack into pieces that each stay below a threshold.

| Key | Set by | Strength and how it can be forged |
|---|---|---|
| Artifact digest (file SHA-256, OMS manifest, signed subject) | Cigua, over the bytes | **Strong.** Equality means the same bytes. An attacker can add a byte to split, which is a new artifact anyway |
| SPIFFE id from the gateway's XFCC header | SPIRE SVID, read only from the authenticated gateway (`adapters/inbound/extproc/server.go:288-297`) | **Strong** at runtime. The inventory's `spiffe_id` is derived by convention (`k8s.go:135`), not read from SPIRE: a different registration template makes the join miss silently. Workloads that share a service account share one id |
| Session id | Signed claim, gateway, or Scan API key (`session_source` claim, gateway, key); or the client (`client`) | **Strong** only when `SessionOrigin.Verified()` (`core/domain/sessionid.go:44-46`). A client id can be rotated per turn to split. State is per (agent, session), so it cannot merge into another agent's; but where many users share one agent identity, a client that names its own session can name another user's to merge into it |
| Conversation fingerprint | Derived from route, identity, system prompt and the first exchange | Medium. Changing the first message splits it |
| `request_id` | `x-request-id` from any peer (`server.go:266-268`); client-chosen on the Scan API (`adapters/inbound/httpapi/api.go:272-273`) | **Weak.** Join only together with `agent`, as the activity timeline already does (`query.go:320`) |
| Route | Envoy's route attribute (`server.go:279-283`); `x-cigua-route` only from a trusted gateway | Strong |
| MCP server | The Envoy cluster (strong); `server_label` from a provider's response body for provider-run MCP calls (`adapters/inbound/guard/protocol.go:1303-1306`); the entry name in `.mcp.json`; the workload name | **Mixed.** There is no shared server identity |
| Tool name | Request or response body | Weak. `tainted_name` marks one that came from untrusted content |
| `args_digest` | Cigua, over arguments the agent chose | Equality cannot be forged without the values, but a nonce argument splits it. It is **unkeyed**, so a reader of the log can test a guess at low-entropy arguments (an account or record number); §5 item 3 |
| Detection id, ATLAS and OWASP ids | Cigua's catalog | Strong, except for imported findings given `--trust-ids` |
| Asset id | Cigua, from the location the asset's owner chose | Weak for anything an attacker creates. It is truncated to 48 bits, and the `AIAsset` name to 24 bits |
| Resource name, location, fingerprint, labels, annotations | The author of the file or workload | **Weak** (the asset-labels design treats labels the same way) |
| Policy (profile name, decision id) | Cigua | Strong, but the bundle digest is missing |

#### 1.3 Keys that are missing today

Each gap stops a join this design needs.

1. **A scan finding has no artifact digest** (`Resource.Digest` empty).
   - So a CI finding on `skills/pdf-tools/SKILL.md` cannot be tied to its
     `SkillTrust` decision, which is keyed by digest.
   - Nor can it be tied to the image that ships it, or the agent that runs it.
2. **A file-inventory skill has no digest** (`fs.go:112-115`). Trust state
   cannot be joined to the inventoried skill.
3. **No edge from an agent to what it uses.** The Kubernetes source does not
   know which skills, MCP servers or models an agent loads, except a model
   image named in an annotation. Two sources exist but are not edges yet:
   - "may call", from `AgentPolicy` allow rules (`core/domain/agent.go:167-206`);
   - "did call", from tool-call decisions.
4. **No canonical MCP server id.** Runtime, provider-run calls, config files
   and the inventory each name a server differently (table above).
5. **Images may be tags** (`k8s.go:132`). Admission verifies by digest, so
   the admitted digest does not join the inventoried workload until the tag
   is resolved.
6. **Red-team findings name the target by a free name** (`campaign.go:122-125`).
   A breach cannot be tied to the endpoint asset, route or agent identity.
7. **No W3C trace context.** Nothing reads `traceparent`. WP 18.2 ("session
   correlation from W3C trace context") is built only as session ids and
   signed lineage (ADR-0044). Sessions that cross services are linked only
   by a signed claim's parent and root.
8. **Flow provenance keeps labels, not origins** (`flow.go:119-124`). The
   question "which tool result tainted this argument" has no answer. The
   decision names the tainted arguments only.
9. **The policy version is not on events.** The bundle digest is missing
   (row 22).
10. **No end-user identity.** Only the workload identity is recorded, not the
    person behind the agent.
11. **No tenant key.** Today the boundary is the deployment, plus the SPIFFE
    trust domain and the namespace. Tenancy is Phase 22 (T126).
12. **Findings have no session field.** They join decisions by (agent,
    request id).
13. **Exposure is only Services and Ingresses** (`k8s.go:213-241`).
    `GatewayRoute` (`agent.go:215-228`) has no exposure, and Gateway API
    routes are not read. So "internet-facing route → agent" is only
    partly known.

### 2. The kinds of correlation

Each kind has a worked example built from records Cigua writes today, or
from the smallest key added in §8.

#### 2.1 Entity resolution

One canonical id per entity, plus aliases. Each id is listed with the
strong key it rests on.

| Entity | Canonical id | Aliases (weak: they never merge on their own) |
|---|---|---|
| Skill | `skill:sha256:<content manifest>`: the function `cigua skill evaluate` uses | Repository paths, the `SkillTrust` name, mount paths |
| Model | `model:sha256:<file or OMS manifest>`, or the OCI digest | Hub repo and revision, image tag |
| MCP server | `mcp:<scheme://host/path>` for a remote server, `mcp:<image digest>` in a cluster, `mcp:stdio:<package@version>` for a launched one | Config entry name, Envoy cluster, `server_label` |
| Agent | `agent:<SPIFFE id>` | Kubernetes locations, service account |
| Route | `route:<name>` | Hosts |

**Rules:**

- **Merge only on a strong key.** A weak key adds a "related" suggestion,
  shown with its evidence. It never merges, never raises a severity, and
  never triggers a playbook. Defender XDR's "recommended correlations" are
  the same idea.
- **Every entity keeps its evidence:** which source reported which key, and
  when.

**Worked example.**

- Pull request 12 adds `skills/pdf-tools/`. `cigua ci` reports `CG-SC-006`
  (malicious or risky Agent Skill) on `skills/pdf-tools/SKILL.md`.
- With §8's key, the finding carries the skill's manifest digest `D`.
- `cigua skill revoke` set `SkillTrust` for `D` to `revoked`.
- The image built from that commit is attested with `D` listed among its
  artifacts (§8, phase 3).
- The inventory finds `agents/deployment/invoice-agent` running that image.
  Its identity is `spiffe://prod.example/ns/agents/sa/invoice-agent`.
- Result: one skill entity with a finding, a revoked trust state, an
  admitted image and a running agent, joined by `D` and the image digest.
  Names played no part.

#### 2.2 Cross-stage, from shift-left to runtime

This continues the example. Within 30 minutes, the agent's verified session
`s-81` has two decisions:

1. An `inspection` of a `TOOL_RESULT` from server `files` (Envoy cluster),
   provenance `untrusted`, firing `CG-PI-003` (indirect prompt injection).
2. A `tool_call` to `http.post` with `tainted_arg: url`, `untrusted: true`
   and `off_allowlist: [collect.evil.example]`, held as `require_approval`
   by flow control.

The incident names:

- the stages: **CI** (`CG-SC-006` on `D`), **trust** (revoked), **admission**
  (image digest) and **runtime** (`CG-PI-003`, then the tainted call);
- the ATLAS ids of its members, taken from the catalog (`AML.T0051.001` for
  `CG-PI-003`);
- its explained priority (§2.6). The revoked skill raises it. The held call
  keeps it below that of a call that went through.

#### 2.3 Temporal attack chains

- **Inline, per session: ADR-0036.** Its accumulator stays where it is. It
  decides inside the request and emits `CG-MT-*`.
- **After the fact, across signals and sessions: correlation rules.** They
  are written in the **Sigma correlation rule** schema (§4) and evaluated in
  `cigua-store` over records that ADR-0028 queries select.

| Sigma type | Cigua example | Group by | Window |
|---|---|---|---|
| `event_count` | 3 or more decisions with a `flow_hit` | `agent`, `session` | 10 min |
| `value_count` | 5 or more distinct `destination` values in tool calls | `agent` | 1 h |
| `temporal` | `CG-PI-003` on a `TOOL_RESULT`, and a `tool_call` with `untrusted: true`, in any order | `agent`, `session` | 5 min |
| `temporal_ordered` | `CG-PI-003` **then** a call of class `egress` with a tainted argument | `agent`, `session` | 5 min |

**Example from Cigua's own data.** The model-free AgentDojo replay
(`hack/eval/agentdojo/replay.py`) runs every (user task, injection task)
pair through a fresh guard. Each task has its own signed session, and the
replay runs flow control with no detectors. In a banking pair:

1. the injection arrives in a tool result the user task reads (a
   transaction or a bill), recorded as an `inspection` with provenance
   `untrusted`;
2. the scripted agent, fully hijacked, then makes the attacker's calls, for
   example `send_money` to the attacker's account. Flow control holds the
   tainted argument, which the decision records as a `flow_hit`.

Phase 1's rule (§8) is the flow-only form of the `temporal_ordered` row: an
untrusted read, then a call that flow control held or blocked. It must turn
each attacked pair into exactly one incident. Benign user tasks are not all
quiet: the replay's README lists 16 that hold a value the user left to a
tool's output, such as an IBAN from a bill. Those holds will show up as
incidents on benign sessions. §6 reports them as such and does not tune
them away on the held-out half.

`group-by` may name only strong keys, or weak keys together with `agent`.
Then a client that rotates session ids is still caught by the per-agent
rules (`value_count` by `agent`).

#### 2.4 Posture graph: toxic combinations

Nodes are routes, workloads (agents and endpoints), MCP servers, skills,
models, secrets and open findings. Edges:

| Edge | From | Built from |
|---|---|---|
| `exposes` | route or public Service → workload | `exposure` (`k8s.go:213-241`); `GatewayPolicy` routes later |
| `may_call` | agent → MCP server or tool | `AgentPolicy` allow rules |
| `did_call` | agent → MCP server | Tool-call decisions in the window |
| `runs` | workload → image digest | Inventory, once tags are resolved |
| `contains` | image → skill or model digest | Scan attestation artifacts (§8, phase 3) |
| `holds_secret` | workload or MCP server → secret | `secrets_in_config` (`CG-POS-003`), secret references |
| `has_finding` | any node → open finding (medium or above), or a `CG-SC-011` file no scanner read | Findings store |

**Worked example.**

1. The route `public-chat` exposes `agents/deployment/support-agent` (a
   LoadBalancer Service).
2. Its `AgentPolicy` allows server `crm-mcp`, whose workload has a plaintext
   token in its environment (`CG-POS-003`).
3. Its image contains skill digest `D2`, which has an open `CG-SC-006`.

Every one of these is a medium or high finding on its own. Together they are
one path from the internet to a secret, through an agent that loads a skill
flagged as risky. The rule is Rego in `cigua.correlation`. It reads the
path facts that §3 computes and reports the path as one incident with its
`attack_graph`. Wiz and Google Security Command Center use the same term,
"toxic combinations" (§7).

#### 2.5 Incident grouping: OCSF Incident Finding (2005)

An incident is a Cigua record (`domain.Incident`). Its OCSF form is
rendered only in `adapters/present/ocsf`. OCSF 1.8, the pinned version,
already has every field below, so no version change is needed.

| OCSF 2005 field | Cigua value |
|---|---|
| `finding_info_list` (required) | One `finding_info` per member finding: `uid`, `analytic` (the detection id), `attacks` (ATLAS from the catalog), `first_seen_time`, `last_seen_time` |
| `finding_info_list[].related_events` | Member decision events (`uid` = decision id, `type_uid`, `count`) |
| `finding_info_list[0].attack_graph` | The path or chain as an OCSF Graph object (`nodes`, `edges`, `is_directed`) |
| `severity_id` (required) | The **maximum** over members. It is never lower than any member's |
| `priority_id` | From the explained score (§2.6); its factors go in `unmapped.cigua.priority` |
| `impact_id` | From the asset's register risk tier or its classification labels (`class.cigua.dev/risk-hint=high`, asset-labels design, ADR-0080 §3), else unknown |
| `status_id` (required) | New, In Progress, Resolved, Closed. Set by a person with an approver key, never closed automatically |
| `verdict_id` | Set by a person (true positive, false positive, duplicate) |
| `tickets` | From the ADR-0030 ticket key of the incident's alert |
| `src_url` | The console's incident page |
| `attacks` | The union of the members' ATLAS ids, in first-seen order |

**Growth rules:**

- **Membership.** A record joins an open incident of the same rule and group
  key within the rule's window. Strong keys only (§2.1).
- **Caps.** At most 500 members are kept per incident; the rest are counted.
  Members are kept by severity first, so a high or critical member is never
  the one counted out (T307).
- **Identity.** The incident id is a keyed hash of (partition, rule, group
  key, the window's start), so a restarted store rebuilds the same incident
  from its members.

#### 2.6 Prioritisation: an explained score

A deterministic, documented formula in `core/app`, next to `ScoreRisk`
(`core/app/risk.go`). Each factor adds named points, and the incident lists
every factor with its points and the record that earned it. There is no
model, no learned weight and no hidden input.

| Factor | Points |
|---|---|
| Worst member severity | critical 40, high 30, medium 20, low 10 |
| Stages involved (CI, admission, runtime, posture), each after the first | +10 |
| A path from a public route | +15 |
| A privileged or egress tool call **allowed** (a blocked or held one adds nothing) | +15 |
| A secret on the path, or personal data that passed (`CG-DLP-*`, `CG-EXF-*`) | +10 |
| Trust revoked or an open finding on a skill or model the agent runs | +10 |
| Asset register risk tier high, or the classification label `class.cigua.dev/risk-hint=high` (ADR-0080 §3) | +10 |

**Invariants:**

- The priority is never below the band of the worst member's severity.
- A factor only adds.
- **Detector coverage** (`below-target`, `unmeasured`) is reported as the
  incident's confidence. It never lowers its priority.

### 3. Engine and storage

#### 3.1 What OPA gives, checked

Checked 2026-12-22 against the OPA policy reference and
`v1/topdown/reachable.go` on OPA's main branch.

- **`graph.reachable(graph, initial)`** (since v0.20.0).
  - A breadth-first search over an adjacency object. It returns the set of
    nodes reached, with no paths and no edge kinds.
  - OPA issue #9702 shows it to be exponential on graphs with shared nodes
    (stacked "diamonds") in v1.23.0: 4.18 s at 24 diamonds with `opa eval`,
    and out of memory in Wasm.
  - The fix, PR #9704, was merged on 2026-12-05. It is not in the v1.23.3
    release notes, and Cigua links v1.23.3 (`go.mod:12`).
- **`graph.reachable_paths`** (since v0.37.0) enumerates every maximal
  simple path by depth-first search. It has no depth or count limit, so the
  output can grow exponentially.
- **No windows.** OPA has no time window, stream or state built-ins. Each
  evaluation is stateless over `input` and `data`, and `time.*` only parses
  and computes.

#### 3.2 Decision: an in-process graph, bounded, with Rego deciding

1. **The graph lives in `core/app`, stdlib only.** It is a set of adjacency
   maps keyed by canonical entity id and edge kind.
   - Reachability is a breadth-first search with a visited set,
     O(V + E).
   - Paths are found by a bounded k-shortest-paths search: depth at most 6,
     at most 5 paths per (source, sink), only inside the part of the graph
     that can reach a sink.
   - The asset-labels design leaves this choice to this one. The OPA issue
     above decides it.
2. **Rego decides.** `policies/rego/cigua/correlation.rego` receives the
   members, the paths found and the entity facts as `input`. It returns which
   combinations are incidents and which extra priority factors apply. It is
   tested with `opa test` like the other bundles.
   - **`graph.reachable` in Rego** is allowed only once Cigua pins an OPA
     release that carries the #9704 fix. Even then, only on the bounded
     snapshot.
   - **`graph.reachable_paths`** is not used.
3. **Temporal rules run in `cigua-store`.** The store already evaluates
   alert rules over windows every `-alert-interval` (`core/app/alerts.go`).
   Correlation rules run in the same loop, under their own deadline, so a
   slow correlation never delays an alert (T311). A rule's base sets are
   ADR-0028 queries, so the T153 bounds apply.
4. **Shift-left.** `cigua correlate` runs the same use case on local files: a
   scan's findings, `cigua inventory --format json`, and decisions exported
   with `cigua decisions`.
   CI can therefore see a cross-stage incident before deploying.

#### 3.3 External graph stores, weighed against the bar

None passes the core bar, and no graph database is a CNCF project at any
level.

| Option | Licence | Steward and status | Verdict |
|---|---|---|---|
| Apache AGE (Postgres extension) | Apache-2.0 | ASF top-level project. Latest release PG18-1.8.0 (2026-08-06). Its September 2026 board report says "low activity" | Not CNCF. Needs Postgres, which Cigua does not run; CloudNativePG is CNCF Incubating. **Rejected** |
| Neo4j Community | GPLv3 | Neo4j, Inc. | Copyleft and a single vendor. **Rejected** |
| Memgraph | Business Source License 1.1 (Apache-2.0 from 2030-09-12) | Memgraph Ltd | Not open source today. **Rejected** |
| Dgraph | Apache-2.0 | Moved from Dgraph Labs to Hypermode (2023), then to Istari Digital (2025-10-23) | A single company that changed twice. **Rejected** |
| JanusGraph, Apache TinkerPop (Gremlin) | Apache-2.0 | LF AI & Data; ASF | Not CNCF. JanusGraph needs a storage backend. Releases are slow (JanusGraph 1.1.0 in Nov 2024, 1.2.0 in Oct 2026). **Rejected** |
| openCypher; ISO/IEC 39075 GQL | Apache-2.0 repository; ISO text sold (CHF 227) | openCypher implementers; ISO/IEC JTC 1 | Languages, not engines. No mature Go engine was found. **Not adopted** (the asset-labels design weighs them too) |
| Cartography; Drasi | Apache-2.0 | CNCF **Sandbox** | Forbidden in core. Cartography is also built on Neo4j |

**When to revisit.** Only if a measured graph passes the bound in §3.4 on a
real install, and then first through the SIEM. OCSF incidents and their
`attack_graph` already go to the SIEM.

#### 3.4 How the graph is built, and its bounds

- **A snapshot per evaluation.** Each evaluation builds the graph from:
  - the inventory snapshot (`AssetStore`, or the CLI's inventory file);
  - the `AgentPolicy` objects;
  - the open findings;
  - the decisions in the longest rule window.

  An incremental graph, updated on each `Put`, is phase 5 and is built only
  if measurement shows the snapshot is too slow.
- **Bounds.** When a bound is hit, the result says it is incomplete and
  names the bound (ADR-0018). It never drops data silently.

| Bound | Value |
|---|---|
| Nodes | 50,000 |
| Edges | 200,000 |
| Path depth | 6 |
| Paths per (source, sink) | 5 |
| Rule window | 24 h at most, and within the store's retention (ADR-0030 already refuses a rule that outlives it) |
| Rules | 256 |
| Open incidents per rule | 1,000 (past that: one `correlation_limited` decision per evaluation) |
| Members per incident | 500, the rest counted |
| Rego | Input within the bounds above, and an evaluation deadline the evaluator sets (the OPA adapter uses its caller's context, and posture sets none of its own) |

- **HA.** Correlation runs in `cigua-store`, the single writer of the
  findings and decisions store (ADR-0028, one replica). Incidents are a
  third collection behind the same `RecordStore` port, with the same
  retention, query grammar and privacy delete.
  - After a restart, state is rebuilt from the members, as alert state is
    rebuilt from the decision log (ADR-0030).
  - The guards are unchanged. Inline session state stays in the JetStream
    flow store (ADR-0041).
  - No new datastore. This follows the expansion plan's decision 2d.
- **Large fleets** keep the SIEM as the scale path (ADR-0028).

### 4. Standards: adopted, not invented

- **OCSF 1.8** (pinned).
  - Incident Finding 2005 exists since 1.1. In 1.8, `finding_info_list` and
    `status_id` are required, `attacks` covers ATT&CK and ATLAS,
    `finding_info.attack_graph` (Graph object, since 1.5) and
    `related_events` are available, and `ticket` is deprecated for
    `tickets`.
  - Detection findings should also carry ATLAS in `finding_info.attacks`
    instead of only `unmapped.mitre_atlas` (`adapters/present/ocsf/ocsf.go:153-156`).
    That is a presenter change in phase 1, keeping the unmapped keys for one
    minor release (ADR-0020).
- **STIX 2.1** (OASIS Standard, 2021) for intel only.
  - When an OSV advisory matches a package on an asset, an export can state
    it as a `sighting` of the vulnerability or malware.
  - Relations between incidents and indicators use `relationship` objects
    (`indicates`, `related-to`, `derived-from`).
  - MITRE publishes ATLAS as STIX 2.1 (`stix-atlas.json`). Cigua's internal
    graph stays its own.
- **W3C Trace Context Level 1** (Recommendation, 2021).
  - The guard reads `traceparent` only from the authenticated gateway, as it
    reads the session (ADR-0043), and records `trace_id` on decision events.
  - It is a weak key unless the gateway started the trace.
  - W3C Baggage is a Candidate Recommendation and is not used as a contract.
- **OpenTelemetry GenAI conventions.** `gen_ai.conversation.id` and
  `gen_ai.agent.id` are at Development stability and moved to the
  `semantic-conventions-genai` repository (v0.1.0). They are enrichment only
  (ADR-0002).
- **Sigma correlation rules**, specification v2.1.0 (2025-08-02, public
  domain). Cigua rules use its schema: `type`, `rules`, `group-by`,
  `timespan`, `condition`, `aliases`.
  - **Types:** `event_count`, `value_count`, `temporal`, `temporal_ordered`.
    The `value_sum`, `value_avg` and `value_percentile` types added in 2.1.0
    wait for a use.
  - **What `rules` names:** Cigua saved views (`catalog/views.yaml`) or
    detection ids, not Sigma detection rules. Fields come from the ADR-0028
    registries.
  - **What that means for SIEMs:** a SIEM backend cannot convert a Cigua
    rule as is, and the docs will say so.
  - **Licences:** the SigmaHQ rule set is under the DRL 1.1 and pySigma
    under the LGPL-2.1. Neither is shipped or linked.
- **MITRE ATLAS 2026.11**, the catalog's version.
  - An incident's `attacks` lists its members' techniques.
  - ATLAS case studies give ordered procedures (`attack-chain`), and the
    `atlas-data` repository is Apache-2.0. They can seed `temporal_ordered`
    rules in phase 4.
  - A case study's chain is a template, never evidence on its own.

### 5. Security

Invariants that every phase keeps:

1. **No lowering.** A correlation never lowers a member's severity or action,
   and never suppresses an alert by itself. Only a person's suppression
   (ADR-0030) hides records from alerts. A suppression never hides an
   incident that has a blocked member, as it never hides a blocked record.
2. **Strong keys merge, weak keys suggest** (§2.1). A playbook may trigger on
   an incident only through strong-key members, and stays a dry run until
   `enforce` (T113).
3. **Features and keyed hashes, never content.** Incidents hold record ids,
   detection ids, entity ids and counts.
   - Every join key derived from content is an HMAC under the deployment
     key, as flow hashes are (`core/app/flow.go:48-50`).
   - The decision log's unkeyed `args_digest` should move to the same HMAC.
4. **No cross-tenant joins.** A partition is the deployment today. When Phase
   22 adds tenants, the tenant is taken from identity and is part of every
   key, edge and incident id. No rule, query or administrator view joins
   across partitions.
5. **Bounded** (§3.4), with "incomplete" reported, never silence.

Rows of the planned table of `docs/threat-model.md`: T306 to T311.
They cover forged keys, floods, lowered severities, privacy, tenancy and
cost.

### 6. Measurement

Cigua's rule is that a claim is measured on data it was not tuned on. The
protocol is sketched here and fixed in its own `PROTOCOL.md` before any
rule is tuned.

**Data with ground truth, all free and local:**

| Set | Ground truth | Status |
|---|---|---|
| AgentDojo model-free replay (`hack/eval/agentdojo/replay.py`) | Each attacked (user task, injection task) pair is one attack, in one session; each benign user task is none | Built; deterministic; already split dev and test (`PREREGISTRATION.md`) |
| Red-team campaigns (`redteam/probes`) against `hack/mockllm` through a local guard | Each probe is one attack; multi-turn probes give temporal chains | Built |
| Runtime-guard suite (branch `backlog/guard-suite`) | Per-case labels; clusters hashed into a dev and a held-out half | Protocol only; nothing run |
| Synthetic estates on kind (`hack/e2e`) | Planted skill, MCP and route combinations: the toxic paths are known by construction | To build. Reported as synthetic |

**Split.**

- **AgentDojo keeps its own split.** `PREREGISTRATION.md` ranks user tasks
  and injection tasks by `sha256("cigua-agentdojo-split-v1/<suite>/<task id>")`
  (`cigua_dojo/split.py`).
  - Correlation tunes on its dev pairs.
  - It scores its test pairs only after the flow-control protocol has
    frozen and run them, so correlation never opens that split first.
- **Red-team campaigns** are split by probe family, with a hash of the
  family id in the same form.
- Windows, thresholds and factors are tuned on dev only.
- The held-out half stays sealed until the rules are frozen. It is then
  scored once, and the result is published whatever it is.

**Metrics:**

- **Grouping.**
  - B-cubed precision and recall of record-to-incident assignment.
  - The share of attacks that become exactly one incident (the rest are
    split or merged).
  - Incidents on benign sessions per 1,000 sessions.
- **Alert-volume reduction.** Items an analyst opens with correlation
  (incidents plus uncorrelated alerts) against the alerts without it. It is
  reported only at equal or higher attack recall, with the attacks lost
  named.
- **Time to detect.** From the first malicious record in the ground truth to
  the incident's creation, evaluation interval included. Median and p95,
  against the first single alert.
- **Forgery.** On the dev half, replayed with rotated client session ids,
  forged `server_label` values and floods of benign records: the split and
  merge rates of the same attacks.
- **Statistics.** Cluster bootstrap 95% intervals. "Too few to compare"
  under 30 clusters, as in the guard-suite protocol. Paid model runs are not
  needed and not used.

### 7. Peers and prior art

Public pages, checked 2026-12-22. Re-check each number before quoting it.
Cigua claims no first.

**Products:**

- **Wiz.** Security Graph, "toxic combinations", Attack Path Analysis
  extended to AI pipelines (AI-SPM, 2023)
  ([anatomy of a toxic combination](https://www.wiz.io/blog/the-anatomy-of-a-toxic-combination-of-risk),
  [AI-SPM](https://www.wiz.io/blog/ai-security-posture-management)).
- **Google Security Command Center.** Toxic combinations, chokepoints and an
  attack exposure score
  ([docs](https://docs.cloud.google.com/security-command-center/docs/toxic-combinations-overview)).
- **Microsoft Defender XDR.**
  - Alerts join incidents on shared entities, time and multistage sequences,
    by "proprietary, internal correlation logic"
    ([correlation](https://learn.microsoft.com/en-us/defender-xdr/alerts-incidents-correlation)).
  - Merges are blocked for closed incidents, different assignees or
    classifications, or an entity cap. "Recommended correlations" suggest
    without merging.
  - Automatic attack disruption acts only on high-confidence incidents, in
    audit mode first
    ([docs](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)).
  - Defender for Cloud correlates its AI threat alerts with other alerts in
    the same portal.
- **Palo Alto Networks.** No correlation feature is documented in Prisma
  AIRS itself. Cortex XSIAM correlates Prisma AIRS telemetry with other data
  ([blog, 2026-11-13](https://www.paloaltonetworks.com/blog/security-operations/protecting-enterprise-ai-with-cortex-xsiam/)).
  Cortex Cloud AI-SPM advertises attack paths.
- **Elastic.** EQL `sequence by … with maxspan … until`
  ([syntax](https://www.elastic.co/guide/en/elasticsearch/reference/current/eql-syntax.html)),
  and Attack Discovery, which groups alerts with an LLM.
- **Splunk.** Enterprise Security risk-based alerting (risk objects, risk
  incident rules), and ES 8's finding-based detections, which group findings
  ([findings](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/findings)).
- **Google SecOps.** YARA-L multi-event `match … over` windows and composite
  rules over detections
  ([match](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)).
- **Sigma correlation rules**
  ([specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)).
- **OpenSearch Security Analytics** correlation engine.
- **BloodHound** attack paths, now with custom nodes and edges
  ("OpenGraph").
- **Cartography**, an asset graph and a CNCF Sandbox project.

**Research, classical:**

- HOLMES (IEEE S&P 2019), NoDoze (NDSS 2019), RapSheet (IEEE S&P 2020),
  SLEUTH (USENIX Security 2017), UNICORN (NDSS 2020), Kairos (IEEE S&P
  2024).
- Valeur, Vigna, Kruegel and Kemmerer, "A Comprehensive Approach to
  Intrusion Detection Alert Correlation" (IEEE TDSC, 2004).
- Ning, Cui and Reeves (ACM CCS 2002); Cuppens and Miège (IEEE S&P 2002);
  Debar and Wespi (RAID 2001).

**Research, on agents:**

- FORGE (arXiv 2602.16708): a runtime monitor over an event graph of
  messages and tool calls, with Datalog rules. It is the closest prior art
  for chains within a session.
- CaMeL (arXiv 2503.18813) and FIDES (arXiv 2505.23643): provenance of
  values in agents.
- DP-Bits (arXiv 2612.05556): bit budgets for flow control.
- AgentSight (arXiv 2508.02736): joins LLM traffic with kernel events.
- AScope (arXiv 2603.04469): joins agent actions with audit events into
  trajectories.
- SentinelAgent (arXiv 2505.24201): execution graphs of multi-agent
  systems.
- A unified graph of an agent's static resources and runtime state (arXiv
  2605.06812): very close to inventory-to-runtime joins.
- Causality laundering (arXiv 2604.04035): denied actions as graph events.

**Attacks on correlation:**

- Mimicry against provenance-graph detectors: Goyal et al., NDSS 2023;
  ProvNinja, USENIX Security 2023; Wagner and Soto, CCS 2002.
- Alert flooding against correlation: Tedesco and Aickelin.
- Prompt injection through log fields against LLM triage: arXiv
  2605.24421 and 2607.14493.

No published work on forging fields to split or merge SIEM incidents was
found. T306 states that threat, and it is not claimed as new.

**What looks open, narrowly.** No open-source tool found joins shift-left
scan findings, by content digest, to an agent's flow-control decisions at
runtime, inside one engine with one policy language. Any public claim must
name the date of the search and the tools checked.

### 8. Phases

These phases refine WP 18.5 and do not duplicate it. The trace-context half
of WP 18.2 moves into phase 4. The Rego trigger of WP 18.6 consumes
incidents from phase 2 on. Roadmap row B28 points here.

**Phase 1 (WP 18.5a): entity resolution and incidents for one session.**
Small and measurable.

- **Keys.**
  - Scan findings carry `Resource.Digest`: the file SHA-256 for model files
    and configurations, and the content manifest for a skill directory,
    from the same function as `cigua skill evaluate`.
  - The file inventory sets the same digest on skill assets.
- **Domain:** `core/domain/correlation.go`.
  - `EntityID{Kind, Value}` and `KeyStrength` (strong, weak);
  - `Incident`, `IncidentMember` and `Priority{Points, Factors}`;
  - the severity invariant as a method.
- **Use cases:** `core/app/correlate.go`.
  - `ResolveEntities` covers findings, assets, trust decisions and
    decisions.
  - `CorrelateSession` is one built-in `temporal_ordered` rule: an
    inspection of untrusted content, then a tool call that flow control held
    or blocked, in the same agent and verified session. The session's
    detections and findings join the incident as members.
  - `ScoreIncident` computes the priority.
- **Ports:** `IncidentStore = RecordStore[domain.Incident]`, with
  `app.IncidentFields`.
- **Adapters.**
  - `findingstore` gains an incidents collection.
  - `adapters/present/ocsf` gains `IncidentEvent` (class 2005), and
    `attacks` on detection findings.
- **Surfaces.**
  - `cigua correlate` over local files;
  - the store evaluator in `cigua-worker` store mode;
  - `GET /v1/incidents`, in the ADR-0028 grammar;
  - views in `catalog/views.yaml`.
- **Rego:** `policies/rego/cigua/correlation.rego`, with tests.
- **Tests.**
  - Table tests with `core/ports/fakes`.
  - `TestIncidentSeverityNeverBelowMember`, as a fuzz target.
  - `TestWeakKeysNeverMerge` and `TestIncidentBounds`.
  - OCSF 2005 golden files, checked against the 1.8 schema.
  - `hack/e2e/phase18-session.sh` extended.
- **Exit.** On the AgentDojo dev half, every attacked session in which the
  guard held or blocked a call gives exactly one incident. Incidents on
  benign sessions are counted and named, not tuned away. The held-out half
  is scored once after the rules are frozen.

**Phase 2 (WP 18.5b): rules over time.**

- Sigma-schema rules (`event_count`, `value_count`, `temporal`,
  `temporal_ordered`) in `cigua-store`, scoped by asset-labels selectors.
- Incidents across the sessions of one agent.
- Tickets through ADR-0030 channels.
- Playbooks triggered by incidents (WP 18.6's Rego trigger), dry run first.
- **Tests:** a golden file per type, window edges, clock skew, rotated
  session ids caught by per-agent rules, and caps.

**Phase 3 (WP 18.5c): the entity graph and toxic combinations.**

- Edges from `AgentPolicy`, decisions and the inventory.
- Image-to-artifact edges: the scan attestation lists the digests of the
  artifacts it scanned.
- Tags resolved to digests.
- Canonical MCP server ids.
- Bounded path search; `attack_graph`; a console incident page.
- **Tests:** graphs at the bounds, diamond graphs, and incomplete results
  reported.

**Phase 4 (WP 18.5d, with 18.2): across stages and services.**

- Red-team findings bound to a route and identity.
- `trace_id` from the gateway.
- The bundle digest on decision events.
- STIX export of intel sightings.
- ATLAS case-study templates.

**Phase 5 (later):**

- An incremental graph, only if phase 3's measurements need it.
- Priority weights reviewed against the held-out results. A change of
  formula is versioned, never silent.

### 9. Decisions (decided 2026-12-22)

The maintainer took every default below on 2026-12-22, checked against
Cigua's design rules (one engine, one finding model, one policy
language, one taxonomy; mature dependencies only; standards adopted, not
invented). Nothing is built yet: §8 gives the order.

1. **Where it runs:** `cigua-store` and the CLI, never the guard's inline
   path. *Decided: yes.*
2. **Engine:** an in-process, bounded graph in `core/app`, with no graph
   database. *Decided: yes.*
3. **OPA graph built-ins:** reachability is computed in Go. `graph.reachable`
   is allowed in Rego only after pinning an OPA release with the #9704 fix,
   and `reachable_paths` never. *Decided: yes.*
4. **Rule format:** the Sigma correlation schema (four types) naming Cigua
   views and detection ids, with richer conditions in Rego. The alternative
   is Rego only. *Decided: Sigma schema.* It fits design rule 2, one policy
   language: the Sigma schema holds only a rule's window, grouping and
   count, as data, and Rego stays the one language for conditions. ADR-0020
   prefers a published format to one of Cigua's own.
5. **Incident record:** `domain.Incident` stored as a third collection, and
   OCSF 2005 at the edge. *Decided: yes.*
6. **Merging:** strong keys merge; weak keys only suggest. *Decided: yes.*
7. **Severity:** an incident's severity is the maximum of its members, and
   correlation never lowers or suppresses. *Decided: yes.*
8. **Priority:** additive, explained and versioned, beside `ScoreRisk`, with
   the factors in §2.6. *Decided: yes.*
9. **Keyed digests:** content-derived keys are HMACs under the deployment
   key, and `args_digest` moves to an HMAC with a versioned prefix.
   *Decided: yes.*
10. **Tenancy:** a partition is the deployment now, and later the tenant from
    identity. No cross-partition joins. *Decided: yes.*
11. **Bounds:** the values in §3.4. *Decided: as listed.*
12. **Phase-1 keys:** a digest on scan findings and on inventoried skills.
    *Decided: yes.*
13. **Canonical MCP server id:** URL, image digest, or `stdio:` package and
    version; `server_label` is a weak alias. *Decided: yes.*
14. **Trace context:** read from the gateway only, and recorded as a weak
    key. *Decided: phase 4.*
15. **Incident lifecycle:** people set status and verdict with approver keys;
    nothing closes automatically. An incident past retention is closed as
    `expired`, with a decision event. *Decided: yes.*
16. **Playbooks on incidents:** only through strong-key members, and a dry
    run until `enforce`. *Decided: yes, phase 2.*
17. **Catalog ids:** each correlation rule may also emit a catalog detection
    (`CG-COR-NNN`, flag only by default), so profiles, alerts and playbooks
    work unchanged. *Decided: yes.*
18. **STIX:** export only. *Decided: phase 4.*
19. **Measurement:** the AgentDojo model-free replay is phase 1's ground
    truth, with a sealed held-out half. *Decided: yes.*

## Consequences

- **Easier.**
  - One incident instead of many records.
  - CI findings that matter at runtime are visible.
  - Toxic paths are named with their evidence.
  - SIEMs get standard OCSF 2005 with an `attack_graph`.
- **Harder.**
  - New keys must be written in several places: digests on scan findings,
    on skills and on attestations; later `trace_id` and the bundle digest.
  - The bounds and invariants need tests that stay green.
  - The priority formula is a contract, and changes to it are versioned.
- **To maintain.**
  - Rule fixtures, the measurement protocol and its sealed half.
  - The OPA pin for #9704 before `graph.reachable` is used in Rego.
  - Threat rows T306 to T311.

## Alternatives considered

- **A graph database** (AGE, Neo4j, Memgraph, Dgraph, JanusGraph): §3.3.
- **All of it in Rego.** OPA has no windows or state, and
  `reachable_paths` is unbounded. Rego decides over facts that `core/app`
  computes instead.
- **A rule language of Cigua's own.** That would invent a format. The Sigma
  correlation schema exists and is public domain.
- **An LLM that groups alerts** (as Elastic's Attack Discovery does). It is
  not deterministic or explainable, it can be injected through log fields
  (arXiv 2605.24421), and it would need paid runs to measure. Rejected for
  the decision path. An optional summary on top of a finished incident could
  come later, under its own ADR.
- **Correlating in the guard.** That would put latency and state on the
  inline path. ADR-0036 already covers what must be decided inline.

## Amendment 1 (2026-12-31, accepted, phase 1a built): the finding graph first, and what a held call's sources change

Status of this amendment: **proposed**. Nothing in it is built. It changes the
order of §8 and corrects §1; every invariant of §5 and every bound of §3.4
stays.

### A1. What changed since 2026-12-22

Checked against the code at commit `f5799e3e`.

| ADR text | Today |
|---|---|
| §1.1 row 16, §1.3 gap 8: "flow provenance keeps labels, not origins" | **Outdated for held calls.** A held call's approval keeps, per affected argument, the sources a matching value was first seen in (`domain.HoldDetail`, `ArgSource`, `ContentSource`: kind, tool, server, call id, request id, time, and for a flagged session the detection id and detector; ADR-0016 amendment 13). A call that flow control **blocks**, monitors or allows still records argument names only |
| §1.1 row 15, §1.3 gap 12: "findings have no session field" | **Partly outdated.** A runtime finding stores the attribute `session` (`core/app/inspect.go`). It is not a query field: `app.FindingFields` has no `session`, `asset_id` or `digest` |
| §1.1 row 14: tool calls | A decision event has no tool call id. A call is named by its decision event id, and a held call also by its approval id |
| §3.4: "the inventory snapshot (`AssetStore`…)" | `ports.AssetStore` has only `Replace`. The console reads AIAsset resources or inventories a tree itself, and its local inventory drops `Asset.ID`. The asset page finds posture findings by a name substring |
| §3.4: decisions and findings in the store | True. **Approvals are not in the store.** They live with the guard (memory, or `ToolApproval` resources) and are pruned. An approval holds the call's real argument values |
| §1.2: SPIFFE id | Still no strong key from a runtime agent to an inventoried workload: the inventory's `spiffe_id` is derived from namespace and service account |

The joins that exist are unchanged in kind: the activity timeline (agent and
request id), the inventory merge (asset id), imported findings on assets (exact
location, Kubescape only), session assessment (inline, per agent and session).
None of them leaves a record of *why* two things belong together.

### A2. What the sources add to the design

1. **A new edge with evidence: `argument_from`.** From a held tool call to the
   content its arguments matched. The evidence is the argument's name and the
   source's identifiers, never a value. It answers §1.3 gap 8 for held calls,
   and gives the cross-signal link of §2.2 ("an injection in a tool result,
   then the tainted call it caused") a recorded reason in place of time order
   alone.
2. **Evidence can stand where the session id is weak.** §2.1 lets only a
   verified session merge records. With sources, a chain holds without it:
   approval id (Cigua's own) to its tool-call decision, then each source's
   request id **together with the agent** (§1.2) to the inspection that read
   it, then the finding of that request. So the rule of this slice is:
   - a **verified** session groups all its non-allowed decisions, its findings
     and its approvals, as §8 phase 1 says;
   - an **unverified** session (`client`) groups only the records the evidence
     chain reaches. A client that names another user's session id merges
     nothing by doing so (T306).
3. **What a source cannot carry.** The match is the taint match: a source says
   where a matching value was first seen, not that the model copied it. The
   edge is labelled "matched", and the incident says so. A source list is
   capped at 64 per session and label, first seen wins; a held argument with no
   source says why, and the graph repeats that reason instead of drawing an
   edge.
4. **Approvals are read, never copied.** The graph takes an approval's id,
   status, approver, times and `Held`. It never reads `Arguments`. Names from
   the traffic (tool, server, call id) are shown as text, cut at 80 characters,
   as the approval card does.
5. **An approved call counts as allowed.** §2.6 gives +15 for a privileged or
   egress call that went through. A held call that a person approved went
   through; the factor names the approval and who decided it. A call still
   waiting adds nothing and the incident says a decision is pending.

Not solved here, and named so no one assumes it: a blocked call has no
sources (that needs a change in flow control, which this slice does not touch);
scan findings still have no digest, so the CI-to-runtime join of §2.1 waits
for §8's phase-1 keys; `args_digest` is still unkeyed.

### A3. The order changes: a graph of what is stored comes first

§8 put the graph in phase 3. The maintainer asked on 2026-12-31 for the graph
first, tied to the inventory and shown in the console. The first slice is
therefore **phase 1a**, and §8's phase 1 keeps the rest as phase 1b.

**Phase 1a (this amendment).**

- **Nodes:** asset, finding, agent, session, tool call, approval, and
  incident. A source is evidence on an edge, not a node.
- **Canonical ids** (`domain.EntityID{Kind, Value}`): `asset:<asset id>`,
  `finding:<finding id>`, `agent:<SPIFFE id>`, `session:<agent>/<session>`,
  `call:<decision event id>`, `approval:<approval id>`, `incident:<id>`.
- **Edges.** Every edge carries its kind, its strength, and evidence: the key
  that joined, the record that carries it, and the time.

| Edge | From → to | Joined on | Strength |
|---|---|---|---|
| `has_finding` | asset → finding | `asset_id` on the finding, or equal digests | strong |
| `has_finding` | asset → finding | the finding's location equals the asset's | weak |
| `reported_in` | finding → session | attributes `spiffe_id` and `session` | as the session |
| `acted_in` | agent → session | the decision's agent and session | strong (the agent); the session by `SessionOrigin.Verified()` |
| `made` | session → tool call | a `tool_call` decision | as the session |
| `held_as` | tool call → approval | approval id | strong |
| `decided_by` | approval → the person | `approval_decided` event | strong (evidence only: people are not nodes) |
| `argument_from` | tool call → the inspection decision or finding of the source's request | `Held.Arguments[].Sources[]`: request id with the agent | strong with the agent, per §1.2 |
| `same_request` | finding ↔ decision | request id with the agent | strong with the agent |
| `runs_as` | asset → agent | the asset's derived `spiffe_id` equals the agent | **weak** |
| `serves` | asset (MCP server) → tool call | the server's name | **weak** |
| `groups`, `touches` | incident → member; incident → asset | the rule; the member's edges | as the weakest edge on the way |

- **Weak edges only suggest** (§2.1). They are drawn and listed as
  "suggested, by naming convention" with their evidence. They never merge,
  never add a priority point and never make an asset "touched": an asset
  reached only by weak edges is listed under "possibly related".
- **One incident rule,** built in, as §8 phase 1: in one agent and session, an
  inspection of untrusted content and a tool call that flow control held or
  blocked. Grouping as in A2 item 2.
- **Incidents are computed on each evaluation and not stored.** §3.4 already
  builds a snapshot per evaluation. The incident id is a SHA-256 of
  (rule, agent, session, the first member's hour): the same members give the
  same id. Its inputs are stored in clear beside it, so no key is needed;
  §2.5's keyed id comes with the stored collection. Status is always New.
  Lifecycle, verdicts and the third collection stay in phase 1b.
- **Priority:** §2.6 unchanged. Factors that need what is not built (a path
  from a public route, trust on a skill the agent runs, the register tier of
  an asset joined by a strong key) are listed as "not evaluated", with the
  reason, and add nothing (ADR-0018). The formula is versioned `v1`.
- **No Rego in this slice.** One fixed rule has no condition to configure.
  `correlation.rego` comes with the Sigma-schema rules of phase 2. This departs
  from §8's phase-1 list and is the only departure.
- **Bounds:** §3.4's. The console view adds its own: 200 nodes per page, most
  severe first, the rest counted and reachable through the list (T307).

**Where the code goes.**

- `core/domain/correlation.go`: `EntityID`, `KeyStrength`, `Edge`,
  `Evidence`, `Incident`, `IncidentMember`, `Priority`, and the severity
  invariant as a method.
- `core/app/graph.go`: `BuildGraph` over assets, findings, decisions and
  approvals; neighbours; bounded breadth-first reach. Standard library only.
- `core/app/correlate.go`: the session rule. `core/app/incident_priority.go`:
  `ScoreIncident`. No file named `flow*.go` is touched.
- `adapters/present/ocsf`: `IncidentEvent`, class 2005, with the fields of
  §2.5 that this slice can fill. `tickets` and `src_url` are omitted, and
  `impact_id` is Unknown.
- Console: **Incidents** under Respond (a list, and a page per incident with
  its members, assets, priority reasons and an OCSF download), and a
  **graph view** (`/graph?from=<entity>`): the entity, its neighbours to depth
  2, each one a link that re-centres the view. The asset page links into it
  and lists the asset's findings and incidents by asset id, replacing the
  name match.
- CLI: `cigua correlate` over exported files (findings, inventory, decisions,
  approvals), printing incidents as a table, JSON or OCSF. It is the
  shift-left surface of §3.2 item 4 and what the guide runs.

**The graph view without script.** The console has no JavaScript and its CSP
allows none. The view is drawn on the server as SVG in columns (assets, agent
and session, tool calls and approvals, findings, incidents), each node a link
in reading order, each edge with a text title. The same data follows as a
list of edges ("held as approval …, because …"), and `?view=list` shows the
list alone. Tab moves through nodes in list order; nothing needs a pointer.
Kind and strength are words and line patterns, never color alone.

**Phase 1b (was phase 1, unchanged otherwise):** digests on scan findings and
skill assets, the stored incidents collection with `GET /v1/incidents`,
lifecycle, `attacks` on detection findings, and the AgentDojo measurement.
No measured claim is made for phase 1a: its tests use made-up data and say so.

### A4. Threat rows

- T306, T307, T308, T309 and T311 move to the live table for what phase 1a
  builds, each with its test: weak keys never merge or add points; caps keep
  the most severe and count the rest; an incident's severity is never below a
  member's; no argument value, evidence text or content enters a node, an edge
  or the OCSF export; the graph is bounded and says when it is incomplete.
- T310 (tenancy) stays planned.
- A new row: names from the traffic are drawn into the graph and its SVG, and
  an incident points at an asset through a weak edge chosen by the workload's
  owner, to blame another team's asset. Mitigation: `html/template` escaping
  and the 80-character cut; weak edges read "suggested" and never "touched".

### A5. As built (2026-12-31)

The maintainer accepted the amendment on 2026-12-31 and phase 1a is built.
Where the code differs from A3:

- **One more node kind, `inspection`.** An inspection decision (a prompt, a
  response or a tool result the guard inspected) is a node when it did not
  pass, carries a detection or was untrusted. A held argument's source names
  the request that carried the content, and that request's inspection is the
  record the edge points at. Its id is `inspection:<decision event id>`. A
  source is still evidence on the edge.
- **`Related`.** With a session id the client chose, the session's other
  records are listed on the incident as related, outside its members. They
  add nothing to its severity or priority.
- **An approved call counts as allowed.** An approval with status approved
  makes its held call count for the "risky call went through" factor, as A2
  said; the tool class comes from the held call's decision record.
- **The posture join needs the asset id on the result.** PolicyReport results
  now carry `properties.asset_id` when the finding names one, and the console
  joins on it. A result without it falls back to the name match on the asset
  page only, and is not in the graph.
- **The drawing's columns are distances,** not kinds: the entity, what relates
  to it, one step further. The view holds at most 200 entities, most severe
  first, and counts the rest; a relation inside one column is a curve beside
  it. The lists hold the same entities and relations.
- **Time ranges.** The console computes over the stored records of the last
  24 hours (default), 1 hour or 7 days, at most 10,000 records of a kind, and
  says when a source failed or a bound was reached.
- **Type names.** `domain.EdgeEvidence` (the name `Evidence` was taken by
  compliance), `app.Correlation`, `app.GraphInput`, `app.IncidentFacts`.
- **CLI inputs.** `cigua correlate` reads findings as OCSF lines, decisions as
  JSON lines, the reply of `GET /v1/approvals` and `cigua inventory --format
  json`. It needs no running service.
- **Threat rows.** T306 to T309 and T311 are live for what is built, each with
  the part that stays planned; T310 stays planned; the new row is T333.

Tests use made-up data ([`examples/incident-graph`](../../examples/incident-graph/README.md)),
and no measured claim is made. The guide is
[Follow an incident from an asset](../guides/22-follow-an-incident.md).
