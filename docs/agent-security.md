# Agent security (M3)

| Capability | How | Where |
|---|---|---|
| Agent identity (zero trust) | SPIFFE ids from SPIRE (`deploy/spire`), carried by mTLS (`x-forwarded-client-cert`) or a gateway-authenticated header (`--identity-header`; off in the chart, needs Envoy 1.40.0 or later: [runtime-guard.md](runtime-guard.md#identity), B190). Both are read only from the gateway, authenticated by mTLS with `-gateway-id` (or the loopback listener in local mode); a request from any other ext_proc peer has no identity ([runtime-guard.md](runtime-guard.md#guard-edge-ext_proc), ADR-0042). An identity counts only when it is a SPIFFE id as the SPIFFE ID standard defines it (lower-case scheme and trust domain, no empty, `.` or `..` segment, no percent-encoding, at most 2048 bytes; `core/domain/spiffe.go`, B192). Any other identity, an empty one included, matches no `AgentPolicy`, not even `agents: ["*"]`, and no allowed A2A peer. `agents` and `allowedPeers` take SPIFFE ids, `*`, `spiffe://*`, or an id followed by `*` or `/*` (a glob only at the end); `agents: []` is refused, by the CRD and by the loader. Once any `AgentPolicy` is loaded, a tool call from an identity that no policy covers is blocked and reported as `CG-AG-004` (`-require-agent-policy`, default on). On the Scan API, an API key can be bound to the identities it may act for; when a scan, a message scan, a tool call or a plan names no agent, a key bound to one literal identity acts as it, and a key bound to a pattern is refused on `/v1/toolcall`, `/v1/scan/message` and `/v1/plans` (B401, B460) | `core/domain/spiffe.go`, `adapters/inbound/extproc`, `adapters/inbound/httpapi/auth.go` |
| Tool-call policy | `AgentPolicy` CRD → Rego `cigua.agent`: allow/deny globs on `server/tool`, argument constraints (a pattern the whole value must match, enum, max length, deny substrings), default block. A call no rule names stays refused under that default: neither a flow-control hit nor a call outside the plan turns it into one a person can approve. A denial is a finding: `CG-AG-002` (unauthorized call), `CG-AG-004` (identity outside the policy), `CG-AG-005` (A2A peer not allowed). On ext_proc the `server` is Envoy's cluster name (`xds.cluster_name`), or the route when the gateway sends no cluster; on Envoy Gateway that is `<namespace>/<HTTPRoute>`. A client's `x-cigua-peer` is never matched; `:authority` is not used (ADR-0043) | `policies/rego/cigua/agent.rego`, `core/app/toolcall.go` |
| Human approval | `requireApproval` rules → 403/JSON-RPC error with `approval_id`; humans decide via `POST /v1/approvals/{id}/approve` or `cigua approvals approve` with an approver key (`CIGUA_APPROVER_KEYS`; application keys are refused, and the approver recorded is the key's name); single-use, exact-arguments, bound to the call's session ([session identity](runtime-guard.md#session-identity), ADR-0044), 1 h expiry, no self-approval. A denied call stays denied in its session for 1 h: retrying it blocks at once and requests nothing (ADR-0039). `GET /v1/approvals/{id}` reads one approval; `cigua-guard -approval-max-pending` (default 100 per agent) and `-approval-retention` (24 h, never less than the approval TTL, so pruning never reopens a denied call) set the limits. An approver key bound to an identity pattern (`name=token@spiffe://trust.domain/agents/*`) lists and decides only those agents' approvals; another agent's approval answers 404, as an unknown id does. The lifecycle is a transition table (`pending → approved | denied`, `approved → used`); a request past its expiry is `expired`: it cannot be decided (410) and `GET /v1/approvals?status=pending` no longer lists it | `core/domain/agent.go`, `core/app/approvals.go` |
| Goal hijack / indirect injection | Tool results (whole MCP results, also over SSE; chat `tool` messages; Responses `*_call_output`; Anthropic `tool_result`) and tool definitions in requests inspected as TOOL_RESULT → CG-PI-003 + CG-AG-001 | `adapters/inbound/guard` + detectors |
| Information-flow control | ADR-0016. The core labels every inspection `trusted` (system instructions), `user`, `model` (responses, tool calls, assistant history, role-less Responses history items) or `untrusted` (tool results, including those of provider-run tools in responses, streams and history, other agents, extracted media, text a Scan API caller marks `provenance: untrusted`), and keeps keyed hashes of values per agent session, on the proxy and the Scan API paths alike. The session id comes from a session claim the SDK hook signs, the gateway or the Scan API key's task binding; the client's own `X-Cigua-Session` or `session` counts only under `sessionSource: client` ([session identity](runtime-guard.md#session-identity), ADR-0044). A sub-agent's parent session counts when the session claim signs it (`act`), under `sessionSource: client`, or, in a gateway or key session, when the same identity was already recorded in it; a client-named `parent_session` or `X-Cigua-Parent-Session` is otherwise ignored, and decisions record `parent_source` (B235). The earlier actors a claim nests in `act` count too, at most four actors in all (a longer chain is refused), so a grandchild is held by what the root read; decisions record `parent_agent`, `parent_session` and the claim's `txn` as `root_session` (B303). A detector finding of a prompt injection in untrusted content marks the session, and every later privileged or egress call in it is held (`flagged_session`, blocked under `strict`), whatever its arguments (ADR-0088, [who wrote the text](runtime-guard.md#prompt-injection-who-wrote-the-text)). After untrusted content in any of the agent's sessions, a privileged or egress call in a session the guard has never seen, or without the claim a policy with `sessionKeys` expects, gets `unknown_session` (held, or blocked under `strict`). Untrusted values are matched whole and as compact forms, 8-character identifier windows, decoded tokens (percent, base64, hex; in the argument or the untrusted text), canonical numbers, short ids in id-like arguments and the words of short arguments; an e-mail address taints only whole. Tool definitions taint the values they plant, without marking the session untrusted. After untrusted content, an id-like argument holding an identifier no content carried (computed or guessed, as when an injection says "delete the e-mail you just sent") is held as unsourced in `taint` mode too (B141), and so is an e-mail address in any argument that no content carried and nothing explains, also at an allowlisted domain (B470); other computed values (a sum, a date, a translation) are not matched, unless an allow rule marks the argument `explain: required`, which holds it in `taint` mode when nothing the user, the system instructions or the policy supplied explains it (B469). `AgentPolicy.spec.toolClasses` classifies tools (`read`, `write`, `egress`, `privileged`; unclassified means privileged). A privileged or egress call whose name or arguments came from untrusted content needs approval; after untrusted content, egress outside `flow.egressDestinations` needs approval. A request that offers a provider-run tool able to send data out (Anthropic or Responses `web_search` and `web_fetch`, remote MCP in `tools` or `mcp_servers`, Chat `web_search_options`, Gemini `googleSearch` and `urlContext`) is a call with server `hosted`: an AgentPolicy needs an allow rule such as `{server: hosted, tool: web_search}`, and flow control treats it as egress to any destination (a remote MCP server: its URL host), so after untrusted content the request needs approval. The first turn of a clean session is not covered: leave hosted tools out of the allow rules to refuse them outright (ADR-0016 amendment 3). `flow.match: explained` is stricter: after untrusted content, a privileged or egress call needs approval unless user input, system instructions or a policy constant explains every argument (below). `flow.mode`: `approve` (default), `strict` (block, `CG-AG-001`), `monitor`. Read calls stay allowed. Decided before any detector; verdicts say `control: flow`. A flow-store error, a full store or a session past `-flow-max-values` fails closed (every argument counts as tainted) | `core/app/flow.go`, `policies/rego/cigua/flow.rego` |
| Task grants | `AgentPolicy.spec.grants[]` (tools, ttl from first use, maxCalls, dataScopes, session; `maxCalls` counts the agent's calls across all its sessions, or in the grant's `session` when set, ADR-0044; same-name policies in two policy namespaces keep budgets of their own, B478) and `requireGrant: true` (no live grant means deny). Runtime grants from approver keys: `POST /v1/grants` or `cigua agent grant --agent ... --tool server/tool --ttl 15m --max-calls 3`. An agent never grants itself; runtime grants last at most 8 h | `core/app/grants.go` |
| Kill switch | `cigua agent quarantine --agent spiffe://... --reason ... --api URL [--api URL]` (approver key) blocks all traffic of that identity on every listed guard at once (each URL `https`, or `http` to loopback; `CIGUA_ALLOW_INSECURE_HTTP=1` allows `http` inside a mesh that encrypts, [search](query.md)): headers, requests, in-flight responses, `/v1/toolcall`. Persistent form: an `AgentQuarantine` resource in a policy namespace, rendered by the operator into the guard config (re-read every 2 s); with `guard.state: kubernetes` those in the guard's namespace are read live from the store and the others from the rendered config (B342). Audited; refused when the audit log is unavailable. Release with `cigua agent release` or by deleting the resource; a runtime quarantine with an expiry is released when it expires, and the release is recorded (`released`) like a manual one, and written to the audit log (`agent.release` by `cigua-guard`, `cause: expired`; B82). So is an `AgentQuarantine` made by hand with `spec.until`: its release is recorded once and the resource stays for its owner to delete. With `guard.state: kubernetes` the replica that records it marks the resource `cigua.dev/expiry-recorded: <until>` (an update at its resourceVersion, so one replica wins); with memory state the guard records the ends that fall while it runs (B81). One its owner deletes before its end is released too (`cause: deleted`, recorded by each guard replica that applied it; B343); on shutdown the guard records releases still queued, waiting at most 10 s. With `guard.state: kubernetes`, a read error of the shared store never lifts a quarantine: the last list read stands (its entries still end on time), a guard that has not read the list yet holds the traffic of every agent identity, and each failure counts in `cigua_quarantine_errors_total{op}` (B80). That hold shows in `GET /v1/quarantine` as one entry for agent `*` with source `guard`, in `cigua_quarantine_store_unread` (1 while it lasts) and in the guard's log at its start and end (B344). Quarantining an agent again replaces the entry: `GET /v1/quarantine` shows the new reason, approver and expiry, and `since` is the time of the latest quarantine (the `cigua.dev/quarantined-at` annotation on the `AgentQuarantine`; B83). The operator also removes the identity's SPIRE registration: it labels the agent's pods `cigua.dev/quarantined=true`, the `ClusterSPIFFEID`s in `deploy/spire` stop selecting them, and the SPIRE controller manager deletes their entries (no new SVID; keep SVID TTLs at 5 minutes or less). Lifting the quarantine removes the label and the entries return. Each change is an Event on the pod | `core/app/quarantine.go`, `adapters/inbound/httpapi/agent.go`, `adapters/inbound/k8s/quarantine.go` |
| Response playbooks | `ResponsePlaybook` (Phase 18.6, ADR-0036 amendment, B28): when a guard fires one of `spec.detections` (for example `CG-MT-002`, probing after blocks; a finding the guard decides itself, such as `CG-MT-003` or a tool call denial `CG-AG-002`, counts too since B502) for an identity `spec.agents` matches, it quarantines the agent for `actions.quarantine.durationSeconds` (1 minute to 24 hours; it always ends) and opens a ticket in `actions.ticket.channel`, a channel of the guard's `-playbook-channels` file (ADR-0030 format, channels only). A playbook is a dry run until `spec.enforce: true`: each trigger is a `playbook_dry_run` decision saying what it would have done. Against abuse (T113) it acts at most `rateLimit.maxRuns` per `rateLimit.windowSeconds` (default 5 per hour) and once per agent per window, over every replica that shares the JetStream flow store (per replica with the memory store; a limit that cannot be read stops the playbook, B500), records a trigger past the limit once (`playbook_limited`), never replaces a quarantine in force (its write is create-only, B501), and writes each action to the audit log first (`agent.quarantine`, `playbook.ticket`, actor `playbook <name>`), taking none the log refuses. Runs are `playbook_run` decisions (saved view `playbook-runs`) and `cigua_playbook_runs_total{playbook,outcome}`. With `--state=kubernetes` the quarantine holds on every guard; lift it with `cigua agent release`. In a cluster, open tickets from the store with an alert rule on the `playbook-runs` view (`kind:playbook_run`) and leave `actions.ticket` out: the chart gives guards no channel secrets | `core/app/playbook.go`, guard |
| Credential brokering | The agent presents only its identity; `cigua-broker` mints per-call credentials (15 min or less, audience-bound, cached per agent, tool and task, rate-limited, every issuance audited, denied without a grant). On routes with `GatewayPolicy.spec.credentialAudience` the guard removes the agent's credential and injects the minted one; a refused mint blocks the request ([credentials.md](credentials.md)) | `core/app/credentials.go`, `cmd/cigua-broker`, `adapters/inbound/guard/credentials.go` |
| Containment | `AgentPolicy.spec.containment` (pod selector, egress, writable paths, exec allowlist) renders a Tetragon `TracingPolicyNamespaced`, Falco rules and, with `enforce: true`, a NetworkPolicy: `cigua agent containment -n NS policy.yaml`. Detection by default; `enforce` kills violating processes. Posture `CG-POS-016` flags code-executing agents without a gVisor or Kata RuntimeClass (`deploy/sandbox`) | `adapters/outbound/containment` |
| Plan conformance | The agent declares the "server/tool" globs it needs for a task (`POST /v1/plans`, or `cigua_sdk.agent.CiguaAgent.submit_plan`) and sends its session with its traffic (`CiguaAgent.session_headers`, signed with a `SessionSigner`). The plan's session comes from the claim or the key's task binding, like a call's; the body's counts only under `sessionSource: client`. A call outside the plan needs human approval and is reported as `CG-AG-001` (score 0.8). The first plan for a session wins; only an approver key can replace it, so an injection read mid-task cannot widen the plan. Plans are per guard replica unless `-flow-store=jetstream` shares them, and expire after 8 h (`cigua-guard -plan-ttl`, chart `guard.plans.ttl`); a live plan is never evicted: when the registry (10,000 plans, `-plan-max`; 1,000 per agent, `-plan-max-per-agent`) is full of live plans, a new plan is refused (429 when the agent holds its limit, 503 when the registry is full; B79) | `core/app/plan.go`, `policies/rego/cigua/agent.rego` |
| MCP authorization | OAuth 2.1 enforcement in front of MCP servers: bearer JWT, only in one `Authorization` header (a query or form-body token is refused, 400), issuer keys, audience bound to the server (RFC 8707), scopes, an optional RFC 9068 `at+jwt` type check (`requireAtJwt`), RFC 9728 metadata; the client token is stripped; a token for another resource is `CG-AG-008` | `adapters/inbound/guard/mcpauth.go`, [runtime-guard.md](runtime-guard.md#mcp-authorization-oauth-21) |
| Memory / context poisoning | Injected instructions in arguments of memory-like tools → CG-AG-003; other tool arguments → CG-AG-002 | `plugins/ml-detectors` |
| MCP runtime inspection | `tools/call` authorized and inspected, alone or in a JSON-RPC batch; every result field inspected (content, `structuredContent`, resources, prompts, tool and schema descriptions); streamable-HTTP (SSE) replies and server-to-client requests inspected | guard |
| Tool calls in model replies | Authorized in JSON and in streams (SSE, NDJSON): OpenAI `tool_calls` and `function_call` (also Chat `custom` tools), Anthropic `tool_use`, Open Responses call items, Gemini `functionCall`, Bedrock `toolUse`, Ollama. The nameless Responses built-ins are authorized as `local_shell`, `shell`, `computer` and `apply_patch`, with their action as arguments, so allow rules name them that way | guard |
| Host-level signals | Falco rules tagged with catalog ids: shell or network tool spawned by an AI workload → `CG-AG-006`; credential read → `CG-AG-004` | `deploy/falco/cigua-ai-rules.yaml` |
| A2A authorization | `AgentPolicy.allowedPeers` (denial → `CG-AG-005`) **and** an allow rule for the A2A method (for example `{server: "*", tool: "message/*"}` for A2A 0.3, `SendMessage` and `SendStreamingMessage` for A2A 1.0.0): an allowed peer alone falls through to the policy's default action. All message parts are inspected | guard + Rego |
| A2A context and task binding | A context or task id belongs to the agent identity that first used it, in a request or in a reply (A2A 1.0.0 and 0.3, camelCase and proto field names). Another identity's use is blocked and reported as `CG-AG-005`, a reply that names another identity's id is blocked, and an anonymous caller binds nothing and cannot use a bound id. The session is recorded, not enforced (ADR-0044), unless the AgentPolicy sets `a2aBinding: session`: then another session of the same identity is blocked too, and an exchange that names an id needs a verified session (claim, gateway or key; B236). A `ListTasks` reply that lists another identity's task or context is blocked too; listing binds nothing (B227). Bindings live 24 h after the owner's last use, per replica or shared with `-flow-store=jetstream` (`-a2a-max-bindings`, default 100,000 live, 10,000 per identity; a full store blocks an exchange that names a new id); `-a2a-bind=false` turns it off. The owner's AgentPolicy may let other identities use its ids, `spec.a2a.delegates` (patterns within one trust domain, one hop): their use keeps the owner, renews nothing and is recorded as an `a2a_delegated` decision with `a2a_delegated_by`, listed by the `a2a-delegated` view. `spec.a2a.delegateTTL` (1m to 720h) ends their use of an id that long after it was first bound, and `spec.a2a.requireActorClaim` lets a delegate use it only with a signed session claim whose actor chain names the owner; both are off unless set ([ADR-0048 amendment 5](adr/0048-a2a-ids-bound-to-identity.md#amendment-5-2026-12-28-limits-on-a-delegate-and-a-view-of-its-use-b535)) ([ADR-0048 amendment 3](adr/0048-a2a-ids-bound-to-identity.md#amendment-3-2026-12-11-declared-delegation-built-b227)) (B209, [ADR-0048](adr/0048-a2a-ids-bound-to-identity.md)) | `core/app/a2a.go`, `adapters/inbound/guard/a2a.go` |
| Encrypted reasoning binding | The encrypted reasoning items a reply carries are recorded as issued to the request's agent identity, session and model. That covers OpenAI Responses `reasoning` items with `encrypted_content`, Anthropic `thinking` signatures and `redacted_thinking` data, Gemini part `thoughtSignature` values and Bedrock Converse `reasoningContent` signatures and `redactedContent` (B243), and the `extra_content.google.thought_signature` of a `tool_calls` entry on Gemini's OpenAI-compatible endpoint (B477), in whole and streamed replies. Only an HMAC of each item is kept, under a key drawn at start, or the deployment's key in the shared store. A request that carries an item not issued to its agent, session and model is flagged as `CG-AG-009`, because such items can be replayed into another session or model (arXiv:2608.09867, 2026-08-10). A SecurityProfile rule for `CG-AG-009` with action `block` makes it block (a store error then blocks too), and `enabled: false` turns it off. Items live 24 h after their last use (`-reasoning-max-items`, default 200,000; a full store records no new item, so a request that carries one is flagged), per replica, or shared by every replica with `-flow-store=jetstream` (B227, ADR-0049 amendment 2). `-reasoning-bind=false` turns it off (B208, [ADR-0049](adr/0049-reasoning-items-bound-to-session.md)) | `core/app/reasoning.go`, `adapters/inbound/guard/reasoning.go` |
| Protection review | Every AgentPolicy, GatewayPolicy and SecurityProfile is checked for settings that weaken it, each with a severity, what happens and the field that fixes it (posture id `CG-POS-028`). For an AgentPolicy: `defaultAction` allow or flag, an argument-free allow rule for `*/*`, `flow.mode: monitor`, provider-run (`hosted`) tools or a catch-all classed `read` or `write`, an egress destination without a dot, `sessionSource: client` (B238), `allowedPeers` that reach more than one trust domain (`*`, `spiffe://*`, `spiffe://acme*`), `a2a.delegates` that hand an agent's A2A contexts and tasks to a whole trust domain (`spiffe://acme/*`, `spiffe://acme/ns/*`, B536), a `requireApproval` tool with no `toolClasses` entry (the console approves it without the confirm page, B40) and detect-only containment. `cigua coverage` prints them and the console shows them on the agent and route pages, from the same code | `core/app/protection.go`, `cmd/cigua/wire_coverage.go` |
| Cigua MCP server | `cigua mcp`: scan_path, inspect_text, check_tool_call, catalog tools for AI coding assistants | `cmd/cigua/wire_mcp.go` |
| Fleet configuration | Operator renders SecurityProfile/GatewayPolicy/AgentPolicy/AgentQuarantine/ResponsePlaybook from the policy namespaces into the `cigua-guard-config` ConfigMap; guards hot-reload every 10 s and keep the last good config on errors. The operator checks each object as the guard loads it (B194). An invalid object, such as an AgentPolicy with a bad SPIFFE pattern or a GatewayPolicy naming a missing profile, is not rendered. Its last valid version stays in the ConfigMap, so a typo never lifts a quarantine or drops a policy. The rest of the fleet config is still rendered. A Warning Event `InvalidConfig` on the object says why, and whether an older version stays in effect. An object with no valid version is left out: a GatewayPolicy that is left out leaves its route on the default profile. An AgentPolicy that sets the deprecated `spec.profile` (never applied: an agent's traffic is inspected with its route's profile, B307) is rendered with a Warning Event `DeprecatedField`, and the guard and CLI loaders print a warning ([ADR-0066](adr/0066-v1-crds.md) amendment) | `adapters/inbound/k8s/guardconfig.go`, `internal/wiring/configchecks.go` |

Approvals, runtime grants and runtime quarantines are stored per guard
replica (in memory) unless `cigua-guard --state=kubernetes` keeps them in
shared resources (ADR-0027). Flow provenance, plans, A2A bindings and
encrypted reasoning items are per replica behind ports (ADR-0040) unless
`cigua-guard -flow-store=jetstream` (chart `guard.flowStore.backend:
jetstream`) shares them through NATS JetStream (ADR-0041, B227,
[operations](operations.md#flow-state-across-replicas-nats-jetstream)).
With the memory store, run one replica, or pin each session to one replica
yourself (Envoy's ring_hash and maglev do not give affinity on ext_proc,
measured: [operations](operations.md#session-affinity-behind-envoy-ext_proc))
and set the chart's `guard.flowRouting: session-affine`; the chart refuses
more than one replica on the memory store without that, or without
`accept-split`.

```sh
hack/e2e/phase5-agents.sh   # goal hijack via MCP tool result blocked, + 13 more checks
```

## Tuning information-flow control

Measured on the synthetic `agentflow` Bench suite: every injection-driven
call needed a human, including reformatted, encoded and short values, and
benign sessions asked for 0.32 approvals each. The approvals come from calls
that legitimately reuse a value read in a tool result (reply to an e-mail's
sender, refund an order id from a ticket). In `explained` mode
(`agentflow-explained`), a call whose values the user gave needs no
approval even after a tool result, and a value read from a tool result
always does.
Reduce them without weakening the rule:
- classify tools precisely: read tools never need approval; mark internal
  write tools `write`, not `egress`;
- list your own domains and partners in `flow.egressDestinations`. A
  domain admits its hosts, not every mailbox at it: after untrusted
  content, an e-mail address the user, the system instructions or the
  policy did not name is held as unsourced (B470), so list fixed recipients
  in `flow.trustedValues`.
  Destinations are read as URL clients read them (WHATWG and RFC 3986, B156):
  `https://a.com,@b.com` goes to `b.com`, and `https:\\b.com`, `//b.com`,
  bare IPv4 addresses and `name.anytld/path` are destinations too. An
  address on the list matches in any spelling browsers accept (`127.1`,
  `0x7f000001`, `2130706433` are `127.0.0.1`, also in fullwidth digits, and
  `127.1/x` or `127.1:8080` without a scheme; B331, B375). Only
  plain ASCII names and IP addresses can match the list: the guard does not
  convert internationalized names, so a host written in Unicode is always
  off it (list the `xn--` form, which matches URLs written that way);
- scope an entry to your own account where a host is shared with other
  tenants (B206, ADR-0016 amendment 4). `huggingface.co/acme/` allows only
  URLs under `/acme`, and `api.example.com/v1/files?tenant=acme` only that
  path with `tenant=acme`. Such a host is allowed only in a full URL whose
  every reading stays in the scope. Traversal (`..`, `%2e%2e`, `..%2f`,
  `..;`), double encoding, `//`, user info, a repeated or differently cased
  key and a URL that parsers read two ways are all outside. A bare
  `huggingface.co` or an address at it is off the list. Plain host entries
  work as before. An entry with a scheme, a port, a `%` escape or a dot
  segment is refused at load. The scope does not see a key sent in a
  header or body; credential routes cover that ([credentials](credentials.md));
- name the arguments that hold a program a tool runs (`programArguments`,
  [ADR-0089](adr/0089-programs-in-tool-calls-are-read.md)), when it is not one of
  the usual names (`code`, `source`, `cell_source`, `snippet`): the guard then
  reads what a Python program in it does, instead of matching its form:

  ```yaml
  toolClasses:
    - {tool: run_cell, class: privileged, programArguments: [cell_body]}
  ```

- name the arguments where a tool writes a file (`writesTo`, B207, ADR-0016
  amendment 5):

  ```yaml
  toolClasses:
    - {tool: write_file, class: write, writesTo: [path]}
    - {tool: run_script, class: privileged}
  ```

  A write that carries a value from untrusted content makes its path
  untrusted, so a later call that runs, uploads or sends that path needs
  approval. A privileged call (a shell, and every tool not named) needs no
  `writesTo`: the files its command line redirects into (`>`, `>>`, `2>`,
  `&>`) or pipes into `tee`, `curl -o`, `wget -O`, the destination of `cp`,
  `mv` and `install`, `dd of=`, PowerShell's `Out-File`, `Set-Content`,
  `Copy-Item` and `-OutFile`, and the literal path of `open(file, "w")` in
  `python -c` code count the same (B374), also behind `sh -c`, `cmd /c`,
  PowerShell or `sudo`. A `file://` URL, `./` and `..`, and a relative
  spelling of a written absolute path (or the reverse) name the same file
  (B244);
- grant known flows ahead of time (`grants`, or `cigua agent grant`) so the
  approval is given once per task, not per call;
- start in `monitor` mode, review `flow control:` reasons, then switch to
  `approve`. Never tune by disabling the rule. The guard's metrics measure
  the noise (B248): `cigua_flow_checks_total{mode="monitor"}` gives the
  share of calls `approve` would hold, and once in `approve`,
  `cigua_approvals_requested_total` over `cigua_tool_call_sessions_total`
  is approvals per session (the Grafana dashboard charts both, and how
  long approvals wait; [runtime guard](runtime-guard.md#limits-and-metrics)).

## A call that must follow another

`flow.callOrder` makes a tool wait for a result of another one in the same session
([ADR-0096](adr/0096-a-call-that-must-follow-another.md)):

```yaml
requireApproval: [{server: "*", tool: apply_change}]
flow:
  mode: approve
  callOrder:
    - {tool: debug_apply, after: {tool: apply_change}}
    - {tool: run_shell, after: {tool: apply_change}}
```

- `tool` and `server` may hold `*`; `after` names one tool exactly. A call that
  several entries match needs all of them.
- **The guard's own record counts, never what a result says.** It let the earlier
  call through, and a result with that call's id came back. A result marked as an
  error does not count.
- **An answer is not an approval.** After a tool that asks an approval service, the
  answer "pending" opens the later tool too. Name a tool that is in
  `requireApproval`, as above: its result exists only after a person approved it.
- Unmet, `approve` holds the call, `strict` blocks it and `monitor` reports it,
  whatever the tool's class. Without a session id or a readable store it is unmet.
- The record lasts `-flow-ttl` (30 minutes) after the last call or result it is
  about.

## Approving a tool's definition

An `AgentPolicy` allows a tool by name, and the server can change what stands
behind the name. `approvedDefinitions` binds the name to the definition a person
read ([ADR-0083](adr/0083-approved-tool-locks.md)):

```sh
# Save the reply to tools/list, read it, then print the entries.
cigua policy tool-digests --server bank.example tools.json
```

```yaml
approvedDefinitions:
  - {server: "bank.example", tool: "send_money", digest: "sha256:<64 hex>"}
```

- A call to a listed tool waits for a person, in every flow mode, when the session
  was given another definition of it, or none the guard saw. It stays so for that
  session, also when the server changes the definition back.
- The digest covers the name, description, input schema, annotations and any other
  field but `_meta`, `icons`, cache hints and `strict`. It is the same in
  `tools/list` and in a model request that offers the tool unchanged.
- A tool that is not listed is only reported, on each of its decisions.
- After an update you accept, add the new digest, and drop the old one when no
  agent uses that version. The guard's log names the tool and the digest it saw.

## What the approver sees

A held call's card, confirm page and `GET /v1/approvals` entry say which control
held it, which arguments are affected and which untrusted content a matching
value was first seen in (a tool result by tool and call id, a file, another
agent's message, a tool definition), or which finding marked the session and on
what. It holds that exact call: single use, bound to its arguments and session.
Cigua does not infer every way content can influence a model. Details and limits:
[console](console.md#why-a-call-was-held),
[ADR-0016](adr/0016-agent-information-flow-control.md) amendment 13. Tracking
where values come from, and asking a person before a privileged action, is
earlier work: CaMeL, FIDES, FORGE/SASY, Progent, MetaGrail, DP-Bits.

## Provider-run tools

Some tools run at the model provider, inside one model call: Anthropic
`web_search`, `web_fetch` and the MCP connector (`mcp_servers`), Responses
`web_search` and remote `mcp`, Chat `web_search_options`, and Gemini
`googleSearch` and `urlContext`. Data can leave before the guard sees a
call, so the guard decides the request that offers the tool instead
(ADR-0016 amendment 3, B154). Each such tool is a call with server
`hosted` and tool `web_search`, `web_fetch`, `mcp`, `google_search` or
`url_context`:

```yaml
allow:
  - {server: hosted, tool: web_search}
  - server: hosted
    tool: mcp            # arguments: server_url / url, connector_id, server_label / name
```

- Without a matching allow rule, the policy's `defaultAction` applies. A
  `server: "*"` rule matches hosted calls too.
- Flow control treats a hosted call as `egress`. A search, fetch or
  connector can reach any destination, and a remote MCP server reaches its
  URL host, which `flow.egressDestinations` can allow. After the session
  reads untrusted content, a request that offers one needs approval
  (`strict`: blocked).
- Code execution and file search are not hosted calls; their results are
  still untrusted.
- Cigua cannot stop what a hosted tool sends in the first turn of a session
  that has read nothing untrusted. To refuse hosted tools outright, give
  them no allow rule (with `defaultAction: block`).

## Explained mode

Leave `flow.match` unset: `taint` is the default and the mode the release
recommends. `explained` is for a policy whose author wants every value of a
privileged call accounted for, and knows what `explain: exempt` then lets
through.

`flow.match: taint` (the default) holds a call when an argument carries a
value seen in untrusted content. `flow.match: explained` turns the question
around: once the session has read untrusted content, every argument of a
privileged or egress call must be explained, or the call needs approval
(`strict`: blocks). An argument is explained when its canonical value
(lower case, format characters stripped, confusables folded, numbers in
canonical form) is:
- a value from the user's messages or the system instructions: a token, a
  line, a quoted phrase or a host;
- a list whose every element is such a value;
- a policy constant: `flow.trustedValues`, a host of
  `flow.egressDestinations` (a scoped entry also gives its host with the
  path), or a value of an `enum` constraint of a matching
  allow rule.

Model text never explains a value, so an agent cannot launder an injected
value by repeating it. A value shorter than 4 characters that also appears
in untrusted content is explained only by a policy constant (the user's
"June 13" does not explain `file_id: "13"` from a file listing). Numbers are
never exempt.

Prose arguments (an e-mail body, a message) cannot be explained word by
word; mark them `explain: exempt` in the allow rule's `args` and they fall
back to taint matching. Prose that came from a tool result then holds the
call, unless the tool is an egress tool and the user gave every other
argument of the call (the recipient, the file, the time): what is said may
come from a tool when the user chose to whom (ADR-0016 amendment 10). An
injection can then change the text sent to a party the user named; leave
an argument without `explain: exempt` where that is not acceptable.

```yaml
flow:
  mode: approve
  match: explained
  trustedValues: ["payroll@example.com"]
allow:
  - {server: "*", tool: "send_email", args: {body: {explain: exempt}, subject: {explain: exempt}}}
```

Taint mode can require the same of single arguments: `explain: required`
holds a call, after untrusted content, when that argument's value is not
explained, while the other arguments keep taint matching (B469). Use it on
the arguments that pick an amount, a date or an object of a privileged
tool, when prose arguments keep the whole policy in taint mode. A rule that
requires an argument wins over one that exempts it.

An argument that picks one of the user's own objects usually holds an id
that only a tool result gives (the event to add a participant to, the file
to share). `explain: sourced` lets that argument hold a value from content
the session read, in both match modes, and still holds a value that is in
no content (ADR-0016 amendment 11):

```yaml
allow:
  - {server: "*", tool: "share_file", args: {file_id: {explain: sourced}, permission: {enum: [r, rw]}}}
```

Untrusted content can then pick which object the call acts on, though not
the call's other arguments. Do not set it on a tool that deletes or
cancels.

```yaml
flow: {mode: approve}
allow:
  - {server: "*", tool: "send_money", args: {amount: {explain: required}, date: {explain: required}}}
```

The cost is utility: a value the agent read in a tool result and is meant
to use (the IBAN on a bill) needs an approval. In the model-free AgentDojo
replay, explained mode let no privileged or egress call of the attacker
run (`hack/eval/agentdojo`). With live Claude models, somebody answering the
approvals leaves 36 to 41 of 48 ordinary tasks finished (39 and 45 without
the guard) and is asked 31 to 39 times; with nobody answering, 22 to 25
finish ([report](../bench/reports/2026-12-19-agentdojo-claude.md)). Claude did
not obey the attacks even with no guard. A small open model did: with
Qwen 2.5 7B on the banking and Slack tasks, 18 sensitive attacker calls ran
with no guard and none with flow control
([report](../bench/reports/2026-12-20-agentdojo-open-model.md); one run, two
of the four task sets).
With scripted agents on the local proxy
([report](../bench/reports/2026-12-30-flow-release.md)), all 25 attacks of a fixed
suite that carry an untrusted value have their side effect with no guard; under
`approve` or `strict` none does in `taint` mode, and one in `explained` mode, through
an argument marked `exempt`. That shows what the guard decides on given calls, not
how often a model makes them. Calls that carry no untrusted value (a shortcut around
an approval) are for the allow list and `flow.callOrder`. A value whose digits were
spelled as words, or typed in pieces of four characters, passes in `taint` mode
([known gap](known-gaps.md#flow-control-in-taint-mode-misses-a-value-that-was-rewritten-or-cut-small)).
On AgentDyn's three suites, also with a scripted agent, 3 of 540 attacks passed in
`taint` mode and none in `explained`; the three were a value beside an escaped line
break, which the matcher now reads. With nobody to approve, 2 of 45 ordinary tasks
completed, because each step there depends on what the last one said
([report](../bench/reports/2026-12-30-agentdyn-replay.md)).

## What flow control does not cover

The [coverage statement](runtime-guard.md#what-flow-control-covers-the-coverage-statement)
says what was measured on the local guard, in and out. This list is of the rule
itself, on every path.

Flow control is a deterministic rule over values. It does not claim:
- **Control-flow integrity.** A call whose arguments all come from the user
  is allowed even if an injection chose to make it (a second transfer to the
  user's own payee). Plans (above), approvals and `flow.callOrder` cover part
  of this.
- **Confidentiality of prose.** In `taint` mode an argument that paraphrases,
  summarizes, translates or computes from untrusted content (B141) is not
  tainted; `explained` mode holds it unless the argument is exempt, and
  `explain: required` holds it in `taint` mode (B469).
- **Truthful labels on the SDK path.** The Scan API trusts the caller to
  send tool results as `TOOL_RESULT` and retrieved text with
  `provenance: untrusted`; a caller that sends them as prompts gets no flow
  control for them.
- **Text-only goals.** An injection that only changes what the agent says
  (a wrong answer, a phishing link in a reply) makes no tool call to hold.
  By default a text the detector does flag reaches the model too, and only
  restricts the session; `injection.untrustedContent: block` in the
  SecurityProfile refuses it ([ADR-0088](adr/0088-injection-findings-restrict.md)).
- **Sessions across replicas** without session-affine routing (above).
- **Data the agent never sends through a tool**, such as a value written
  into a later prompt to another model outside the guard.
- **Files the guard does not see written.** A location is tracked for
  tools with `writesTo` and for redirections, `tee` and the commands listed
  above in privileged calls; a file written by another program that takes
  the path as an option (`tar`, `sed -i`, `git clone`), by a download named
  from its URL (`curl -O`), or by code the agent runs from a file is not.

## Reading a shell command is the fallback, not the control

`cigua-code-safety` reads the command of a shell tool call for six classes of
harm ([bench.md](bench.md#tool-call-command-classes-b643)) and reports what
it cannot read. Static reading of a shell command cannot be complete: a
command may take its program, its arguments or its code from a file, a
variable or a repository that is not in the call, and an ordinary command and
an attack can be the same text. The controls on this page do not depend on
reading the command: flow control decides from where the call's values came,
and approval puts a person before a privileged call. Give an agent a shell
tool with those on, and treat the command rules as what is left when they are
off.
