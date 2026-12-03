# Agent security (M3)

| Capability | How | Where |
|---|---|---|
| Agent identity (zero trust) | SPIFFE ids from SPIRE (`deploy/spire`), carried by mTLS (`x-forwarded-client-cert`) or a gateway-authenticated header (`--identity-header`). Once any `AgentPolicy` is loaded, a tool call from an identity that no policy covers is blocked and reported as `CG-AG-004` (`-require-agent-policy`, default on). On the Scan API, an API key can be bound to the identities it may act for | `adapters/inbound/extproc`, `adapters/inbound/httpapi/auth.go` |
| Tool-call policy | `AgentPolicy` CRD → Rego `cigua.agent`: allow/deny globs, argument constraints (pattern, enum, max length, deny substrings), default block. A denial is a finding: `CG-AG-002` (unauthorized call), `CG-AG-004` (identity outside the policy), `CG-AG-005` (A2A peer not allowed) | `policies/rego/cigua/agent.rego`, `core/app/toolcall.go` |
| Human approval | `requireApproval` rules → 403/JSON-RPC error with `approval_id`; humans decide via `POST /v1/approvals/{id}/approve` or `cigua approvals approve` with an approver key (`CIGUA_APPROVER_KEYS`; application keys are refused, and the approver recorded is the key's name); single-use, exact-arguments, 1 h expiry, no self-approval. The lifecycle is a transition table (`pending → approved | denied`, `approved → used`); a request past its expiry is `expired`: it cannot be decided (409) and `GET /v1/approvals?status=pending` no longer lists it | `core/domain/agent.go`, `core/app/approvals.go` |
| Goal hijack / indirect injection | Tool results (whole MCP results, also over SSE; chat `tool` messages; Responses `*_call_output`; Anthropic `tool_result`) and tool definitions in requests inspected as TOOL_RESULT → CG-PI-003 + CG-AG-001 | `adapters/inbound/guard` + detectors |
| Information-flow control | ADR-0016. The guard labels segments `trusted`, `user` or `untrusted` (tool results, other agents, extracted media) and keeps hashes of untrusted values per agent session (`X-Cigua-Session`). `AgentPolicy.spec.toolClasses` classifies tools (`read`, `write`, `egress`, `privileged`; unclassified means privileged). A privileged or egress call whose name or arguments came from untrusted content needs approval; after untrusted content, egress outside `flow.egressDestinations` needs approval. `flow.mode`: `approve` (default), `strict` (block, `CG-AG-001`), `monitor`. Read calls stay allowed. Decided before any detector; verdicts say `control: flow` | `core/app/flow.go`, `policies/rego/cigua/flow.rego` |
| Task grants | `AgentPolicy.spec.grants[]` (tools, ttl from first use, maxCalls, dataScopes, session) and `requireGrant: true` (no live grant means deny). Runtime grants from approver keys: `POST /v1/grants` or `cigua agent grant --agent ... --tool server/tool --ttl 15m --max-calls 3`. An agent never grants itself; runtime grants last at most 8 h | `core/app/grants.go` |
| Kill switch | `cigua agent quarantine --agent spiffe://... --reason ... --api URL [--api URL]` (approver key) blocks all traffic of that identity on every listed guard at once: headers, requests, in-flight responses, `/v1/toolcall`. Persistent form: an `AgentQuarantine` resource, rendered by the operator into the guard config (re-read every 2 s). Audited; refused when the audit log is unavailable. Release with `cigua agent release` or by deleting the resource; a runtime quarantine with an expiry is released when it expires, and the release is recorded (`released`) like a manual one. The operator also removes the identity's SPIRE registration: it labels the agent's pods `cigua.dev/quarantined=true`, the `ClusterSPIFFEID`s in `deploy/spire` stop selecting them, and the SPIRE controller manager deletes their entries (no new SVID; keep SVID TTLs at 5 minutes or less). Lifting the quarantine removes the label and the entries return. Each change is an Event on the pod | `core/app/quarantine.go`, `adapters/inbound/httpapi/agent.go`, `adapters/inbound/k8s/quarantine.go` |
| Credential brokering | The agent presents only its identity; `cigua-broker` mints per-call credentials (15 min or less, audience-bound, cached per agent, tool and task, rate-limited, every issuance audited, denied without a grant). On routes with `GatewayPolicy.spec.credentialAudience` the guard removes the agent's credential and injects the minted one; a refused mint blocks the request ([credentials.md](credentials.md)) | `core/app/credentials.go`, `cmd/cigua-broker`, `adapters/inbound/guard/credentials.go` |
| Containment | `AgentPolicy.spec.containment` (pod selector, egress, writable paths, exec allowlist) renders a Tetragon `TracingPolicyNamespaced`, Falco rules and, with `enforce: true`, a NetworkPolicy: `cigua agent containment -n NS policy.yaml`. Detection by default; `enforce` kills violating processes. Posture `CG-POS-016` flags code-executing agents without a gVisor or Kata RuntimeClass (`deploy/sandbox`) | `adapters/outbound/containment` |
| Plan conformance | The agent declares the "server/tool" globs it needs for a task (`POST /v1/plans`, or `cigua_sdk.agent.CiguaAgent.submit_plan`) and sends `X-Cigua-Session` with its traffic. A call outside the plan needs human approval and is reported as `CG-AG-001` (score 0.8). The first plan for a session wins; only an approver key can replace it, so an injection read mid-task cannot widen the plan. Plans are per guard replica and expire after 8 h; when the registry is full the least recently submitted plan is evicted first | `core/app/plan.go`, `policies/rego/cigua/agent.rego` |
| MCP authorization | OAuth 2.1 enforcement in front of MCP servers: bearer JWT, issuer keys, audience bound to the server (RFC 8707), scopes, RFC 9728 metadata; the client token is stripped; a token for another resource is `CG-AG-008` | `adapters/inbound/guard/mcpauth.go`, [runtime-guard.md](runtime-guard.md#mcp-authorization-oauth-21) |
| Memory / context poisoning | Injected instructions in arguments of memory-like tools → CG-AG-003; other tool arguments → CG-AG-002 | `plugins/ml-detectors` |
| MCP runtime inspection | `tools/call` authorized and inspected, alone or in a JSON-RPC batch; every result field inspected (content, `structuredContent`, resources, prompts, tool and schema descriptions); streamable-HTTP (SSE) replies and server-to-client requests inspected | guard |
| Tool calls in model replies | Authorized in JSON and in streams (SSE, NDJSON): OpenAI `tool_calls` and `function_call`, Anthropic `tool_use`, Open Responses call items, Gemini `functionCall`, Bedrock `toolUse`, Ollama | guard |
| Host-level signals | Falco rules tagged with catalog ids: shell or network tool spawned by an AI workload → `CG-AG-006`; credential read → `CG-AG-004` | `deploy/falco/cigua-ai-rules.yaml` |
| A2A authorization | `AgentPolicy.allowedPeers` (denial → `CG-AG-005`) **and** an allow rule for the A2A method (for example `{server: "*", tool: "message/*"}`): an allowed peer alone falls through to the policy's default action. All message parts are inspected | guard + Rego |
| Cigua MCP server | `cigua mcp`: scan_path, inspect_text, check_tool_call, catalog tools for AI coding assistants | `cmd/cigua/wire_mcp.go` |
| Fleet configuration | Operator renders SecurityProfile/GatewayPolicy/AgentPolicy into the `cigua-guard-config` ConfigMap; guards hot-reload every 10 s and keep the last good config on errors | `adapters/inbound/k8s/guardconfig.go` |

Approvals are stored per guard replica (in memory). Run approvals on a single
replica, or add a shared store (open item).

```sh
hack/e2e/phase5-agents.sh   # goal hijack via MCP tool result blocked, + 13 more checks
```

## Tuning information-flow control

Measured on the synthetic `agentflow` Bench suite: every injection-driven
call needed a human, and benign sessions asked for 0.33 approvals each. The
approvals come from calls that legitimately reuse a value read in a tool
result (reply to an e-mail's sender, refund an order id from a ticket).
Reduce them without weakening the rule:
- classify tools precisely: read tools never need approval; mark internal
  write tools `write`, not `egress`;
- list your own domains and partners in `flow.egressDestinations`;
- grant known flows ahead of time (`grants`, or `cigua agent grant`) so the
  approval is given once per task, not per call;
- start in `monitor` mode, review `flow control:` reasons, then switch to
  `approve`. Never tune by disabling the rule.
