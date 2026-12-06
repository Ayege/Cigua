# Security-critical code map

These are the files where a bug lets an attack through, leaks a secret or
breaks the audit record. Each area lists the invariants its code must keep,
the requirement or threat they come from, and the tests that hold them.
A pull request that touches one of these paths gets a second reading against
this page and the [review checklist](review-checklist.md). Owners are in
[`.github/CODEOWNERS`](../.github/CODEOWNERS).

Requirement ids (SEC-01 … SEC-20) are defined in
[expansion-plan.md](expansion-plan.md#2-strict-security-baseline-sec-01sec-20); threat ids (T…)
in [threat-model.md](threat-model.md).

## Open gaps against these invariants (2026-12-04)

The [hardening review](sessions/2026-12-04-hardening-review.md) applied a
143-item checklist to the areas below. These invariants do not yet hold as
written. Each gap has a backlog item
([backlog](backlog.md#hardening-review-2026-12-04)) with file and line, and
the area's invariant stays the target.

| Area | Invariant | Gap | Backlog |
|---|---|---|---|
| 1 | Undecodable input is never passed through; content is inspected by default | A reply that fails strict JSON parsing is inspected as raw text. SSE framing drops events after a BOM or with bare-CR line ends. A JSON reply labelled as a stream is not read. Some tool-call shapes are never authorized. Case-variant duplicate keys pass. Top-level JSON strings are not walked | B144–B149 |
| 1 | Budgets on decode depth; every Content-Encoding decoded | No depth budget. Only the first `Content-Encoding` line is read | B151, B152 |
| 2 | Labels are decided in the core, and untrusted content taints | Provider-run tool results in responses are labelled `model`. Role-less Responses history items are labelled user | B154, B155 |
| 2 | Egress after untrusted content goes only to allowlisted destinations | The destination parser disagrees with URL parsers (comma userinfo, backslash, `//host`, bare IP, IDN, unlisted TLDs) | B156 |
| 2 | An approval authorizes exactly one identical call; an agent's own key never approves | Hash collisions (integers above 2^53, duplicate keys in `arguments`). The self-approval check compares a key name with a SPIFFE id | B159, B161 |
| 2 | A grant's last call cannot be spent twice | The in-memory ledger checks and increments separately. Budgets are per client-chosen session | B160, B158 |
| 2 | Policy matches the MCP server called | The server name comes from `x-cigua-peer` or `:authority` | B162 |
| 3 | Three principal kinds with disjoint rights | Approver keys reach agent routes. Query keys reach feedback. A token in two lists resolves by order | B163, B164 |
| 4 | Bearer token only in the `Authorization` header | Query and body tokens are not refused | B165 |
| 5 | Whatever credential the agent sent is removed | `cookie` and `ocp-apim-subscription-key` are kept. Body-less requests are not handled. The broker error text reaches the agent | B166–B168 |
| 5 | Minted credentials reach only the forwarded request | Any caller of the unauthenticated ext_proc port receives them | B188 |
| 6 | Policy changes only through signed bundles (SEC-10) | Only the embedded bundle is signed. An unknown `flow.mode` in a file config disables flow control | B170, B171 |
| 7 | No unbounded request values in records | Model, agent and session values are copied uncapped into findings and events | B174 |
| 9 | Artifacts are admitted only with verified signatures and attestations | A missing `passed` field admits. An empty requirement list admits. Keyless subjects are unanchored regexes. Kyverno and SPIRE charts are unpinned | B169, B172, B176 |
| 9 | Sandboxed scanners run non-root with resource limits (SEC-02) | The local container runner sets no user or limits | B177 |
| 10 | Plugin failures apply the failure mode; nothing is silently dropped | Plugin gRPC is plaintext. Replies are not validated. Redacted text is forwarded verbatim. Span units differ. A sampling plugin reports clean | B178–B181, B185, B43 |
| 11 | Shared by the guard and Bench so both see the same text | Separate normalizers and windowing. Missing invisible characters and confusables. Base64 inside compact JSON is not decoded | B182–B186 |
| Tests | Bypass tests fail without the control; every parser is fuzzed (SEC-03) | `esc()` in `bypass_test.go` is a no-op. Four fuzz targets are not in `make fuzz` | B203, B204 |

The guard's own edge is not one of the areas above, but every area depends
on it. The ext_proc port has no credentials and no NetworkPolicy, and
identity headers are trusted from any caller (B188–B191, [ADR-0042](adr/0042-authenticated-guard-edge.md)).

## 1. Runtime guard (inline path)

`adapters/inbound/guard/` (`guard.go`, `parts.go`, `protocol.go`,
`encoding.go`, `stream.go`, `budget.go`), `adapters/inbound/extproc/server.go`,
`adapters/inbound/proxy/`.

- Anything that can act fails closed: tool calls, tool results, retrieval and
  undecodable input are never passed through when a detector, extractor or
  the policy fails (SEC-01). Chat prompts and responses follow the profile's
  failure mode.
- Content is inspected by default (ADR-0015): a field the parser does not
  know is inspected, not skipped. Tool names that are identifiers are claimed
  as identity, not inspected as text.
- Oversized content is split into windows; a detector that still fails on it
  blocks (T129, `core/app/window.go`, `runtime.rego`).
- Budgets on bytes, decompressed bytes, ratio and depth apply before parsing;
  over budget applies the failure mode (SEC-04).
- Redaction never forwards the unredacted body: if no detector can redact,
  the request is blocked (`core/app/inspect.go`).
- Windowed streaming releases only complete events and holds back the newest
  window, so an attack shorter than a window is seen whole before any of it
  reaches the client; tool-call fragments are held until complete and
  authorized (ADR-0031).
- A quarantined agent is blocked before any other decision.

Tests: `adapters/inbound/guard/*_test.go`, `adapters/inbound/extproc/server_test.go`,
`hack/e2e/phase4-guard.sh`, `hack/e2e/streaming.sh`, fuzz targets in the Makefile.

## 2. Tool-call authorization and human approval

`core/app/toolcall.go`, `flow.go`, `contract.go`, `plan.go`, `grants.go`,
`approvals.go`, `quarantine.go`; `adapters/outbound/flowstore/`;
`policies/rego/cigua/agent.rego`, `flow.rego`.

- Zero trust: an identity with no AgentPolicy is blocked (CG-AG-004).
- Policy errors fail closed (`decide` returns block).
- Information-flow control decides before detectors: values from untrusted
  content that reach a privileged tool, or data sent to a destination off the
  egress allowlist, need approval or are blocked (ADR-0016). The tracker
  keeps HMAC-SHA256 hashes keyed with a secret drawn at start, never content
  (SEC-08).
- Labels are decided in the core (`ProvenanceOf`) and only `InspectContent`
  records them; model text never explains a value; tool definitions never
  set the untrusted bit. More untrusted content never removes a taint, and
  the match mode never changes which arguments are tainted
  (`FuzzFlowAssess`).
- Flow and plan stores fail closed (ADR-0040): unrecorded untrusted content
  is blocked; a lookup error marks the call untrusted with every argument
  tainted and unexplained; a saturated session taints every argument; a full
  store refuses a new session and never evicts a live one; an unreadable plan
  is an empty plan. A store adapter must pass `flowstoretest`.
- An approval authorizes exactly one identical call (agent, server, tool,
  canonical arguments, and the session when the call has one) before it
  expires. A denied call stays denied for the approval TTL. A call without a
  session keeps its pre-session hash (ADR-0039). The agent's own identity
  or key never approves its own action. The `tool_call` decision event records the
  final outcome after approval.
- A grant's last call cannot be spent twice; if its use cannot be recorded
  the call is blocked (SEC-01).
- Tool-call arguments are never redacted (that would change semantics):
  a redact verdict becomes block.

Tests: `core/app/approvals_test.go`, `flow_test.go`, `flow_fuzz_test.go`,
`plan_test.go`, `quarantine_test.go`, `adapters/outbound/flowstore/`,
`internal/wiring/flow_test.go`, `policies/rego/cigua/*_test.rego`,
`hack/e2e/phase5-agents.sh`, `hack/e2e/phase17-containment.sh`.

## 3. Scan API authentication

`adapters/inbound/httpapi/auth.go`, `agent.go`, `api.go`.

- Bearer tokens are compared in constant time.
- Three principal kinds with disjoint rights: application keys scan and act
  only for the identities they are bound to; approver keys decide approvals
  and quarantine; query keys read search results only.
- The approver's name comes from the key, never from a header or body.
- A non-loopback listen address without keys is refused unless the operator
  passes `-allow-unauthenticated-scan-api`.

Tests: `adapters/inbound/httpapi/auth_test.go`, `query_test.go`.

## 4. MCP authorization (OAuth 2.1 enforcement point)

`adapters/inbound/guard/mcpauth.go` (T134).

- Bearer token only in the `Authorization` header (RFC 6750).
- Signature checked against configured issuer keys; the guard does not fetch
  keys on the request path.
- `iss`, `exp`, `nbf` and the audience bound to this resource (RFC 8707) are
  all checked; a token for another resource is refused.
- The client's token is never passed through to upstream APIs.

## 5. Credentials

`core/app/credentials.go`, `adapters/inbound/guard/credentials.go`,
`adapters/inbound/guard/sigv4.go`, `adapters/outbound/credentials/`,
`cmd/cigua-broker/`.

- Agents hold no reusable secret: credentials are minted per call, capped at
  `MaxCredentialTTL`, bound to an audience and cached per
  (agent, audience, tool, task) (SEC-06). A cached credential is reused only
  when it expires within the requested TTL.
- Whatever credential the agent sent is removed; the minted one lives only in
  the forwarded request's headers.
- Minting fails closed: no credential, no request (SEC-01).
- Credential values, subject tokens and SVIDs are never logged, put in errors
  or written to the audit log.

Tests: `core/app/credentials_test.go`, `adapters/outbound/credentials/*_test.go`.

## 6. Policy bundle

`policies/rego/cigua/*.rego`, `adapters/outbound/opa/`.

- Every action is decided by Rego; Go code does not add allow paths around it.
- Policy changes go through review with Rego tests; learning or automation
  never relaxes a block without human review (SEC-10).
- Severity and action ordering come from the catalog and profile, not from
  constants in Rego.
- Typed rules read only fields of their input type: the bundle is
  type-checked at load against `policies/schemas/` (generated from
  `core/app.ToolCallInput`; never hand-edited), and a rule's output must
  decode into `app.ToolCallOutput` with unknown fields refused. A parse or
  type error stops the binary at start (`opa.New`); it never runs a
  partial bundle.

Tests: `make policy-test`, `adapters/outbound/opa/schema_test.go`.

## 7. Audit log and attestation

`core/app/audit.go`, `adapters/outbound/audit/`, `adapters/outbound/attest/`.

- Entries form a SHA-256 hash chain over a canonical record; signed
  checkpoints commit to the chain head (T120).
- With an anchor (Rekor), every checkpoint carries a valid receipt.
- The WORM store never overwrites: `PutIfAbsent` keyed by sequence number, so
  two writers cannot both take a position.
- No secret or content is written to the audit log.

Tests: `core/app/audit_test.go`, `adapters/outbound/audit/*_test.go`,
`hack/e2e/phase20-compliance.sh`.

## 8. Shared guard state

`adapters/outbound/kubestate/kubestate.go` (ADR-0027).

- Updates are compare-and-swap on `resourceVersion`: a single-use approval or
  a `maxCalls` counter cannot be overspent by racing replicas; the loser gets
  `ErrConflict` and fails closed.
- A lifted quarantine is read live, never from a lagging rendered copy.

## 9. Admission and deployment

`core/app/admit.go`, `policies/rego/cigua/admission.rego`,
`adapters/outbound/kyverno/`, `api/`, `deploy/`.

- Artifacts are admitted only with verified signatures and attestations; the
  generated Kyverno policies enforce the same rule in the cluster.
- Parsers of hostile bytes run out of process with no network, read-only
  root, non-root, `seccomp: RuntimeDefault`, all capabilities dropped and
  resource limits (SEC-02). Detectors and extractors get no egress (SEC-07).

## 10. Plugin runtime

`adapters/outbound/pluginrt/`.

- A detector that is unreachable stays listed, so calls to it fail and the
  route's failure mode applies; it is never silently dropped.
- Degraded plugins are reported (ADR-0019) and shown in coverage.

## 11. Content normalization and decoding

`core/app/normalize.go`, `mutate.go`, `cipher.go`.

- Linear time on any input; shared by the guard and Bench so both see the
  same text.
- Decoding (ROT13, reversed, encodings) only adds text to inspect; it never
  removes what the original showed.

Tests: `core/app/normalize_test.go`, `cipher_test.go`, `make fuzz`.
