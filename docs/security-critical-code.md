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

## Open gaps against these invariants (2026-12-04, updated 2026-12-06)

The [hardening review](sessions/2026-12-04-hardening-review.md) applied a
143-item checklist to the areas below. These invariants do not yet hold as
written. Each gap has a backlog item
([backlog](backlog.md#hardening-review-2026-12-04)) with file and line, and
the area's invariant stays the target. On 2026-12-06 the small fixes were
applied (B160, B161, B163, B164, B166, B169, B171, B172, B204, and parts of
B188 and B203), and then the medium fixes (B144–B148, B155, B156, B159,
B179, B180, B196–B198, and part of B154), so their gaps are gone from the
table. On 2026-12-07 the maintainer decided questions Q1 and Q3: hosted
egress tools are decided in the request (B154, ADR-0016 amendment 3), and
policy objects count only in the policy namespaces (B193, ADR-0047). The
same day the rest of the review's code items were fixed (B149–B153, B157,
B165, B167, B173, B174, B177, B181–B187, B190, B192, B194, B195, B199,
B200, B202, B203, B205, B209, B210, B217; B176 and B201 in part). Its
Wave 2 the same day implemented ADR-0042 to ADR-0046: B158 (session ids
from a signed claim, the gateway or the key's task binding; grant budgets
per grant and agent), B162, B188, B189 and B191 (the authenticated guard
edge and gateway-set inputs), B170 (signed policy bundles, with keys),
B178 and B223 (plugin mTLS and coverage).
three design items were closed too: egress entries scoped to a path or
tenant (B206, ADR-0016 amendment 4), locations the agent writes (B207,
amendment 5) and encrypted reasoning items bound to the agent, session and
model (B208, ADR-0049).

| Area | Invariant | Gap | Backlog |
|---|---|---|---|
| 6 | Policy changes only through signed bundles (SEC-10) | Closed in part on 2026-12-07 ([ADR-0045](adr/0045-signed-policy-bundles.md)): every policy directory and ConfigMap bundle is verified before it compiles (`adapters/outbound/attest/policy.go`, `opa.Load`, the operator's `PolicyBundleReconciler`). Still open: signing uses keys only, not keyless Sigstore. Rollback is checked against the newest signed_at the guard loaded, kept across restarts in `-policy-state` (B232; the chart keeps it for the pod's life), and against the bundle the operator rendered; a guard without shared state (`-state=kubernetes`: the ConfigMap `cigua-policy-marks`; `-flow-store=jetstream`: the `<bucket>-policy` bucket, B480) or `-policy-state` has no mark in a new pod, and rotating the key retires old bundles. `--allow-unsigned-policy` runs unverified rules, reported as CG-POS-027 | B170 (closed); keyless signing: follow-up |
| 9 | Artifacts are admitted only with verified signatures and attestations | The Kyverno and SPIRE charts are pinned (2026-12-07), but no release meets the cosign v3.1.6 floor (GHSA-m887-h3mp-ww97, 2026-12-03): Kyverno v1.20.0 vendors cosign v3.1.3, and SPIRE 1.16.0 vendors v3.1.4 (used only with a sigstore attestor) | B176 |
| 10 | Plugin failures apply the failure mode; nothing is silently dropped | Since 2026-12-07 plugin gRPC is mTLS with pinned identities by default, and plugins report unchecked ids and skipped content (B178, B43 closed; ADR-0046). Left: the development opt-out (`plaintext: true`, chart `plugins.tls=false`) authenticates nothing, and a plugin that skips content without saying so is still read as complete | ADR-0046 |

The guard's own edge is not one of the areas above, but every area depends
on it. Since 2026-12-07 ext_proc is served with mTLS when the guard has
`-gateway-id` (chart: `guard.extprocTLS.enabled`). XFCC, the identity
header and every `x-cigua-*` header are read only from that authenticated
peer ([ADR-0042](adr/0042-authenticated-guard-edge.md)), and the route and
MCP server come from Envoy's request attributes, not from client headers
([ADR-0043](adr/0043-policy-inputs-from-the-gateway.md)). The chart's
default serves plaintext and trusts no peer, so identity-based features
fail closed until mTLS is on. The identity header is off by default (B190);
with it on, the gateway must overwrite it, which needs Envoy 1.40.0 or
later.

## 1. Runtime guard (inline path)

`adapters/inbound/guard/` (`guard.go`, `parts.go`, `protocol.go`,
`encoding.go`, `stream.go`, `budget.go`, `form.go`, `headers.go`), `adapters/inbound/extproc/`
(`server.go`, `peer.go`, `xfcc.go`, `session.go`), `cmd/cigua-guard/extproc.go`,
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
- Budgets on decompressed bytes, ratio, JSON depth (`MaxJSONDepth`, 128)
  and form parts (`MaxFormParts`, 256) apply before inspection. Input over a
  decode budget is refused whatever the failure mode: the guard cannot read
  it as the upstream does (SEC-01, SEC-04). Oversized content that decodes
  is windowed (below).
- Every `Content-Encoding` line is read, joined as one list (RFC 9110 §5.3);
  stacked or unknown codings are refused (415).
- Every value the upstream reads is inspected: a body or event that is one
  JSON string, and each field and file of a multipart or urlencoded form;
  binary parts go to the extractors (`form.go`).
- The duplicate-key check (`hasDuplicateKeys`) is a byte scanner, not a
  decoder (B66). A change to it must keep `FuzzDuplicateKeys` passing: on
  valid JSON it agrees with `encoding/json`'s tokenizer, kept in the test
  as the reference, and on other input it finds at least what the
  tokenizer finds.
- A request that would leave HTTP (`CONNECT`, extended CONNECT with
  `:protocol`, `Upgrade`) is refused at request headers (`headers.go`).
- Redaction never forwards the unredacted body: the guard masks the spans of
  fired detections itself, never forwards a plugin's redacted body, and
  blocks when a fired detection has no span (`core/app/inspect.go`,
  ADR-0046). Plugin replies with an undeclared id or a span outside the
  content are plugin failures (`adapters/outbound/pluginrt/detectors.go`).
- Windowed streaming releases only complete events and holds back the newest
  window, so an attack shorter than a window is seen whole before any of it
  reaches the client; tool-call fragments are held until complete and
  authorized (ADR-0031).
- A quarantined agent is blocked before any other decision.
- The parts of a structured value (`/v1/scan` `parts`, ADR-0072) are
  released only after the joined value was inspected and recorded, never
  when its flow state could not be recorded, and only when what is left
  passes together; the per-part passes record nothing and are bounded
  (`core/app/parts.go`, `InspectParts`).
- Encrypted reasoning items (B208, ADR-0049, `reasoning.go`,
  `core/app/reasoning.go`):
  - every item of a reply the guard reads is recorded as issued to the
    request's agent, session and model, whatever the reply's verdict;
  - only an HMAC under a key drawn at start is kept, and no record carries
    the value;
  - a request that carries an item not issued there gets `CG-AG-009`. A
    profile that sets a blocking action for it blocks, and also blocks when
    the store fails;
  - a full store records no new item and evicts no live one.

Tests: `adapters/inbound/guard/*_test.go`, `adapters/inbound/extproc/server_test.go`,
`internal/wiring/reasoning_test.go`, `hack/e2e/phase4-guard.sh`,
`hack/e2e/streaming.sh`, fuzz targets in the Makefile.

## 2. Tool-call authorization and human approval

`core/app/toolcall.go`, `flow.go`, `sessionid.go`, `egress.go`, `flowfiles.go`,
`shellwrites.go` (with the tokenizer and launchers in `launch.go`),
`weburl.go`, `contract.go`, `plan.go`, `grants.go`, `approvals.go`,
`quarantine.go`, `a2a.go`; `core/domain/egress.go`;
`adapters/outbound/flowstore/`;
`adapters/inbound/guard/a2a.go`; `policies/rego/cigua/agent.rego`,
`flow.rego`.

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
- A scoped egress entry (B206, ADR-0016 amendment 4) allows its host only
  in a URL in one argument that has no user info and the same host for
  WHATWG and RFC 3986. Every reading of its path must stay under the prefix:
  raw with `%2e` as a dot, decoded, decoded without `;parameters`, and
  decoded with slashes merged. A path still escaped after one decoding is
  outside. Every case variant of a required key must have the required
  value. An entry that could be read two ways is refused at load
  (`FuzzEgressScope`, a `net/url` differential).
- A write with untrusted values to a `writesTo` location, or to a file a
  privileged call's command line redirects, tees or writes with `curl -o`,
  `cp`, `dd of=`, `Out-File` and the like (`commandWrites`, B244, B374), makes the location an untrusted value of the session, in every
  spelling of the same file (`filePath`, `pathKeys`). If it cannot be
  recorded, the write is blocked (B207, amendment 5).
- A parent session's labels count only when `SessionIdentity.Resolve`
  (`core/app/sessionid.go`) accepts the parent: the claim's signed `act`,
  `sessionSource: client`, or, in a gateway or key session, the caller's
  own identity with live state in the parent (`parentKeys`, `parentSeen`
  in `flow.go`). Another identity's parent in a claim needs that identity's
  policy to name the claim's key too. `/v1/plans` takes its session from
  the same resolver (B235, `TestSessionParent`, `TestFlowParentIfSeen`,
  `TestParentSessionEndToEnd`).
- An A2A context or task id belongs to the identity that first used it
  (B209, ADR-0048): another identity's request or reply that names it is
  blocked (`CG-AG-005`), a refused request binds none of its ids, an
  anonymous caller binds nothing, and a store error or a full store blocks
  (`core/app/a2a.go`, `adapters/inbound/guard/a2a.go`).
- An approval authorizes exactly one identical call (agent, server, tool,
  canonical arguments, and the session when the call has one) before it
  expires. A denied call stays denied for the approval TTL. A call without a
  session keeps its pre-session hash (ADR-0039). The agent's own identity
  or key never approves its own action: approver keys cannot act for an
  agent (§3), a token cannot be both an application and an approver key,
  and in keyless header mode an approver named like the agent is refused. The `tool_call` decision event records the
  final outcome after approval.
- A grant's last call cannot be spent twice: budgets count per grant and
  agent, or in the grant's own session, never per session the call names
  (`TestGrantBudgetSpansSessions`, ADR-0044); the in-memory ledger rechecks
  the budget under the lock that spends it (`TestGrantLastCallIsSpentOnce`),
  and kubestate uses compare-and-swap. If its use cannot be recorded the call
  is blocked (SEC-01).
- An AgentPolicy `flow.mode` other than approve, strict or monitor is refused
  at load, and Rego treats one that gets through as strict.
- An argument `pattern` must match the whole value (`pattern_matches` in
  `agent.rego` anchors it). A pattern that does not compile on its own is
  refused at load and blocks in Rego, so the anchors cannot regroup it.
- Tool-call arguments are never redacted (that would change semantics):
  a redact verdict becomes block.

Tests: `core/app/approvals_test.go`, `flow_test.go`, `sessionid_test.go`, `flow_fuzz_test.go`,
`egress_test.go`, `flowfiles_test.go`, `shellwrites_test.go`, `core/domain/egress_test.go`,
`plan_test.go`, `quarantine_test.go`, `a2a_test.go`, `adapters/outbound/flowstore/`,
`adapters/inbound/guard/a2a_test.go`, `internal/wiring/flow_test.go`,
`internal/wiring/flowscope_test.go`,
`internal/wiring/a2a_test.go`, `internal/wiring/session_test.go`, `policies/rego/cigua/*_test.rego`,
`hack/e2e/phase5-agents.sh`, `hack/e2e/phase17-containment.sh`.

## 3. Scan API authentication

`adapters/inbound/httpapi/auth.go`, `agent.go`, `api.go`.

- Bearer tokens are compared in constant time, as SHA-256 digests so the
  comparison does not reveal the token length.
- A token listed twice, in one list or across lists, stops the guard and the
  worker at start (`CheckPrincipals`).
- Three principal kinds with separate rights: application keys scan and act
  only for the identities they are bound to; approver keys decide approvals,
  grants and quarantines, and cannot scan or act for an agent (403 on
  `/v1/scan`, `/v1/scan/message` and `/v1/toolcall`); query keys read search
  results, and with approver keys may report and list feedback cases
  (`feedback.go`: a query key sees case metadata, not content, and never
  reviews).
- The approver's name comes from the key, never from a header or body.
- A non-loopback listen address without keys is refused unless the operator
  passes `-allow-unauthenticated-scan-api`.

Tests: `adapters/inbound/httpapi/auth_test.go`, `query_test.go`.

## 4. MCP authorization (OAuth 2.1 enforcement point)

`adapters/inbound/guard/mcpauth.go` (T134).

- Bearer token only in the `Authorization` header (RFC 6750), sent once: a
  credential in the query, an `access_token` form field or a repeated
  `Authorization` line is refused with 400 `invalid_request`.
- With `requireAtJwt`, the JOSE `typ` must be `at+jwt` (RFC 9068 §4).
- Signature checked against configured issuer keys; the guard does not fetch
  keys on the request path.
- `iss`, `exp`, `nbf` and the audience bound to this resource (RFC 8707) are
  all checked; a token for another resource is refused.
- The client's token is never passed through to upstream APIs.

Tests: `adapters/inbound/guard/mcpauth_test.go`,
`adapters/inbound/extproc/server_test.go` (`TestRepeatedAuthorizationLinesAreRefused`).

## 5. Credentials

`core/app/credentials.go`, `adapters/inbound/guard/credentials.go`,
`adapters/inbound/guard/sigv4.go`, `adapters/outbound/credentials/`,
`cmd/cigua-broker/`.

- Agents hold no reusable secret: credentials are minted per call, capped at
  `MaxCredentialTTL`, bound to an audience and cached per
  (agent, audience, tool, task) (SEC-06). A cached credential is reused only
  when it expires within the requested TTL.
- Whatever credential the agent sent is removed (`agentCredentialHeaders`:
  `authorization`, `proxy-authorization`, `x-api-key`, `api-key`,
  `x-goog-api-key`, `ocp-apim-subscription-key`, `cookie` and the SigV4
  headers); the minted one lives only in the forwarded request's headers.
  The removal happens at request headers for every request, and a request
  without a body is minted there (`headers.go`, `CredentialHeaders`).
- Minting fails closed: no credential, no request (SEC-01). The agent gets
  the fixed reason "no upstream credential for this route"; the broker's
  error is logged with the route, agent and audience, never sent back.
- Credential values, subject tokens and SVIDs are never logged, put in errors
  or written to the audit log.

Tests: `core/app/credentials_test.go`, `adapters/outbound/credentials/*_test.go`,
`adapters/inbound/guard/credentials_test.go`, `headers_test.go`,
`adapters/inbound/extproc/server_test.go` (`TestBodylessCredentialRoute`).

## 6. Policy bundle

`policies/rego/cigua/*.rego`, `adapters/outbound/opa/`.

- Every action is decided by Rego; Go code does not add allow paths around it.
- Policy changes go through review with Rego tests; learning or automation
  never relaxes a block without human review (SEC-10).
- Severity and action ordering come from the catalog and profile, not from
  constants in Rego.
- Typed rules read only fields of their input type: the bundle is
  type-checked at load against `policies/schemas/` (generated from
  the types in `core/app/contract.go`; never hand-edited), and the tool-call
  rule's output must decode into `app.ToolCallOutput` with unknown fields refused. A parse or
  type error stops the binary at start (`opa.New`); it never runs a
  partial bundle.
- Rules fail closed on missing fields: a negated comparison is written
  `not x == true`, never `x != true`, which is undefined when `x` is absent.

Tests: `make policy-test`, `adapters/outbound/opa/schema_test.go`.

## 7. Audit log and attestation

`core/app/audit.go`, `adapters/outbound/audit/`, `adapters/outbound/attest/`.

- Entries form a SHA-256 hash chain over a canonical record; signed
  checkpoints commit to the chain head (T120).
- With an anchor (Rekor), every checkpoint carries a valid receipt.
- The WORM store never overwrites: `PutIfAbsent` keyed by sequence number, so
  two writers cannot both take a position.
- No secret or content is written to the audit log.
- The log never names a change that was refused (B129): a Scan API write is
  validated without changing anything (`Validate`, `Liftable`, `Decidable`,
  `Reviewable`, `Removable`), then audited, then made. A write that fails
  after its record is followed by a second record that never claims more
  than is known (B91): `<action>.refused` when it was refused (an error of a
  kind, `domain.ErrorKind`: a rule, or a store that rejected a stale write),
  so nothing changed; `<action>.unknown` for any other failure, such as a
  timeout after the write reached the store, which may have made the change.
  The 503 answer says so too.
- No unbounded request values in records (B174): a value a client chose is
  capped by `domain.CapField` (256 bytes, cut on a UTF-8 boundary, control
  characters replaced by U+FFFD) where it enters a finding, a decision event,
  an audit record (before hashing) or a log line. Reasons and messages are
  capped at 1024 bytes; a finding message keeps line feeds and tabs.

Tests: `core/app/audit_test.go`, `core/app/capfield_test.go`,
`core/domain/capfield_test.go`, `adapters/outbound/audit/*_test.go`,
`hack/e2e/phase20-compliance.sh`.

## 8. Shared guard state

`adapters/outbound/kubestate/kubestate.go` (ADR-0027).

- Updates are compare-and-swap on `resourceVersion`: a single-use approval or
  a `maxCalls` counter cannot be overspent by racing replicas; the loser gets
  `ErrConflict` and fails closed.
- A lifted quarantine is read live, never from a lagging rendered copy.
- A pending approval is admitted as it is created, by the rule every
  approval store applies (`ports.AdmitApproval`, B88): no more pending
  calls per agent than the cap, and no second pending approval for one
  call. The memory store holds its lock. The Kubernetes store names a
  request after its call hash and the call's requests so far, so the API
  server creates one of two identical requests and the other returns it;
  then it reads the agent's approvals back from the API server and
  withdraws its own approval, also after its caller left, when a replica
  raced it past the cap (`Store.Create`, `requestNames`, `withdraw`).
- `ToolApproval` resources are deleted only by the approval use case's
  prune (`ApproveToolCalls.sweep`, `Store.Prune`), which keeps a denial for
  at least the approval TTL so a retry of a denied call stays blocked;
  `Collect` deletes expired grants and their counters only (B86).

## 9. Admission and deployment

`core/app/admit.go`, `policies/rego/cigua/admission.rego`,
`adapters/outbound/kyverno/`, `api/`, `deploy/`.

- Artifacts are admitted only with verified signatures and attestations; the
  generated Kyverno policies enforce the same rule in the cluster.
  `admission.rego` denies when no attestation is required, when any is
  missing, when a verification problem is reported, and when a scan or
  red-team attestation lacks `passed: true`. `Admit` refuses a digest that
  is not `sha256:` and 64 lowercase hex characters before anything is
  verified.
- Rego input lists are empty, never nil: OPA converts the input through
  JSON, so a nil Go slice is `null` in Rego, and `count(null)` is undefined.
  `admission.rego` reads a missing or `null` list as empty and denies a
  `required` or `problems` value that is not a list (B395, ADR-0005
  amendment).
- Keyless signers are pinned by an exact issuer and an exact `subject`, or
  a `subjectRegExp` that the renderer anchors so it must match the whole
  certificate subject. An empty issuer, or both or neither subject field, is
  refused by the CRD (a CEL rule) and the renderer.
- Parsers of hostile bytes run out of process with no network, read-only
  root, non-root, `seccomp: RuntimeDefault`, all capabilities dropped and
  resource limits (SEC-02). Detectors and extractors get no egress (SEC-07).
- The chart's guard NetworkPolicy admits ext_proc only from
  `guard.networkPolicy.extprocFrom` (default: the `envoy-gateway-system`
  namespace) and refuses to render with an empty list. The Scan API port is
  open to the cluster unless `scanAPIFrom` narrows it; metrics stay open.

Tests: `make policy-test` (`admission_test.rego`), `core/app/admit_test.go`,
`adapters/outbound/kyverno/render_test.go`, `hack/chart-netpol-test.sh`,
`hack/e2e/phase3-admission.sh` (with `hack/e2e/crd-rules.sh`).

## 10. Plugin runtime

`adapters/outbound/pluginrt/`.

- A detector that is unreachable stays listed, so calls to it fail and the
  route's failure mode applies; it is never silently dropped.
- Degraded plugins are reported (ADR-0019) and shown in coverage.
- Plugins are reached over mTLS, with each plugin's identity pinned
  (ADR-0046 decision 1, `transport.go`, `credentials/mtls`). Plaintext is
  accepted only to loopback and Unix sockets, or where the plugins file says
  `plaintext: true`; otherwise the file does not load.
- A plugin reads all of its input or says what it skipped (SEC-26,
  ADR-0046 decision 4): `uninspected` for content, `checked_ids` for ids.
  The guard applies the failure mode to a gap on an enabled id or to any
  skipped content, on the normalized copy too (B223, `core/app/gaps.go`).
  An undeclared checked id or an uninspected span outside the content
  fails the reply. ml-detectors classifies every window and splits a window
  until each model reads it whole, and reports input over
  `CIGUA_MAX_INPUT_CHARS`; Coraza reports a body with more JSON leaves than
  `SecArgumentsLimit` and fails on rule 200004/200005. A caller that does
  not set `reads_coverage` gets an error instead. Sampling is an explicit
  opt-in (`CIGUA_WINDOW_MODE=sample`).
- Failures are counted per cause (timeout, unavailable, bad reply, other
  error), so one cause cannot add to another's count. A timeout on input
  larger than the plugin's input budget (the `max_input_bytes` it declares,
  or `maxInputBytes`; default 64 KiB, B226), a refusal of the input and an
  uninspected reply do not count: a client cannot degrade a plugin for
  everyone by choosing its input (B181). Nor by loading it: timeouts degrade
  a plugin only when it also fails a liveness check, a call with a few bytes
  and 10 s to answer (B226, `health.alive`, `GRPCDetectors.checkAlive`).

Tests: `plugins/ml-detectors/test_detector.py` (`test_windows_cover_all`,
`test_dense_window_is_split_to_the_token_budget`,
`test_oversized_input_is_not_inspected`, `test_not_inspected_reaches_the_guard`),
`plugins/coraza-detector/detector/limits_test.go` (`TestArgumentsLimit`,
`TestArgumentsLimitReportsUninspected`, `TestRule200005FailsTheCall`),
`adapters/outbound/pluginrt` (`TestPluginHealthCountsPerCause`,
`TestLoadDoesNotDegradeAPlugin`, `TestLivenessCheckDecidesTimeouts`,
`TestHungPluginDegradesOnItsDeadline`, `TestOversizedTimeoutsDoNotDegrade`, `TestUninspectedRepliesDoNotDegrade`,
`TestDescribeDeclaresTheInputBudget`, `TestDetectReportsCoverageGaps`,
`TestPluginMutualTLSPinsTheIdentity`, `TestPlaintextOnlyOnLoopback`,
`TestLoadConfigTransport`), `core/app/gaps_test.go`,
`adapters/outbound/credentials/mtls` (`TestPinnedMutualTLS`),
`hack/chart-plugin-tls-test.sh`.

## 11. Content normalization and decoding

`core/app/normalize.go`, `unicode_tables.go` (generated by
`hack/unicodegen`), `visible.go`, `window.go`, `mutate.go`, `cipher.go`.

- Linear time on any input. One normalizer and one windowing, shared by the
  guard, Bench (`detectWindowed`) and the agent-config scanner
  (`core/app.Normalize`, `app.VisibleText`), so all of them see the same text.
- Invisible characters are Unicode's `Default_Ignorable_Code_Point` plus the
  other format characters that do not render, and look-alike letters come
  from UTS #39 confusables. Both tables are generated from the Unicode data,
  and a drift test fails when Go's Unicode tables disagree.
- Any span up to the window overlap (16 KiB) is inside one detector window.
- Decoding (ROT13, reversed, encodings) only adds text to inspect; it never
  removes what the original showed.

Tests: `core/app/normalize_test.go` (`TestNormalizeDefaultIgnorable`,
`TestDefaultIgnorableTable`, `TestNormalizeConfusables`,
`TestNormalizeDecodesInsideJSON`), `window_test.go`
(`TestWindowOverlapCoversLongestKnownInjection`,
`TestWindowBoundsContainEveryPayloadUpToTheOverlap`), `bench_test.go`
(`TestRunBenchWindowsLikeTheGuard`), `visible_test.go`, `cipher_test.go`,
`plugins/agent-config-scanner/rules/evasion_test.go` (`TestVisibleMatchesCore`),
`make fuzz`.
