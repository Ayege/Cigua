# ADR-0015: Inspect by default, and fail closed on what cannot be read

- Status: Accepted (amended 2026-12-28: HTML that no extractor serves)
- Date: 2026-12-02

## Context

A black-box test of the guard on 2026-12-02 found about 70 ways to get
content or tool calls past it. Almost all had one of four causes:

1. **Allowlisted fields.** The parser named the fields it inspected (user
   messages, tool results, `content[].text`). Everything else passed
   unseen: assistant history, unknown roles, tool descriptions, new block
   types, `reasoning_content`, MCP `structuredContent` and resources.
2. **Raw-text fallback.** A path the guard did not know, a JSON-RPC batch, an
   escaped `"jsonrpc"` key or a body that failed to parse was inspected
   as raw bytes, or not at all. JSON `\u` escapes then hid the payload, and a
   body the upstream would still accept was forwarded.
3. **Streams as text only.** Server-Sent Events were reduced to assistant
   text, so tool calls in a stream never reached `AgentPolicy`, and MCP
   results sent over SSE were empty to the guard.
4. **Size bought a fail-open.** A body over 4 MiB exceeded the gRPC message
   limit of every detector, a body near 1 MB exceeded a detector's deadline,
   and the prompt failure mode is open. Padding disabled detection.

Separately, the Scan API listened on all interfaces without keys unless the
operator set them, anyone who could reach it could approve a pending tool
call under a made-up name, and tool calls from identities with no
`AgentPolicy` were allowed unless a flag was set.

## Decision

1. **Every string is inspected.** The guard decodes the JSON document and
   walks all of it. Known fields decide direction and role (system text,
   tool results, tool calls). Every other string is inspected as untrusted
   content in the direction of the message. Only short single-token protocol
   constants (no spaces) under a fixed set of keys (`role`, `type`, `model`,
   ids) are skipped, and only for protocols the guard knows; for any other JSON API nothing is
   skipped (`FormatJSON`).
2. **The protocol is decided from the decoded document**, not from bytes.
   JSON-RPC batches are supported. The path is normalized (query, trailing
   slash).
3. **A body the guard cannot read the way the upstream will is refused.**
   Malformed JSON on a JSON API and any object with a duplicate key are
   blocked (400 for requests, 502 for upstream replies), whatever the
   failure mode. This extends SEC-01.
4. **Streams are reassembled.** SSE and newline-delimited JSON are parsed
   event by event. Text fragments are joined per JSON path, tool-call
   fragments per call (OpenAI, Anthropic, Open Responses), complete calls in
   an event are found by shape (Gemini, Ollama, Bedrock), and JSON-RPC
   messages inside a stream are inspected as MCP.
5. **Binary payloads are not text.** A base64 blob or `data:` URL is
   inspected when it decodes to text. Otherwise it is counted and left to
   the Extractor pre-pass (ADR-0014).
6. **Content is windowed, and size fails closed.** A body larger than 64 KiB
   is sent to each detector in overlapping 64 KiB windows, at most four at a
   time, with one detector timeout per window, up to ten (amendment
   2026-12-10). If a detector still fails on such a body,
   the runtime policy blocks it. Small content keeps the profile's failure
   mode.
7. **Secure defaults.**
   - With no API key, the Scan API refuses `/v1` calls unless it listens on
     loopback or `-allow-unauthenticated-scan-api` is set.
   - Only approver keys (`CIGUA_APPROVER_KEYS`) decide approvals. The
     approver recorded is the key's name; the `X-Cigua-Approver` header is
     used only when the API has no keys at all (local use).
   - An API key can be bound to the agent identities it may act for.
   - `-require-agent-policy` defaults to true. It applies once at least one
     `AgentPolicy` is loaded, so a chat-only deployment is not affected.
8. **The property is tested, not only the cases.** `FuzzCanary` checks that
   a marker placed in any string of any JSON body either reaches a detector
   or the body is refused. The cases found are kept as a regression suite.

## Consequences

- More text reaches the detectors: assistant history, tool definitions and
  metadata. Latency and false positives can rise. Tool definitions are
  inspected as `TOOL_RESULT`, which fails closed by default, so an agent
  request is blocked while a detector for that direction is down.
- Requests with duplicate keys or trailing bytes, which some clients send by
  mistake, are now rejected.
- Deployments that used the Scan API without keys from other pods must set
  `guard.apiKeysSecret` or opt out explicitly. Deployments with at least one
  `AgentPolicy` must cover every identity that makes tool calls.
- A very large body costs many detector calls. With a slow detector it is
  blocked instead of passed. Profiles that expect long documents should raise
  `detectorTimeoutMs` or run faster detectors (sizing in
  [operations.md](../operations.md#large-documents)).
- Streams are still buffered in full before the client sees them. Inspecting
  while streaming is a separate design (open item).

## Alternatives considered

- **Extend the allowlist with the missing fields.** Rejected: providers add
  fields faster than a list can follow, and each miss is a silent bypass.
- **Raise the gRPC message limit to the body cap.** Rejected as the only
  measure: it needs every third-party plugin to raise its own limit, and a
  detector that takes seconds per megabyte still times out.
- **Fail closed for every detector failure.** Rejected: an outage of one
  detector would stop all chat traffic. Failing closed only above one window
  removes the attacker's lever without changing availability for normal
  prompts.
- **Refuse to start without API keys.** Rejected: the liveness probe and
  ext_proc share the process. Locking the API has the same effect and keeps
  the pod healthy.

## Amendment (2026-12-10): one timeout per window (B233)

Decision 6 gave a windowed body one detector timeout per four windows, as
if a plugin answered four windows in the time of one. A plugin short of
CPU answers them one after another, so a 512 KiB benign document run
beside other large bodies on a 2-vCPU runner missed its 9 s deadline and
was blocked (B233). The deadline is now one timeout per window, up to ten
(`deadlineFactor`, `core/app/window.go`).

- **Security:** unchanged. A window that fails still blocks the body
  whatever the failure mode, what the other windows found still counts, and
  the cap is the same, so no body waits longer than ten timeouts. A larger
  deadline only lets a slow plugin finish; it never turns a failure into a
  pass.
- **Cost:** a plugin that is hung, not slow, now holds a body of two to
  36 windows longer before it is blocked: up to ten timeouts instead of
  one per four windows. With the chart's 1000 ms that is 10 s, under the
  gateways' 30 s `ext_proc` message timeout. Small content is unchanged.
- **Limit:** content over ten windows (about 480 KiB) gets no more time,
  so its plugins must answer windows side by side. Under heavy contention
  on one laptop, the 11-window `ok-512k-document` was still blocked in one
  run of three (`docs/operations.md`, Large documents).
- **Rejected:** no cap. It would let one body hold a request for as many
  timeouts as it has windows (171 at the 8 MiB body cap), past the
  gateway's timeout. Measuring plugin speed at run time and scaling the
  deadline from it was rejected too: a plugin slowed by load would get ever
  longer deadlines, and requests would pile up behind it (T172).

## Known gaps (2026-12-04 hardening review)

The [hardening review](../sessions/2026-12-04-hardening-review.md) found
places where the code does not yet meet this decision. All of them are
closed now (below).

Closed on 2026-12-07:

- **§8, replies (B203):** `FuzzCanaryReply` checks the property for
  replies: if a client reads a string with the marker (a JSON document, an
  NDJSON line, a WHATWG event of a reply labelled `text/event-stream`, or
  the body as text), the reply is blocked or held, or a detector saw the
  marker. Its oracle shares no code with the guard's parsers
  (`TestReplyTextsOracle`); its one exclusion is the Responses echo of
  `instructions` and `tools` (§3). It runs in `make fuzz` and the fuzz
  gate. It found three gaps, now fixed:
  - a line of spaces ended an SSE event, so a JSON document split there
    was read as raw text with its escapes undecoded; only an empty line
    ends an event now, and a `data` line without a colon adds an empty
    line, as WHATWG says. `TestSSEFramingWHATWG` is a hand-written table
    (it replaces a test whose expected value repeated the code's rule);
  - a reply sniffed as SSE without the `text/event-stream` label skipped
    the lines outside events, which a client that trusts the label reads;
    the whole body is now inspected as text too;
  - top-level JSON strings (§1, B149): a body, SSE event or NDJSON line
    that is one JSON string is inspected, decoded. On a path with no
    format, the decoded text is inspected next to the raw body.

Closed on 2026-12-06 (medium fixes):

- **§3, upstream replies (B144):** a reply that claims JSON but is not
  strict JSON (`NaN`, trailing bytes, UTF-16/32) is refused with 502. One
  leading BOM is skipped, as lenient clients skip it. A raw-text reply on an
  MCP route is a tool result. Tests: `TestResponseBypasses`,
  `TestMCPTextReplyIsAToolResult`.
- **§4, streams (B145, B146):** SSE lines end at CRLF, LF or a bare CR and a
  leading BOM is stripped, in the parser and in the windowed boundary
  finder (`TestSSEFramer`). A JSON document labelled `text/event-stream`
  with no events is read as a document.
- **§4 and §1, tool-call shapes (B147):** Chat `custom` calls, streamed or
  not, are authorized by name. `local_shell_call`, `shell_call`,
  `computer_call` and `apply_patch_call` carry no name, so they are
  authorized as `local_shell`, `shell`, `computer` and `apply_patch`, with
  the action as arguments (`TestNamelessCallShapesAreAuthorized`).
- **§3, duplicate keys (B148):** a key that repeats a protocol key in
  another case, under Go's case folding (`ſ` is `s`), or that holds a NUL,
  is a duplicate. Folding is limited to protocol keys, so user data such as
  `id` and `ID` in arguments is not refused.

The planned rule that closes the reply-side gaps is SEC-22 (proposed,
[ADR-0012 amendment](0012-expansion-security-baseline.md#amendment-2026-12-04-proposed-sec-21-to-sec-27)).

## Amendment (2026-12-08): request formats

Triage of the request-format items left by the Phase 11 review. The rule
for each: fail closed where the guard cannot tell what a request is, and
leave generic JSON APIs working.

- **§2, routes configured for JSON-RPC (B55).** The guard now reads a
  route's GatewayPolicy `spec.protocols` (and `spec.mcpAuth`, which only an
  MCP server's route has; `domain.GatewayRoute.Carries`). On a route that
  carries MCP or A2A, an object that names a `method` (in any case) without
  a `jsonrpc` member is refused as an ambiguous JSON-RPC message: a server
  that does not check the version would run it, while the guard would read
  generic JSON and record no tool call. It is not refused on other routes,
  where a JSON API may use `method` for its own purposes, and where the
  guard has no configuration that says the upstream speaks JSON-RPC. Test:
  `TestUnversionedCallOnAJSONRPCRoute`.
- **§3, requests that start like JSON (B59).** A request body that starts
  with `{` or `[` but is not one strict JSON document was read as plain
  text on a path with no format. Lenient servers read a document from it:
  Go's `json.Decoder` (gin, Ollama) and Jackson take the first value and
  ignore the rest, Python's `json` reads `NaN`. That document's tool
  results, provider-run tools and reasoning items were then labelled as
  the user's text, or not decided at all. Such a body is now refused on
  every path, as a reply is (B144). JSON lines (every line one JSON value)
  stay readable, under every reading: each line is read as a request
  document, and the raw text is inspected too; nothing is written back, so
  a redaction blocks, and a line that claims JSON-RPC is refused. On a
  route configured for MCP or A2A, JSON lines are refused too. Cost: a
  text body that only begins with a bracket (`[INST] ...`) is refused.
  Test: `TestMalformedJSONRequests`.
- **§2, MCP and A2A task methods (B60).** A2A 0.3 methods were read by
  the `tasks/` prefix, which MCP 2025-11-25 tasks share, so an MCP
  `tasks/result` (the tool result of a task) was inspected as an A2A
  reply: RESPONSE direction, failing open by default, not TOOL_RESULT.
  A2A 0.3 methods are now read by name. `tasks/result` and `tasks/list`
  are MCP's. `tasks/get` and `tasks/cancel` are in both protocols; they
  read as A2A unless the route is configured for MCP only, because the A2A
  reading binds their task id to its identity (ADR-0048) while the MCP
  reading only changes the direction of a Task status. A route configured
  for exactly one of MCP and A2A reads every JSON-RPC message as that
  protocol: the operator's configuration names the upstream's protocol,
  which a method name shared by both cannot. Test:
  `TestTaskMethodsFollowTheProtocolThatDefinesThem`.
- **§1, constants in data (B61).** A short single token under a
  structural key (`id`, `status`, `category`, `kind`, ...) was skipped in
  every known format, including inside a tool result and an MCP or A2A
  message, where those keys are the tool's or the agent's own fields: an
  AWS key id under `category` in an MCP `structuredContent` was not
  inspected. Constants are now skipped only in the provider's envelope.
  Below the object that holds a tool result (a `tool` message, a
  `tool_result` block, a `functionResponse`, a provider-run tool's output)
  every string is inspected; the result's own envelope (`role`,
  `tool_call_id`, `type`) is not. An MCP or A2A message is walked like an
  unknown JSON API, ids included, except its version (`"2.0"`) and a
  method that is an identifier: the guard reads those to dispatch the
  message, and an A2A method seen as content of the untrusted message that
  names it would read to flow control as a tool name the content chose.
  Remaining: short tokens in the provider's envelope (a `tool_call_id`, a
  `model`) and in LLM provider streams are still skipped. Test:
  `TestConstantsInDataAreInspected`.
- **§5, text under a media label (B62).** In a block that declares a media
  type, any base64-valid string of 8 or more characters was a payload, and
  bytes that decoded to text under a binary type (`image/png`,
  `image/svg+xml`) went only to the extractor. Text sniffs as
  `text/plain`, for which no extractor is registered, so it was an
  unresolved part, flagged in prompts but never inspected; an SVG went to
  an image extractor, which renders it but does not read its source.
  Decoded text now always reaches the text detectors, and under a binary
  type it is a part too, as a multipart upload already was (`addDecoded`,
  shared by both). A typed string that does not decode (a `data:` URL
  whose payload is not base64), or one under 512 characters that decodes
  to no format `http.DetectContentType` knows, is also inspected as
  written, without a setter, so a redaction of it blocks. Remaining: a
  short string whose decoding starts with a known magic number is a part
  only, left to the extractor; one the extractor cannot read is unresolved
  (flagged in prompts, blocked in tool calls and results). Test:
  `TestTypedMediaWithTextIsInspectedAsText`.

## Amendment (2026-12-10): streams and limits

- **§5, what counts as text (B360).** Bytes were text only when they were
  valid UTF-8 and 90% printable. A body with one byte that is not UTF-8,
  on a path with no format, was an unresolved part, flagged in prompts but
  never inspected, while every lenient reader reads it as text: Go's
  `encoding/json`, the WHATWG `TextDecoder` and Python's
  `errors="replace"` read such a byte as U+FFFD and go on. FuzzCanary
  found it with a JSON string. Bytes are now read the way those readers
  read them: a byte that is not UTF-8 is one character that is not
  printable, and 90% printable is still the bar (`isText`). A text ratio
  alone can be gamed by padding text with such bytes, so a raw body or
  form value that is not text is also inspected as text, besides the
  part, unless its bytes are a binary format `http.DetectContentType`
  knows (an image, audio, video, a font, a PDF, an archive) or its
  Content-Type declares one: the upstream gets the bytes themselves, and
  framing such as protobuf or msgpack carries plain UTF-8 strings.
  Decoded bytes that sniff as a binary format are always a part too, so
  an image with long text chunks still reaches its extractor. Remaining:
  text padded past the bar under a declared binary type (`image/png`) is
  a part only, decided by the multimodal policy (since B435, 2026-12-11,
  only under a type the sniffer cannot verify; see below); UTF-16 and
  UTF-32 bodies were B361 (amendment of 2026-12-11). Every decoded payload, an image too, now reads to its end
  instead of stopping at the first byte that is not UTF-8, so `isText`
  stops once more than a tenth of the bytes are not printable and reads
  ASCII without decoding it: 4 MiB of image bytes take about 5 ms instead
  of 45 ms, and nothing is allocated (`BenchmarkIsText`, Apple M2 Pro,
  go1.27.4). Tests: `TestTextWithInvalidUTF8IsInspected`, `TestIsText`,
  FuzzCanary, whose oracle now also reads a body that is not JSON as text.
- **§3, duplicate keys read once (B66).** Every body, stream event and
  `arguments` string was decoded twice: once into the document and once
  through `encoding/json`'s tokenizer to find repeated keys, which boxed
  every token. The repeat check is now a byte scanner over the bytes the
  decoder accepted: a key written in ASCII without escapes is compared in
  place, any other is decoded as `encoding/json` decodes it, and protocol
  keys fold as before. A small chat chunk drops from 90 to 40 allocations
  and from 4.4 to 2.4 KB (`BenchmarkDecodeStreamEvent`, Apple M2 Pro,
  go1.27.4); a 200-event stream through `Engine.Response` from 13,131 to
  7,529 allocations and from about 2.5 to 0.9 ms (`BenchmarkResponseSSE`).
  The one decoder left per event is what keeps numbers as written
  (`UseNumber`); `encoding/json/v2`, whose decoder can be reset, is still
  behind `GOEXPERIMENT=jsonv2` in go1.27. `FuzzDuplicateKeys` holds the
  scanner to the tokenizer, kept in the test as the reference.
- **One request limit (B317).** A request had two: the decoder's 8 MiB
  for an encoded body, and the local guard's 16 MiB read cap for any body
  (`proxy.MaxBody`), while ext_proc read raw bodies up to Envoy's buffer
  with no limit of its own. A raw 12 MiB request passed and a gzip one
  decoding to 12 MiB was refused. There is now one limit,
  `DecodeLimits.MaxRequestBytes`, 32 MiB by default, which
  `Engine.Request` applies as received and as decoded on every path; the
  local guard reads one byte past it, and the Scan API allows it plus
  1 MiB for a call's other fields. Requests get more than the 8 MiB
  replies get because they carry images and files inline, and the
  providers accept far more (Anthropic Messages 128 MB, Gemini inline data
  100 MB, OpenAI 512 MB per request, read 2026-12-10). The limit is the
  memory the guard spends on one request, so it is a process setting
  (`-max-request-bytes`, chart `guard.maxRequestBytes`), not a profile one;
  a request above it is blocked with 413, never inspected in part.
  Upgrade: encoded requests up to 32 MiB decoded now pass, the local
  guard's raw limit rises from 16 to 32 MiB, and an ext_proc request over
  32 MiB, which was inspected before, is now blocked. Test:
  `TestRequestHasOneLimit`, `TestLocalGuardBoundsARequest`,
  `TestScanAPIBodyFollowsRequestLimit`.
- **The path to the guard takes the request limit (B434).** Two limits
  in front of the guard were far smaller than its own, so a request
  between them failed before the guard saw it. Envoy buffers a body for
  BUFFERED ext_proc only up to its stream buffer limit, which is the
  per-connection buffer unless the route raises it (Envoy 1 MiB, Envoy
  Gateway 32 KiB by default), and answers 413 to a request past it, 500 to
  a reply; the shipped configs did not raise it. And Envoy sends a
  buffered body to the guard in one gRPC message, which the guard's server
  refused past gRPC's 4 MiB default, so Envoy failed closed with 500.
  Decision: the shipped configs raise only the stream's body buffer to
  the chart's `guard.maxRequestBytes`, with `request_body_buffer_limit` on
  the standalone Envoy virtual host (Envoy 1.36.0 or later) and
  BackendTrafficPolicy `requestBuffer` with `mode: LimitOnly` on Envoy
  Gateway (v1.10.0 or later). In Envoy 1.40.2 that value raises the
  stream's one buffer limit, used for requests and replies, and never
  lowers it (`ConnectionManagerImpl::ActiveStream::refreshBufferLimit`,
  `FilterManager::setBufferLimit`). The per-connection buffers keep their
  defaults: raising them to 32 MiB would let every connection hold that
  much under back pressure, while the stream limit is spent only by a
  body ext_proc buffers, which the guard holds in full anyway. The
  ext_proc server accepts a message of the larger of the request and
  reply limits plus 1 MiB (`extproc.ServerOptions`). The chart renders no
  gateway config, so its install notes warn when `guard.maxRequestBytes`
  is larger than the shipped 32 MiB. Upgrade: requests between Envoy's old
  limit and 32 MiB, and requests and replies between 4 MiB and the
  guard's limits, now reach the guard instead of failing with 413 or 500;
  a standalone Envoy older than 1.36.0 refuses the config. Test:
  `TestServerOptionsTakeAWholeBufferedBody`,
  `hack/chart-request-limit-test.sh`, and a request of exactly 32 MiB
  through both gateways in `hack/e2e/gateway-inputs.sh` (passed on
  2026-12-28, Envoy 1.40.2 and Envoy Gateway v1.10.0).
- **§1, constants in streams (B61).** The B61 fix left streams out: the
  stream reader skipped a short single token under a structural key in
  every event, so `data: {"status":"AKIA..."}` on an unknown JSON API was
  never inspected while the same reply buffered was, and a Cohere
  citation, which repeats a tool's output or a document with their own
  fields (`sources[].tool_output`, `sources[].document`), skipped their
  `id` and `status` both streamed and buffered. Streams now skip
  constants exactly where the buffered reply of the same format does
  (`strictFormat`: an unknown JSON API has no envelope), and Cohere
  citation sources are tool results (`hostedResultFields`), walked strict
  and labelled untrusted like the other provider-run tool results (T193).
  Decision on envelope ids: `tool_call_id`, the other id keys and `model`
  stay skipped in a provider's envelope. In a reply the provider writes
  them, not the model, so an injection cannot choose them; in a request
  the client echoes the provider's ids and names its model. A constant
  holds no space and at most 64 bytes of `A-Za-z0-9_.:/-`, so it cannot
  carry a sentence, and ids are random strings that secret detectors read
  as keys: a redaction there would change an id and break the pairing of
  a call with its result, which the provider then refuses. Test:
  `TestConstantsInDataAreInspected`.
- **§3, a Gemini array is a stream by its shape (B69, triage).** A JSON
  array of Gemini chunks (`streamGenerateContent` without `alt=sse`) was
  read as a stream only on a Gemini path. Behind a gateway path that hides
  the Gemini one the guard sees a route of no known format and walked the
  array as a list of values, inspecting each chunk's text apart, while the
  client joins it: a key split over two chunks was never seen whole. SSE
  events, by contrast, are read by their shape on every route. Decision:
  on a route of no known format an array whose elements are all Gemini
  chunks (objects with `candidates`, `promptFeedback` or `usageMetadata`,
  none JSON-RPC) is read as a stream, as the protocol is detected from
  the decoded document elsewhere (§3). Other routes keep their format:
  a provider path names the upstream, and an array of other objects is a
  list whose values a client does not join. The array is bounded like any
  stream (131,072 chunks, B65), and, as in every stream, a redaction there
  blocks (it was rewritten in place before). Test:
  `TestGeminiArrayStreamIsReadAsStream`.

## Amendment (2026-12-11): grounding sent to detectors (B508)

Every window of a body went to a detector with the whole grounding
context. On ext_proc and the local guard a reply's grounding is the
request's prompt text (`x-cigua-grounding: prompt`), up to the 32 MiB
request limit, and the Scan API takes `grounding_context` up to its body
limit. So a prompt over 8 MiB made every Python detector refuse every call
on the reply (the SDK's gRPC receive limit; a Go plugin's default is
4 MiB), and the reply fell under the route's failure mode, open for chat;
the bytes sent grew with the window count.

Sending the grounding once per body is not possible without a contract
change: every Detect call stands alone, and a plugin keeps no state between
the windows of one body. Decision: the guard caps it. A detector call
carries at most `GroundingBytes` (64 KiB, one window) of grounding: the
head of a longer context, cut on a UTF-8 boundary, with the attribute
`grounding_truncated` set to the full length in bytes (`capGrounding` in
`detectWindowed`, so Bench sends what the guard sends). The guard owns the
attribute: a caller's value never reaches a detector. A call is then at
most a window, up to four times that in the normalized copy, plus 64 KiB
of grounding and the attributes, far below the Python SDK's 8 MiB, which
stays (`MAX_RECEIVE_BYTES`) and is tested against that size.

What happens past the cap, on security grounds. Grounding only ever
exempts a response: a grounding check (`CG-GND-001`) flags a response the
context does not support. A context cut short supports fewer responses,
so the check flags more, not less, and an attacker who pads the prompt to
push context out only makes the replies in their own session look less
grounded. Dropping the grounding past the cap was rejected: a check with
no context does not run (ml-detectors returns nothing), so padding would
turn it off. Calling every cut context a coverage gap was rejected too: a
detector that reads less than the cap (the ml-detectors NLI check reads
only the head that fits beside a response window in 512 tokens) would
fail every reply to a long prompt for nothing. The head is kept because
that is what detectors keep when they truncate themselves, so the cap
never changes what such a detector reads. Residual: an NLI model that
weighs a contradicting passage could rate a response better grounded
against the head when the cut drops that passage. A plugin that reads
past 64 KiB, and cannot accept that, leaves its grounding id out of
`checked_ids` when `grounding_truncated` is set, and the failure mode
applies (ADR-0046). Bedrock contextual grounding (cloud-guardrails) takes
a source of 50 or 100 text units by Region and fails the call past it, so
in Regions with 50 a 64 KiB head of ASCII still fails, as the whole
context did. Tests: `TestGroundingIsCappedPerCall`,
`test_receives_the_largest_request_the_guard_sends`.

## Amendment (2026-12-11): attributes sent to detectors (B522)

The attributes went whole with every window as the grounding did before
B508, and nothing bounded a value a client chose: a model name in a
request, a tool name, or any of the Scan API's `attributes`. A model name
of 10 MiB could make every Python detector refuse every call on a
one-window prompt (gRPC receive limit), so the prompt fell under the
route's failure mode, open for chat, and passed with only a flag.

Decision: a detector call carries each attribute value as at most its
first `AttributeBytes` (128 KiB, two windows), cut on a UTF-8 boundary
(`capAttributes` in `detectWindowed`, beside `capGrounding`). Only the
detector calls get the cut values: the runtime decision, the findings and
the decision record keep the whole attributes. The Scan API refuses
`attributes` whose names and values pass 128 KiB together with 400, so a
caller cannot pass the cap with many short values. Two windows hold a
profile's topic list at the CRD's limits (256 topics of 256 bytes); only
the render allowlist (256 hosts of 512 bytes) can pass it, and a cut
allowlist trusts fewer hosts, so the exfiltration check flags more.
Dropping a long value was rejected: dropping the profile's topics would
turn its topic rails off. Refusing the content was rejected: a cut model
name does not change what a detector finds in the content, which is still
inspected. No `attributes_truncated` attribute is set: the detectors read
short values (a role, a tool name, the topics, the report floor), which
the cap leaves whole. Tests: `TestAttributesAreCappedPerCall`,
`TestScanAPIRefusesOversizedAttributes`.

## Amendment (2026-12-11): a declared image type its bytes are not (B435)

The B360 residual: an upload or raw body declared `image/png` whose bytes
are text padded past the 90% bar with bytes that are not UTF-8 was a part
only. No PNG decoder reads it, so the extractor failed and the multimodal
policy decided (a flag in prompts), while the upstream got the bytes and a
lenient reader reads the text in them. Decision: a declaration counts as
the content sniffer reads it. PNG, JPEG, GIF, WebP and BMP files always
start with a signature `http.DetectContentType` reads, so bytes declared as
one (or as an alias clients still send: `image/jpg`, `image/pjpeg`,
`image/x-png`, `image/x-bmp`, `image/x-ms-bmp`) that do not sniff as any known format are no such image:
`SniffMediaType` returns `application/octet-stream` for them, and an
upload of them is inspected as text besides the part, as an upload of no
declared type is. A format the sniffer cannot verify (HEIC, AVIF, TIFF,
FLAC) keeps its label: reading every such upload as text would send
megabytes of compressed noise to the text detectors, each window a chance
of a false positive and a failure that blocks whatever the mode (T129).
Printable runs were rejected: junk every few characters keeps runs short
while a reader still reads the text. Base64 payloads in JSON are
unchanged: the provider decodes them by their declared type and refuses
bytes that are not that format. Tests: `TestSniffMediaType`,
`TestTextWithInvalidUTF8IsInspected`.

## Amendment (2026-12-11): UTF-16 and UTF-32 requests (B361)

A request body in UTF-16 or UTF-32 that does not start with `{` or `[` in
its first byte (big-endian, or behind a byte order mark) was read as text
or a binary upload. Python's `json.loads` and Jackson read such bytes as a
JSON document: they tell the encoding by a byte order mark or by NUL bytes
among the first four (`json.detect_encoding`, RFC 4627 §3). So a
UTF-16 document with a tool result in it reached the upstream with its
structure while the guard saw NUL-interleaved bytes, which no text
detector matches.

Decision, as for replies (T191): the guard decodes such a body the way
those readers tell it (`wideText`). One that is text and starts like JSON
is refused with 400 on every path: the guard does not read its structure,
and RFC 8259 §8.1 asks for UTF-8 between systems. Text that does not
start like JSON (a UTF-16 note, a JSON string), and a UTF-16 or UTF-32
form value, file or base64 payload, is inspected decoded, besides the part
an upload is; a code unit that is no character counts as not printable,
so a binary file that starts with NUL bytes (an MP4 box size) is not
text. The bytes as written are still read as text where they were before
(an upload of no binary format, B360): ASCII among NUL bytes can look like
UTF-16 to `json.detect_encoding` and still be what a lenient reader reads.
Tests: `TestWideRequestBodies`, FuzzUpload, whose oracle reads a body
behind a UTF-16 byte order mark with `utf16.Decode`, and the FuzzCanary
seed `b361-utf16-looking-bytes`.

## Amendment (2026-12-28): HTML that no extractor serves (B648)

Since B400 an HTML part is text for the detectors and also a part for the
extractors, and with no extractor for HTML it was unresolved: blocked in
every tool call and result. The chart ships every extractor off, so a
default install blocked every HTML tool result, such as a mail body from a
Gmail-type MCP server, with no setting to change it.

Decision of the maintainer on 2026-12-28: such a part is no longer blocked
on that ground alone when its text was inspected.

- **Default.** The detectors get the whole decoded markup, as before B400,
  hidden elements, comments and attributes included. The guard flags the
  message and reports `CG-PI-006` (low): no extractor checked the part for
  hidden elements.
- **Strict keeps the block.** No new field: the strict example profile has
  the rule `{id: CG-PI-006, action: block}`. A rule for this id with an
  action stricter than `flag` blocks the part in a tool call or result, the
  directions this amendment opens, and nowhere else, so strict decides on
  every file in every direction as it did before. The existing
  `spec.multimodal.unresolved` has a say too: `flag` (the default) lets the
  part through, any stricter action blocks it in a tool call or result, and
  applies to every unresolved part in prompts and replies.
- **Fails closed where the text was not read** (§3): a `data:` URL that
  does not decode, the size and part limits, a charset the guard does not decode or
  two declarations of which it cannot read one, another format under an HTML
  label, an extractor that failed or has not described itself yet. A detector
  that fails follows the failure mode, closed for tool results.
- **Only HTML.** A PDF, an Office file, an image or audio has no text to
  read without an extractor and stays refused.
- **MCP resource contents.** Every one carries a `uri`, which was read as a
  remote reference when the object also declared a media type, so
  `resources/read` replies with a media type were blocked even with an
  extractor. A `uri` beside a `blob` or `text` now only names it; it is
  still inspected as text.

Why: the text is still inspected, so the block bought only the check for
hidden elements, at the price of every HTML result on a default install,
which teaches operators to turn the guard off. The cost is that text split
by tags, or built by the page, is weaker evidence in raw markup than in an
extractor's text; [known gaps](../known-gaps.md#html-is-read-as-markup-when-no-extractor-serves-it)
lists what still passes.

Rejected: keeping the block and saying so in the install guide; parsing HTML
in the guard process to find hidden elements (ADR-0014, decision 3: document
content is parsed out of process); a new profile field, since
`multimodal.unresolved` and a detection rule already say what a profile does
with parts nobody checked; `unresolved: block` in the strict profile, which
would also block the images and files in prompts and replies that strict
flags. Tests: `TestHTMLWithoutAnExtractorIsReportedNotBlocked`,
`TestHTMLTheGuardCannotReadStaysRefused`, `TestHTMLUncheckedFailsClosed`,
`TestHTMLUncheckedFollowsTheProfile`, `TestMCPResourceURIIsNotAReference`,
`TestHTMLMailWithoutAnExtractor`,
`TestStrictProfileOnFilesNoExtractorReads`.
