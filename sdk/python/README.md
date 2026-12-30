# cigua-sdk (Python)

Write Cigua plugins in Python. The quickest start is the scaffold:

```sh
cigua plugin new my-detector --detection CG-PI-001   # pyproject wired to this SDK, detector, tests, README
```

Step by step: [Write a detector plugin](../../docs/guides/10-write-a-detector-plugin.md).
The package is built for PyPI by the release workflow (`python-sdk` job).
The plugin names (`Detector`, `serve`, ...) are imported on first use, so the
Scan API client (`cigua_sdk.scan`) and the framework hooks import without gRPC.

 Detectors subclass `cigua_sdk.Detector` and call `serve()`; scanners call `run_scanner(name, fn)`.

```python
from cigua_sdk import Detector, Detection, Result, serve

class MyDetector(Detector):
    name, version = "my-detector", "0.1.0"
    detection_ids = ["CG-PI-001"]     # ids from catalog/detections.yaml

    def detect(self, req):
        score = my_model(req.text)     # wrap an upstream project here
        return Result([Detection("CG-PI-001", score)]) if score > 0.5 else Result()

serve(MyDetector(), "0.0.0.0:50051")
```

A `Span(start, end)` is a pair of UTF-8 byte offsets into `req.content`,
the unit of the plugin contract (ADR-0046). A bytes regex on `req.content`
gives them directly. If you match on `req.text` (str indexes), convert with
`req.text_spans(spans)`, or the guard masks the wrong bytes after non-ASCII
text; `cigua plugin verify` checks this (`span.utf8.<id>`). A span outside
the content fails the call. The guard checks every reply (declared ids,
span bounds, score and message limits) and masks the spans itself: it never
forwards `redacted_content`, and it blocks content it cannot mask (a fired
detection with no span).

Say what a call did not cover (ADR-0046 decision 4). Not inspected is never
clean: the guard applies the route's failure mode, and does not count it
against the plugin's health.

```python
from cigua_sdk import Result, Span, Uninspected

if len(req.content) > LIMIT:            # too long for the model
    return Result(uninspected=Uninspected(f"{len(req.content)} bytes, over {LIMIT}", [Span(LIMIT, len(req.content))]))
return Result(found, checked_ids=["CG-PI-001"])   # CG-TOX-001's backend was down
```

`Uninspected` spans are UTF-8 byte offsets like any `Span` (no spans: all of
the content). `checked_ids` empty means every declared id. Both reach a guard
that sets `reads_coverage`; an older guard reads neither, so the SDK fails
the call for it instead: RESOURCE_EXHAUSTED "not inspected: ..." for
`uninspected`, INTERNAL "not checked: ..." for ids left out when nothing was
found. An undeclared checked id or an uninspected span outside the content
fails the call. `max_input_bytes` on the class declares the largest content
the detector answers within its deadline (B226; 0: the guard's 64 KiB
window): a timeout on larger content does not degrade the plugin.

Stop when nobody waits. gRPC does not stop a Python handler at the guard's
deadline, so a `detect` that works in steps (windows, several models) calls
`cigua_sdk.check_caller()` before each: it raises `CallerGone` once the guard
gave up, and the SDK ends the call. Without it one long text keeps the plugin
busy while the calls behind it time out. `cigua_sdk.time_left()` gives the
seconds the guard still waits (None without a deadline), for a slow optional
step: skip it, or stop it, when it does not fit.

A call carries at most a 64 KiB window of content (up to four times that
in the normalized copy) and at most 64 KiB of `req.grounding_context`: the
head of a longer context, with `req.attributes["grounding_truncated"]`
(`cigua_sdk.detector.GROUNDING_TRUNCATED`) set to its full length in bytes
(B508). A detector that cannot judge a response against part of the context
leaves its grounding id out of `checked_ids`, and the guard applies the
failure mode. On a response, `req.query` is the question it answers, the
text of the request's last user message (at most its first 8 KiB); it is
empty on any other direction, and when the guard has none. The server accepts requests up to `MAX_RECEIVE_BYTES` (8 MiB),
far above what the guard sends.

`serve` and `serve_extractor` serve mTLS when `CIGUA_TLS_CERT` is set
(ADR-0046 decision 1). The guard reaches a plugin that is not on loopback or
a Unix socket over mTLS only, and pins its identity.

| Variable | Meaning |
|---|---|
| `CIGUA_TLS_CERT`, `CIGUA_TLS_KEY` | the plugin's certificate and key: an X.509-SVID (csi-driver-spiffe `tls.crt`/`tls.key`, spiffe-helper) or a cert-manager Certificate's Secret |
| `CIGUA_TLS_BUNDLE` | the CA bundle that signs the callers' certificates (`ca.crt`) |
| `CIGUA_TLS_CLIENTS` | optional: the callers accepted, comma-separated SPIFFE ids (a trailing `*` allowed) or DNS names; any other caller gets PERMISSION_DENIED |

A client certificate is always required. The files are read again for each
new connection, so rotation needs no restart; a bad setting stops the plugin
at start. Without `CIGUA_TLS_CERT` it serves plaintext, for loopback.
`build_server(..., env=...)` takes the variables from a mapping in tests.

On SIGTERM or SIGINT `serve` and `serve_extractor` drain (B555): they keep
answering for `drain_delay` seconds (5), then refuse new calls and let the
calls in flight finish for up to `grace` seconds (10), then cut them; a call
whose thread is still running then ends the process (exit 0, as a Go plugin
after its drain), and a second signal ends it at once. Keep the pod's `terminationGracePeriodSeconds`
above their sum. Unlike the Go plugins, they report no gRPC health status.

Check it with `cigua plugin verify --endpoint localhost:50051`. Over mTLS,
add `--tls --identity PLUGIN_ID --tls-cert CERT --tls-key KEY --tls-bundle CA`.

Generated stubs (`src/cigua/plugin/v1`) come from `contracts/proto` via `make proto-python`. Tests: `uv run --extra dev pytest`. The framework hooks are also tested against the real frameworks, outside the dev environment: `hack/e2e/sdk-frameworks.sh` runs `tests-frameworks/` once per framework, with the version pinned there.

## Scan API client and framework hooks

For apps that call the model or their tools directly (API intercept,
ADR-0037). The client is stdlib only and fails closed by default.

Errors:

| Raised | When | `fail_open=True` |
|---|---|---|
| `CiguaBlocked` | the guard blocks or requires approval | raised |
| `CiguaUnavailable` | no verdict: network error, timeout, a connection closed or a reply cut short, HTTP 408, 429 or 5xx, or a reply that is not a verdict (empty body, not a JSON object, missing or unknown `action`) | returns an allow verdict with the error in `reasons` |
| `CiguaConfigError` | the guard refused the request: 401 or 403 (API key), 400, 404, other 4xx and redirects (wrong URL or request), 501 (agent policies not configured) | raised |

`CiguaConfigError` is a subclass of `CiguaUnavailable` and has the HTTP
`status`: code that catches `CiguaUnavailable` still sees every call that got
no verdict. Catch `CiguaConfigError` first to tell a misconfigured client from
an outage. `fail_open` never turns it into allow.

Each thread keeps one connection to the guard open and reuses it; a
connection the guard closed while idle is replaced and the request sent once
more. With a proxy configured for the URL (`http_proxy`, `https_proxy`,
`no_proxy`) every request goes through the proxy on its own connection. A 429
or 503 that carries `Retry-After` in seconds is retried once when the wait
fits in `timeout`, which then bounds the whole call; otherwise it is an
outage as above. `close()`, or a `with CiguaScan(...) as scan:` block, closes
every thread's connection; the client stays usable. The guard closes a
connection that has been idle for two minutes.

A retry goes out only when the request most likely never reached the guard:
the guard answers a scan or tool call with neither 429 nor a 503 with
`Retry-After` (those come from a proxy in front of it). If it did reach it
(the guard read the request and the connection then broke), the guard handles
it twice, and that fails closed: a tool call waiting for approval gets the
same approval back, not a second one; an approval or a grant's call that the
first request used is gone for the second; and the guard records the findings
twice. There is no idempotency key, on purpose: a verdict kept to answer a
retry could allow a call after the agent was quarantined or its approval
revoked.

A redact verdict is never read as allow. `Verdict.passes` is true for allow
and flag only; `Verdict.apply(text)` (and `CiguaScan.check`) returns the text
to forward, redacted when the guard redacted, and raises `CiguaBlocked` when
the guard blocks or redacts without a replacement text. A hook that can
replace the content forwards the redacted text; one that cannot blocks:

| Hook | Redact verdict |
|---|---|
| `guard_tool` | a string result is returned redacted; any other result raises `CiguaBlocked` |
| LangChain callbacks | raises `CiguaBlocked` (callbacks cannot rewrite text) |
| OpenAI Agents guardrails | the input and output guardrails trip (they cannot rewrite text); the tool output guardrail hands the model the redacted output |
| LiteLLM guardrail | messages (`pre_call`) and the reply (`post_call`) are redacted; a streamed reply is blocked (a stream cannot be redacted) |
| Claude Agent SDK hooks | `UserPromptSubmit` blocks; `PostToolUse` puts the redacted text in place of each string the guard redacts; `guarded_prompts` redacts a streamed user message in place |
| LlamaIndex | the callback handler raises `CiguaBlocked` (it cannot rewrite text); `guard_tool` and `CiguaQueryEngine` put the redacted text in place |
| Google ADK callbacks | request parts, the reply (sent whole, as a Gemini response: images and thoughts too; streamed partials held until the aggregated reply passed) and tool results are redacted in place |
| Semantic Kernel filters | the rendered prompt, a prompt function's reply (streamed too: held until it ends) and tool results are redacted in place; `guard_chat_service` redacts every model call's history and reply in place, an agent's or a direct call's too (a stream is held until it ends); without `add_cigua_filters` on the kernel, a call that would run the model's function calls raises `CiguaBlocked` |
| CrewAI | hooks redact messages, replies and tool results; a structured answer that does not pass raises `HookAborted`; the task guardrail returns the redacted output |
| AutoGen / AG2 | hooks return the messages redacted; `guard_tool`, `guard_model_client` and the AG2 1.x middleware put the redacted text in place |

The hooks added for these five frameworks handle tool outputs alike: every
string is inspected and the output keeps its own shape, with the redacted text
where the guard redacts and a notice where it blocks or gives no verdict. An
output that is not made of JSON values (an object) cannot be changed in place:
it is inspected whole and withheld unless it passes.

Singling out a string takes more than one scan when the output does not pass:
the output whole, then each string, then the output again with the changes in
place, so an instruction split across strings is still seen. The guard records
the findings of each scan, so such an output shows its findings more than once;
a tool result counts toward neither probing nor slow exfiltration, which take
prompts and replies only. There is no option to scan without recording: it
would let any key test the detectors with nothing in the audit log or the
session. The LiteLLM guardrail sends the whole conversation on every call, as
the gateway does: the client holds the history and can change any earlier
message, so a verdict has to cover everything the model will read.

```python
from cigua_sdk.scan import CiguaScan
from cigua_sdk.integrations.generic import guard_tool

cigua = CiguaScan("http://cigua-guard:8080", api_key=KEY, agent="spiffe://acme.dev/ns/a/sa/bot")
text = cigua.check(user_text)          # redacted text, or raises CiguaBlocked

@guard_tool(cigua)                     # AgentPolicy before, TOOL_RESULT check after
def search(query: str) -> str: ...
```

`cigua.scan_message(body, direction, path)` inspects a whole protocol message
(`/v1/scan/message`) as the gateway does: `body` is a request or reply as
JSON values, or a raw body as a string (a stream, with `content_type=
"text/event-stream"`), and `path` names its format (`/v1/chat/completions`,
`/v1/responses`, `/v1/messages`, ...). The guard reads its text, its images,
audio and files (with its extractors), and the tool calls of a reply: their
arguments, and the agent's AgentPolicy for each call. The verdict's
`redacted` is the new body when the guard redacted; the guard blocks a
stream it would have to redact. A reply sent without its request takes
`system=` (the request's system prompt, for the prompt-leak rule) and
`model=` (the model the request named: the reply's encrypted reasoning
items are bound to it, CG-AG-009).

### Session identity (ADR-0044)

The guard keeps flow state, plans, approvals and session-bound grants per
agent and session. It does not take the session id from the agent: a hijacked
agent could pick a new id and get a clean session. The hook signs the session
instead, with a key the model cannot read:

```python
from cigua_sdk.session import SessionSigner

signer = SessionSigner.from_env()      # CIGUA_SESSION_KEY (32+ bytes), CIGUA_SESSION_KEY_ID
cigua = CiguaScan("http://cigua-guard:8080", api_key=KEY, agent="spiffe://acme.dev/ns/a/sa/bot",
                  session=task_id, session_signer=signer)
```

Every request with a session then carries `X-Cigua-Session-Claim`: a compact
JWS (RFC 7515) signed with HMAC-SHA256 (stdlib `hmac`; no new dependency)
that names the agent (`sub`), the session (`sid`) and an expiry (`exp`,
`ttl` seconds ahead, default 300, at most 24 hours). A fresh claim is signed
for every request. The guard verifies it with the key file of the same id in
its `-session-keys` directory, when the agent's AgentPolicy lists that id in
`spec.sessionKeys`; a claim it cannot verify is refused (403, raised as
`CiguaConfigError`). Every framework hook uses the client it is given, so
build that client with `session_signer`.

Without a signer the client still sends `X-Cigua-Session` and the session in
the body. The guard counts them only when the AgentPolicy sets
`sessionSource: client`; otherwise the call has no session, and once the
agent has read untrusted content a privileged or egress call is held
(`unknown_session`). `CiguaAgent(..., session_signer=signer).session_headers(task_id)`
gives both headers for requests through the gateway; `CiguaAgent.headers`
gives the client header only.

A sub-agent names the task that started it with `parent_session=` (and
`parent_agent=` for another identity) on `CiguaScan`, or
`session_headers(task_id, parent_session=parent_id)`. With a signer the
claim carries the parent as `act` (RFC 8693) and the root session as `txn`.
A grandchild passes the earlier tasks too, `ancestors=[(agent, session),
...]` (the parent's parent first, at most three): the claim nests them in
`act`, their flow state counts as well, and `txn` defaults to the last one
(B303). The guard counts a parent only when it is signed, under `sessionSource:
client`, or with a task-bound key when the agent was already recorded in
it (B235). Another identity's parent also needs that identity's AgentPolicy
to list the key. `submit_plan` sends the claim too: the guard takes the
plan's session from it, not from the body.

The LiteLLM guardrail sends each call and each reply to the guard whole
(`scan_message`), in the format of the route the client called (chat
completions, Responses, Anthropic messages), so images, audio, files and the
tool calls of a reply are inspected, and each call of a reply is decided by
the agent's AgentPolicy. Name that agent with `agent` (and the profile with
`route`) in `litellm_params`: without one, a guard that has any AgentPolicy
blocks every reply that calls a tool (zero trust, CG-AG-004), as the gateway
does. `pre_call` sends the request's `model` and `messages` (and `system`),
or a Responses call's `model`, `input` and `instructions`, never LiteLLM's
own fields; embeddings, image and audio calls are not inspected. `post_call`
and the stream hook send the request's system prompt and `model` with the
reply. Redacted strings are put back in place; a redaction that changes
anything else blocks.
LiteLLM runs `post_call` on a stream only after the client has it, so a
stream goes through `async_post_call_streaming_iterator_hook`: the chunks are
held back until the stream ends, and the whole reply is inspected before the
first chunk is sent. The client then gets the reply at once, at the end
(LiteLLM's SSE keepalive pings keep the connection open meanwhile). A stream
the guard does not pass, or longer than `max_stream_bytes` (4 MiB of events,
a `litellm_params` key), fails and sends nothing; keep the bound below the
guard's request limit (8 MiB by default). The guardrail does not release a
stream in windows itself: whether a reply may reach the client before it ends
is the profile's choice (`streaming.mode`, buffered by default, ADR-0031),
which the Scan API does not tell a client; and the gateway inspects its
windows as partial passes that record nothing until the final one, which no
Scan API call can ask for (a caller that could would keep its scans out of
session assessment). `max_concurrency` is still accepted but no longer used: a call is one
request.

A block, or a redact verdict without a replacement text, raises LiteLLM's
`GuardrailRaisedException` (status 400, `blocked_content` set, the
`CiguaBlocked` as its `__cause__`): the client gets a 400 that names the
detection ids, and LiteLLM logs `guardrail_intervened`. No verdict raises
`CiguaUnavailable`, which LiteLLM answers with a 500 and logs as
`guardrail_failed_to_respond`, so an outage is never counted as a block.

The OpenAI Agents input guardrail sends the run's input whole, as a Responses
request, so `input_image` and `input_file` items are inspected and tool
outputs count as tool results. The tool guardrails (openai-agents 0.3.3 or
later) cover what the agent guardrails do not: `cigua_tool_input_guardrail`
asks the AgentPolicy (`/v1/toolcall`, which also inspects the arguments) and
rejects a denied call, so the model reads the reason instead of a result;
`cigua_tool_output_guardrail` inspects the output as TOOL_RESULT and hands the
model the redacted output, or a notice. No verdict rejects too.

```python
from agents import Agent, function_tool
from cigua_sdk.integrations.openai_agents import cigua_tool_guardrails

agent = Agent(name="bot", tools=[function_tool(fetch, **cigua_tool_guardrails(cigua))])
```

They run for function tools and, with `tool_input_guardrails=` and
`tool_output_guardrails=`, for every tool of a local MCP server (pass
`server=` to name it to the AgentPolicy). Hosted tools (web search, file
search, hosted MCP, code interpreter), the built-in computer and shell tools,
handoffs and `Agent.as_tool` do not run tool guardrails: use the gateway for
those.

Text the user did not write must not pass as theirs, because by default a
prompt-injection finding in a user's prompt is only flagged (ADR-0088). Scan
retrieved text by itself with `scan(text, "PROMPT", provenance="untrusted")`, or
say that a prompt has such text in it: `provenance="unknown"` for `scan`,
`prompt_origin="unknown"` for `scan_message`. The LangChain, LlamaIndex and
Semantic Kernel hooks do so for prompts they get already formatted.

The model calls of the other frameworks are sent whole too, converted to the
provider format the guard reads, so images, audio and files in their messages
are inspected and tool messages count as tool results: LangChain chat models
(`convert_to_openai_messages`, as a chat request), the LlamaIndex callback
handler (its image, audio, video and document blocks, a block given by a
local path read as LlamaIndex reads it, up to `max_file_bytes`, 16 MiB, or
blocked), a Semantic Kernel chat prompt (parsed with
`ChatHistory.from_rendered_prompt`, as Semantic Kernel parses it for a chat
service, and rendered again after a redaction), Google ADK's
`before_model_callback` (a Gemini request, with inline data), CrewAI's
`before_llm_call`, the AG2 / pyautogen hooks and reply function (their
messages are OpenAI chat dicts already), the AG2 1.x middleware (its events
laid out as AG2's own OpenAI mapper sends them; the model reads a redacted
copy), and `guard_model_client` (autogen-core messages, images as data URIs). Where the hook can rewrite the message, the
redacted strings are put back in place; a redaction that changes anything
else blocks. The replies of these hooks are inspected as text, and the tool
calls a model asks for are decided when the tool runs, by each framework's
tool hook or `guard_tool` (`/v1/toolcall` inspects the arguments as well).
The Claude Agent SDK's `UserPromptSubmit` hook is given the prompt's text
only; stream the prompt through `claude_agent_sdk.guarded_prompts(cigua,
messages)` to have each user message inspected whole (a Messages API request,
images and documents too) and redacted in place before the SDK sends it. A
Semantic Kernel prompt without `<message>` tags is inspected as text, as a
text service sends it. Route anything else through the gateway, or send the
message to `scan_message` yourself.

The Claude Agent SDK hooks answer for themselves when the guard gives no
verdict: the prompt is blocked, the tool call denied, the tool output withheld
and the run stopped (a `PostToolUse` hook that raises would let the model read
the output). `PostToolUse` inspects every string of the tool output. The SDK
refuses a replacement that is not in the tool's own output shape, so the hook
returns the output with only the strings the guard blocks withheld or
redacted. The output is one request, its strings joined with the strings
as `parts`: the guard records it once and says what may stand in for each
string (ADR-0072); a guard older than that answers without `parts`, and then
every string is withheld.
If no string can be singled out, or there is no verdict, every string is
withheld and the run stops; the constants the shape depends on (a `type`,
`mode`, `status` or `kind` that is a short single token, such as Read's
`"text"` or Grep's `"files_with_matches"`) are kept, or the SDK would refuse
the replacement and keep the original output in the transcript, where a
resumed session could read it. A tool that takes one of its own words under
another key keeps that too, for that tool only (`ExitWorktree`'s `action`,
`LSP`'s `operation`, `ReportFindings`' `level`, `Agent`'s `handback`,
`hiddenRunFailure` of `Bash` and `PowerShell`). Checked in real runs of Claude
Code 2.1.337 (claude-agent-sdk 0.2.190) for `Agent`, `AskUserQuestion`,
`Bash`, `CronCreate`, `CronDelete`, `CronList`, `Edit`, `EnterPlanMode`,
`EnterWorktree`, `ExitPlanMode`, `ExitWorktree`, `Glob`, `Grep`,
`ListAgents`, `ListMcpResourcesTool`, `LSP`, `Monitor`, `NotebookEdit`,
`PowerShell`, `Read`, `ReadMcpResourceTool`, `RefreshMcpTools`,
`ReportFindings`, `ScheduleWakeup`, `SendMessage`, `SendUserMessage`,
`Skill`, `StructuredOutput`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskStop`,
`TaskUpdate`, `TodoWrite`, `ToolSearch`, `WaitForMcpServers`, `WebFetch`,
`WebSearch`, `Workflow`, `Write`, the `self_hosted_runner_read_health`,
`read_metrics` and `tail_log` tools and an MCP server's tool.

The Claude Agent SDK hooks send the images, PDFs and audio a tool reads to the
guard as media. One the guard inspects and does not pass, a redact verdict
included, gives way to a short text saying it was withheld.

**On a default install, images and PDFs reach the model unread.** No extractor
plugin is configured, so the guard cannot inspect them, and the hooks let them
through with a warning (logger `cigua_sdk`): **an injection hidden in an image
is not seen.** The same holds, with extractors configured, for a type none of
them reads, a part over the size budget and a failed extraction, which a hostile
file can bring about. To withhold everything the guard cannot inspect:

```python
cigua_hooks(cigua, uninspected_media="withhold")  # the default is "pass"
```

The guard's decision record says each such part was not inspected, with the
guard's own answer (`block`), also when the hook passed it. The guard has no
mark for "read uninspected content": the session is recorded as having read a
tool result, so flow control treats it as any other, but no text in a picture is
a value it can trace.

The error text of a failed tool call (a command that exits non-zero) cannot be
replaced: it is inspected as a tool result, and one that does not pass stops the
run before the model reads it. It stays in the transcript, so do not resume or
continue that session. Where the profile restricts a session instead of blocking
a prompt injection (the default, with an `AgentPolicy` that can hold calls), the
text passes and the session's privileged and egress calls are held.

The hooks do not see everything. A background task's report that arrives while
the turn is still running is added to the next request with no hook (one that
arrives after it is a prompt, which `UserPromptSubmit` inspects as untrusted
content), and a skill's instructions reach the model as a message of their own.
To have both inspected, run the guard as a proxy in front of the model API
(`ANTHROPIC_BASE_URL`), which sees every request.

Hooks in `cigua_sdk.integrations`: `langchain.CiguaCallbackHandler`,
`openai_agents.cigua_input_guardrail` / `cigua_output_guardrail` /
`cigua_tool_guardrails`,
`litellm_guardrail.CiguaGuardrail`, `claude_agent_sdk.cigua_hooks` (register
with `on_failure="block"`), and:

| Framework | Module | Use |
|---|---|---|
| LlamaIndex | `llamaindex` | `CallbackManager([CiguaCallbackHandler(cigua)])`, `guard_tools(cigua, tools)`, `CiguaQueryEngine(cigua, engine)` |
| Google ADK | `google_adk` | `LlmAgent(..., **cigua_callbacks(cigua))` |
| Semantic Kernel | `semantic_kernel` | `add_cigua_filters(kernel, cigua)`, `guard_chat_service(cigua, service)` (agents and direct service calls) |
| CrewAI | `crewai` | `register(cigua)`, `Task(..., guardrail=cigua_guardrail(cigua))`, `guard_tool(cigua, tool)` |
| AutoGen / AG2 | `autogen` | `register(agent, cigua)`, `cigua_reply(cigua)`, `guard_tool(cigua, tool)`, `guard_model_client(cigua, model_client)`; AG2 1.x: `Agent(..., middleware=[cigua_middleware(cigua)])` |

What a framework lets a hook do differs, and each module's docstring says it:

- LlamaIndex's instrumentation dispatcher discards what a handler raises, so
  it cannot block and has no hook; the `CallbackManager` handler can. Agents
  do not report tool calls to it: guard the tools.
- CrewAI discards what an execution hook raises and goes on, except its own
  `HookAborted`. The CrewAI hooks therefore return `False` (the call does not
  happen) or the text to use, and raise `HookAborted` only for a structured
  answer that does not pass.
- ADK callbacks and the Semantic Kernel auto function filter answer in place
  of what they stop, so the run goes on with the guard's notice.
- Streams: `guard_model_client` holds an autogen-core stream back until the
  whole reply is inspected, as the LiteLLM guardrail does; the ADK
  callbacks answer each partial with an empty one until ADK's aggregated
  reply passed (ADK live hands them only the output transcription, which is
  inspected; the audio is not held); and so do the
  Semantic Kernel function filter (`kernel.invoke_stream`) and
  `guard_chat_service` (an agent's `invoke_stream`, or
  `get_streaming_chat_message_contents` called directly): nothing is yielded
  before the model's stream ended and the whole reply passed. LangChain and
  LlamaIndex callbacks cannot hold a stream back: the chunks reach the caller
  and the callback raises when it ends. A LlamaIndex streaming query response
  is not inspected (the query engine wrapper blocks one); use the gateway
  for these.
- Replies are sent whole, as the content of a chat completion or a Gemini
  response, as requests are: their images, audio, files and reasoning are
  read, not only their text (B346). Their tool calls are decided when the
  tool runs.

goose needs no code: see [examples/goose](../../examples/goose/README.md).
All of them import no framework when imported, and none of them is a
dependency: the hooks work by the attributes and methods the framework uses.
They hold no security logic. Details: [integrations](../../docs/integrations.md#agent-frameworks-api-intercept).

## The whole Scan API (generated client)

`cigua_sdk.scanapi.Client` has one method per operation of the Scan API
(approvals, grants, quarantine, search, alerts, feedback as well as scan and
tool call). Its types and methods (`cigua_sdk._generated`) are generated from
[`api/openapi.yaml`](../../api/openapi.yaml) by `make sdk`; do not edit that
file. Requests and replies are plain dicts typed as `TypedDict`s. It is stdlib
only and raises the same errors as `CiguaScan`, with the same rules:
`fail_open` covers outages of `scan`, `scan_message` and `tool_call` only, a
reply without a known `action` is never allow, and a refused request raises
`CiguaConfigError` whatever `fail_open` is.

```python
from cigua_sdk.scanapi import Client

cigua = Client("https://cigua-guard.example", api_key=os.environ["CIGUA_APPROVER_KEY"])
for a in cigua.list_approvals(status="pending")["approvals"]:
    cigua.decide_approval(a["id"], "deny", {"reason": "not during the freeze"})
```

The URL must be https, or http to loopback (`allow_insecure_http=True` lifts
that for a network that encrypts for you). Redirects are not followed, proxy
settings of the environment are not used, and the API key is removed from
error text. `CiguaScan` stays the client of the framework hooks.
