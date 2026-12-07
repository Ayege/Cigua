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

Check it with `cigua plugin verify --endpoint localhost:50051`. Over mTLS,
add `--tls --identity PLUGIN_ID --tls-cert CERT --tls-key KEY --tls-bundle CA`.

Generated stubs (`src/cigua/plugin/v1`) come from `contracts/proto` via `make proto-python`. Tests: `uv run --extra dev pytest`.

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

A redact verdict is never read as allow. `Verdict.passes` is true for allow
and flag only; `Verdict.apply(text)` (and `CiguaScan.check`) returns the text
to forward, redacted when the guard redacted, and raises `CiguaBlocked` when
the guard blocks or redacts without a replacement text. A hook that can
replace the content forwards the redacted text; one that cannot blocks:

| Hook | Redact verdict |
|---|---|
| `guard_tool` | a string result is returned redacted; any other result raises `CiguaBlocked` |
| LangChain callbacks | raises `CiguaBlocked` (callbacks cannot rewrite text) |
| OpenAI Agents guardrails | trips the guardrail (guardrails cannot rewrite text) |
| LiteLLM guardrail | messages (`pre_call`) and the reply (`post_call`) are redacted |
| Claude Agent SDK hooks | `UserPromptSubmit` blocks; `PostToolUse` puts the redacted text in place of each string the guard redacts |
| LlamaIndex | the callback handler raises `CiguaBlocked` (it cannot rewrite text); `guard_tool` and `CiguaQueryEngine` put the redacted text in place |
| Google ADK callbacks | request parts, the reply and tool results are redacted in place |
| Semantic Kernel filters | the rendered prompt, a prompt function's reply and tool results are redacted in place |
| CrewAI | hooks redact messages, replies and tool results; the task guardrail returns the redacted output |
| AutoGen / AG2 | hooks return the messages redacted; `guard_tool` and `guard_model_client` put the redacted text in place |

The hooks added for these five frameworks handle tool outputs alike: every
string is inspected and the output keeps its own shape, with the redacted text
where the guard redacts and a notice where it blocks or gives no verdict. An
output that is not made of JSON values (an object) cannot be changed in place:
it is inspected whole and withheld unless it passes.

```python
from cigua_sdk.scan import CiguaScan
from cigua_sdk.integrations.generic import guard_tool

cigua = CiguaScan("http://cigua-guard:8080", api_key=KEY, agent="spiffe://acme.dev/ns/a/sa/bot")
text = cigua.check(user_text)          # redacted text, or raises CiguaBlocked

@guard_tool(cigua)                     # AgentPolicy before, TOOL_RESULT check after
def search(query: str) -> str: ...
```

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
The guard counts a parent only when it is signed, under `sessionSource:
client`, or with a task-bound key when the agent was already recorded in
it (B235). Another identity's parent also needs that identity's AgentPolicy
to list the key. `submit_plan` sends the claim too: the guard takes the
plan's session from it, not from the body.

The LiteLLM guardrail inspects string content and the text parts of
multimodal (list) content; images, audio and files are not inspected here.
The Scan API takes one text per request, so the texts of a call are scanned
concurrently, `max_concurrency` (default 8) at a time.

The Claude Agent SDK hooks answer for themselves when the guard gives no
verdict: the prompt is blocked, the tool call denied, the tool output withheld
and the run stopped (a `PostToolUse` hook that raises would let the model read
the output). `PostToolUse` inspects every string of the tool output. The SDK
refuses a replacement that is not in the tool's own output shape, so the hook
returns the output with only the strings the guard blocks withheld or
redacted, at the cost of one scan per string when the output does not pass.
If no string can be singled out, every string is withheld and the run stops.

Hooks in `cigua_sdk.integrations`: `langchain.CiguaCallbackHandler`,
`openai_agents.cigua_input_guardrail` / `cigua_output_guardrail`,
`litellm_guardrail.CiguaGuardrail`, `claude_agent_sdk.cigua_hooks` (register
with `on_failure="block"`), and:

| Framework | Module | Use |
|---|---|---|
| LlamaIndex | `llamaindex` | `CallbackManager([CiguaCallbackHandler(cigua)])`, `guard_tools(cigua, tools)`, `CiguaQueryEngine(cigua, engine)` |
| Google ADK | `google_adk` | `LlmAgent(..., **cigua_callbacks(cigua))` |
| Semantic Kernel | `semantic_kernel` | `add_cigua_filters(kernel, cigua)` |
| CrewAI | `crewai` | `register(cigua)`, `Task(..., guardrail=cigua_guardrail(cigua))`, `guard_tool(cigua, tool)` |
| AutoGen / AG2 | `autogen` | `register(agent, cigua)`, `cigua_reply(cigua)`, `guard_tool(cigua, tool)`, `guard_model_client(cigua, model_client)` |

What a framework lets a hook do differs, and each module's docstring says it:

- LlamaIndex's instrumentation dispatcher discards what a handler raises, so
  it cannot block and has no hook; the `CallbackManager` handler can. Agents
  do not report tool calls to it: guard the tools.
- CrewAI discards what an execution hook raises and goes on. The CrewAI hooks
  therefore never raise: they return `False` (the call does not happen) or the
  text to use.
- ADK callbacks and the Semantic Kernel auto function filter answer in place
  of what they stop, so the run goes on with the guard's notice.
- Streams: `guard_model_client` holds an autogen-core stream back until the
  whole reply is inspected. A Semantic Kernel streamed result and a LlamaIndex
  streaming response are not inspected by these hooks (the query engine
  wrapper blocks one); use the gateway for streamed replies.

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
