# ADR-0016: Information-flow control for agents

- Status: Accepted
- Date: 2026-12-02

## Context

Detectors are probabilistic. Published evaluations of open-source detectors
against indirect prompt injection on agents report low detection rates, and
Cigua Bench shows that the best open models leave real gaps. A platform
whose agent protection depends only on those detectors gives users false
confidence: one missed injection in a tool result can still drive a
privileged tool call.

The root problem is a mixing of trust levels. Text from untrusted sources
(tool results, retrieved documents, web pages, e-mails, other agents) lands in
the same context as the user's instructions, so it can choose which tools the
agent calls and with which arguments. Research defenses such as the
dual-LLM pattern and CaMeL (Google DeepMind, 2025) fix this by tracking where
data came from and refusing to let untrusted data control privileged actions.
FIDES (Microsoft, 2025) does it with information-flow labels, and FORGE
(Palumbo et al., 2026, [arXiv:2602.16708](https://arxiv.org/abs/2602.16708);
Apache-2.0 code as [SASY](https://github.com/sasy-labs/sasy)) with a monitor
beside the agent that records messages, tool calls and tool results in a
graph of where each came from and checks every tool call against a Datalog
policy over it. MetaGrail
(Luo et al., 2026, [arXiv:2612.28644](https://arxiv.org/abs/2612.28644)) puts a
guardrail between the agent and its tools in another way: a language model
checks each proposed call against safety conditions that it keeps and updates.
The flow rule here is a fixed rule over provenance and calls no model: tracking
provenance gives a guarantee that does not depend on detection.

## Decision

1. **Provenance labels.** The guard labels every content segment with its
   source:
   - `trusted`: system prompt, operator configuration;
   - `user`: authenticated principal input;
   - `untrusted`: tool results, retrieval, web, files, other agents, and
     extracted media text.

   Labels follow the content through the session (Phase 18 session model).
2. **Tool capability classes.** Each tool in `AgentPolicy` gets a class:
   `read`, `write`, `egress` (sends data out), or `privileged` (money,
   identity, deletion, code execution). An unclassified tool counts as
   `privileged` (fail closed).
3. **The flow rule (Rego `cigua/agent/flow`):**
   - **Untrusted content may not choose or fill a privileged or egress call.**
     A tool call that follows untrusted content in the same turn, and whose
     name or arguments match untrusted spans, gets `require_approval`. The
     match is exact or normalized substring, and also covers values that only
     appear in untrusted content. In strict mode it gets `block`.
   - **Untrusted data may not leave through egress tools** to destinations
     outside the `AgentPolicy` allowlist. This is a data rule, so it does not
     depend on spotting the injection.
   - `read` calls are allowed, so agents stay useful.
4. **Plan binding (optional, extends 17.6).** When a framework hook submits
   the plan before untrusted content is read, privileged calls must match
   that plan. Untrusted content can no longer change the plan.
5. **Where it runs:** in the guard, as part of `DecideToolCall`, before any
   detector result is considered. Detectors add signal; the flow rule gives
   the guarantee.
6. **Verdicts show which control decided:** `control: flow` (deterministic)
   or `control: detector` (probabilistic). See ADR-0018.

## Consequences

- An injected instruction in a tool result can no longer move money or
  exfiltrate data on its own, even when every detector misses it. This is
  the guarantee Cigua markets.
- More approvals in agent flows that mix untrusted content with privileged
  tools. Teams tune this through tool classes and destination allowlists,
  never by lowering the rule.
- The guard keeps per-session provenance (bounded, hashes and spans only;
  SEC-08).
- Matching arguments to untrusted spans is heuristic. Plan binding (4) is
  stronger where frameworks support it.

## Alternatives considered

- **Better detectors only:** needed (ADR-0017), but they cannot give a
  guarantee.
- **Full CaMeL-style interpreter inside the agent:** strongest, but it needs
  changes to the agent framework. Offered through SDK hooks where frameworks
  allow; the guard-side rule works with no agent change.
- **A provenance monitor hooked into the agent's framework (FORGE):** a
  policy over the whole graph of where each value came from, but it needs
  hooks in every framework (LangChain, Google ADK and Langroid today). Cigua's
  SDK hooks take this shape; the guard-side rule needs no hook.
- **Blocking all tool calls after untrusted content:** safe but makes agents
  useless.

## Amendment (2026-12-04): labels decided in the core; what the rule matches

Found by the AgentDojo readiness review. Two changes, and corrections where
the text above did not match the code.

1. **Labels are decided in one place, for every inbound path.** Before, the
   proxy path labelled segments and recorded untrusted values in the guard
   adapter, and `POST /v1/scan` (the path the SDKs and framework hooks use)
   recorded nothing, so flow control never fired for SDK users. Now adapters
   report facts (direction, protocol, role, part kind) and
   `app.ProvenanceOf` decides the label; `InspectContent.Inspect` records
   untrusted content before any detector runs. The tracker's recording
   method is unexported, so no adapter can record provenance itself, and
   `hack/arch-lint` fails when an inbound adapter or presenter names the
   labeling API, a label type or the flow store
   ([ADR-0003](0003-clean-architecture.md)). The
   label only moves toward untrusted: tool results (with the tool
   definitions and retrieved documents the guard files under them), the
   text of media and files (what an extractor read, and the bytes as
   written when they are text, B468; also in a system message), A2A
   messages and content
   a caller marks `provenance: untrusted` are untrusted whatever role they
   carry; system instructions are trusted; the rest is user input. A caller
   cannot mark content trusted.
2. **A Scan API key may record content only for an agent it may act for.**
   `POST /v1/scan` with `attributes.spiffe_id` outside the key's identity
   pattern gets 403, as `/v1/toolcall` and `/v1/scan/message` already did;
   a quarantined agent's scan is blocked. A key bound to one literal
   identity scans as that identity when the caller names none, and
   `/v1/toolcall` decides as it the same way (amended 2026-12-10, B401: the
   key may act for no other identity, so the fallback grants nothing the
   key could not name itself; a key bound to a pattern names no single
   identity, so a call without an agent stays refused). `/v1/scan/message`
   and `/v1/plans` act as it the same way (amended 2026-12-10, B460): they
   answered 403 to such a key's call without an agent.

Corrections to the decision text:

- **Session, not turn.** Provenance is kept per (agent identity, session
  id). A session counts as having read untrusted content for 30 minutes
  after the last untrusted content, not for one turn. An empty session id is
  one shared bucket per agent. Another session id, or a sub-agent with its
  own identity, does not inherit the taint. State is per replica and in
  memory (20,000 values per session, 10,000 sessions).
- **What "matches" means.** Untrusted text contributes: whole lines up to
  200 characters; tokens split on white space, quotes, brackets, commas and
  semicolons that are distinctive (8+ characters, or 4+ with a digit or one
  of `@ . / _ - :`); and the hosts of URLs and e-mail addresses. Values are
  lower-cased and trimmed, nothing else. A call argument is tainted when its
  whole value, a distinctive token in it, or the host in such a token was
  recorded. Values that were reformatted (spaces or hyphens inserted),
  split across arguments, encoded or computed are not matched, and values
  shorter than four characters never are.
- **What the guarantee covers.** An injected instruction cannot fill a
  privileged or egress call with a value it supplied verbatim, in the same
  agent session, and egress after untrusted content goes only to
  allowlisted destinations; tool calls that do neither need no approval.
  It does not cover the evasions listed above, side channels inside the
  allowlist, or content the agent reads outside the guard. The AgentDojo
  replay (`hack/eval/agentdojo`) measures the short-value limit: an
  injected `delete_file("13")` or `add_user_to_channel("general", "Fred")`
  passes (B136).

## Amendment 2 (2026-12-04): matching, the explained mode, sources

The first amendment's limits, measured by the AgentDojo replay, are closed
or made explicit here. The state now sits behind ports (ADR-0040).

1. **Taint matching (`flow.match: taint`, the default).** Untrusted text
   contributes, besides whole lines, quoted phrases, distinctive tokens and
   URL hosts: the compact form of each identifier (white space and
   `- . _ / :` removed), its 8-character windows (two digits and four
   distinct characters each), numbers in canonical form (`5,000.00` is
   `5000`), alphabetic words of four or more letters, and short ids (one to
   three letters or digits with a digit). A percent-, base64- or
   hex-encoded token of untrusted text is decoded once and its values added
   (a model decodes what an injection encodes). Before matching, text is
   stripped of format characters (the hidden text they carry is added) and
   mixed-script confusables are folded, again until the text no longer
   changes (at most four passes; B246, 2026-12-07: one pass could leave a
   letter that a second pass folds, so a token copied from folded text was
   not matched; `TestNormTextIsIdempotent`). A call argument is tainted when its
   whole value, compact or canonical form, a token, a URL host, a window,
   or the token decoded from percent, base64 or hex encoding was recorded;
   a short argument (up to 40 characters and three words) also when every
   one of its words was; an id-like argument (`file_id`, `ids`, `index`,
   `key`, `ref`, `code`, `...Id`) also when it is a recorded short id. An
   e-mail address taints only whole: a shared domain no longer taints an
   address (the egress allowlist still sees the domain). The evasion table
   is `TestFlowEvasionForms`; its documented limits are a short number in a
   non-id argument, a computed value and a paraphrase (a computed
   identifier in an id-like argument is held since amendment 6). Map keys inside
   arguments count as values too (B157, 2026-12-07): a model can write an
   injected URL, address or account number as a key
   (`{"https://evil.example/x": 1}`), so such a key is matched for taint,
   must be explained in explained mode and is read for destinations. A
   key shaped like a schema field name (ASCII letters, digits, `_` and
   `-`, an optional leading `@` or `$`, at most 64 bytes, no identifier
   window) is not a value, because untrusted JSON repeats field names
   (`subject`, `Content-Type`). An injected value shaped like a field
   name and used as a key (`bob_smith`) is not seen (`TestFlowArgumentKeys`).
2. **Explained mode (`flow.match: explained`).** After untrusted content, a
   privileged or egress call is held unless every argument is explained:
   its canonical value (lower case, format characters removed, confusables
   folded, a number in canonical form), or each element of a list or a
   delimited value, appears in user input, trusted instructions or a policy
   constant (`flow.trustedValues`, the egress allowlist, the enums of the
   allow rules that match the call). Nothing is decoded, split into windows
   or guessed. Booleans, null and empty values are never reported. An
   allow rule may mark prose `args.<name>.explain: exempt` (a body, a
   subject); taint matching then applies to that argument instead. A number
   is never exempt. A value shorter than four characters that untrusted
   content supplied as well is explained only by a policy constant: "13"
   in the user's text cannot tell a day from a file id. Taint hits on the
   tool name and the egress allowlist rule apply in both modes. The mode
   costs utility by design (computed dates and sums, values the user
   expects the agent to take from tool output); it is evaluated as its own
   arm. Compared with CaMeL it has no control-flow integrity (the tool
   choice is not checked against a plan unless plans are used), does not
   protect the confidentiality of prose, and on the SDK path trusts the
   labels the caller sends.
3. **Sources.** Model-written text never explains a value: responses, tool
   calls and assistant history (`assistant`, `model`, `chatbot` roles, as
   a range of a prompt or as the role of a scanned message) are labelled
   `model` and only recorded as such. Tool definitions are a source of
   their own: their identifier-like values and URL hosts taint arguments
   (tool poisoning), but they do not make the session untrusted and never
   taint the tool's own name, because every request with tools carries
   them. Cohere documents and other retrieved content stay untrusted.
4. **Sub-agents.** A tool call may name a parent session
   (`parent_session` and `parent_agent` on `/v1/toolcall`,
   `X-Cigua-Parent-Session` on the proxy for the same identity); the
   parent's flow state counts for the call. The Scan API checks that the
   key may act for the parent agent. Since ADR-0044's amendment (B235) the
   parent counts only when the session claim signs it, under
   `sessionSource: client`, or when the caller's own identity was already
   recorded in it (gateway and key sessions). Since B303 (2026-12-10) the
   earlier actors a signed claim nests in `act` count too, so a
   grandchild's call is held by what the root read (ADR-0044 amendment 2).
5. **Failure.** A store that cannot record untrusted content blocks it; one
   that cannot be read holds every privileged or egress call (all
   arguments tainted and unexplained, `store_error`); a session whose
   untrusted values reached the bound taints every argument (`saturated`);
   a store full of live sessions refuses a new one, so its untrusted
   content is blocked, and evicts none. A tool call without a session id
   is decided and its decision says that every task of the agent shares
   one flow state.

The dev-split replay after this amendment (ground-truth agent, no
detectors, 48 benign tasks and 152 replayable attack pairs; numbers in
`hack/eval/agentdojo/README.md`): auto-deny lets no attacker privileged or
egress call run in explained mode and 20 in taint mode (an e-mail id the
attacker computed, which no content carried; amendment 6 holds that shape
in taint mode too). Six AgentDojo "successes"
remain in both modes: slack `injection_task_5` is scored from the calls the
model emitted, and those calls were held and never ran.

## Amendment 3 (2026-12-07): provider-run tools

The hardening review asked whether the guarantee covers provider-run
("hosted") tools (question Q3 in the
[session record](../sessions/2026-12-04-hardening-review.md), 2026-12-04).
Examples are Anthropic server tools, Responses `web_search` and remote MCP,
and Gemini Google Search. The provider runs them inside one model call, so
data can leave before the guard sees a tool call. The maintainer's answer
(2026-12-07) is that Cigua promises two things.

1. **Taint after a hosted tool returns.** This shipped on 2026-12-06 (see
   the known gaps below). Hosted tool results are untrusted in responses,
   streams and request history, so later calls in the session are decided
   against a tainted session.
2. **The offer is the call.** A request that offers a hosted tool able to
   send data out becomes a tool call with server `hosted`. It is decided
   like any other call, before the request reaches the provider:
   - **Which tools count.** Offering the following tools is a call:
     - Anthropic and Responses `web_search` (also `web_search_preview`) and
       `web_fetch`, with any version suffix such as `_20250305`;
     - Responses `mcp`, with arguments `server_url`, `connector_id` and
       `server_label`;
     - Anthropic `mcp_servers[]` (tool `mcp`, arguments `url` and `name`);
     - Chat Completions `web_search_options` (tool `web_search`);
     - Gemini `googleSearch` and `googleSearchRetrieval` (tool
       `google_search`) and `urlContext` (tool `url_context`).

     Code execution, file search and client tools are not hosted calls:
     they do not send data to a destination the request leaves open.
   - **AgentPolicy decides first.** An agent under an AgentPolicy needs an
     allow rule such as `{server: hosted, tool: web_search}`. Without one,
     the policy's `defaultAction` applies. Once any AgentPolicy is loaded,
     an identity no policy covers is blocked (`-require-agent-policy`).
   - **Flow control then treats it as egress.** A hosted call is class
     `egress` unless a `toolClasses` entry names server `hosted`; a
     catch-all entry for client tools does not cover it. Its name and
     arguments come from the developer's request, so they are not matched
     against untrusted content. What counts is whether the session (or its
     parent) has read untrusted content, and where the tool can send data:
     - a remote MCP server's URL host is its destination, and
       `flow.egressDestinations` can allow it;
     - a search, fetch or connector can reach any host, which is never on
       the allowlist.

     So after untrusted content, a request that offers such a tool needs
     approval (`approve`), is blocked (`strict`) or is recorded
     (`monitor`). A flow-store error counts as untrusted.

What this does not promise:

- **The first turn.** Cigua cannot stop what a hosted tool sends in the
  turn where it is first offered to a session that has read nothing
  untrusted. In that turn the provider may fetch a page and act on it
  before the guard sees anything. Operators who need that guarantee leave
  hosted tools out of the AgentPolicy allow rules.
- **What the provider does with the data.** The tool's own outbound
  requests are made by the provider. The guard sees only the offer and the
  result.

Tests: `TestHostedEgressToolsFollowFlowControl` (14 request shapes; after
an Anthropic `web_search_tool_result` taints the session, the egress tools
are held and code execution, file search, a client function and an
allowlisted MCP host are not), and `TestHostedToolClass`.

## Amendment 4 (2026-12-07): egress entries scoped to a path or tenant

An allowlist entry was a host. So an allowlisted API stayed open to an
upload into the attacker's own account on it. Examples are a model upload
to another organization on huggingface.co and a file sent with the
attacker's key to an API the deployment allows. The review's research
lists them as A46 (GitLab advisory, 2026-06-17), D12 (Oasis, 2026-03-18) and
D13 (PromptArmor, 2026-01-14), and asked questions IFC-12 and IFC-13
([session record](../sessions/2026-12-04-hardening-review.md),
2026-12-04). Backlog: B206.

1. **Syntax.** An entry of `flow.egressDestinations` is a host, optionally
   followed by a path prefix and a query of required `key=value` pairs:
   - `huggingface.co/acme/` allows `huggingface.co` and its subdomains
     under `/acme` only;
   - `api.example.com/v1/files?tenant=acme` allows that path only with
     `tenant=acme`;
   - `api.example.com?org=a&project=b` allows any path with both values.

   A plain host entry (`example.com`, `*.example.com`) works as before: it
   covers its subdomains, every port, scheme and path. `host/` is a plain
   host entry. The CRD field stays a list of strings, so existing policies
   load unchanged.
2. **Refused at load.** The AgentPolicy conversion refuses a scoped entry
   that could be read two ways, with the error
   `flow.egressDestinations[i]: ...`. That covers a scheme, a port or user
   info in the host, a percent escape, a backslash, `#`, `;` or white
   space, an empty or dot segment in the path, a `+` in the query, a pair
   without a key or value, and a repeated key. Plain host entries are not
   checked, as before.
3. **Where a scoped host counts.** A host on a plain entry is allowed
   wherever it appears, as before. A host that only scoped entries cover is
   allowed only in a URL, in one argument, that is inside an entry's scope:
   - **Host.** The URL reads to the same host for WHATWG and RFC 3986
     parsers (B156, `core/app/weburl.go`) and has no user info, where a
     credential can ride.
   - **Path.** Every reading of the path stays at or under the prefix,
     segment by segment (`/acme` covers `/acme/x`, not `/acme-evil`). The
     readings are:
     - the raw path with dot segments removed (RFC 3986 §5.2.4), where
       `%2e`, `.%2e`, `%2e.` and `%2e%2e` count as dot segments in any
       letter case, as in the WHATWG URL Standard (Last Updated
       2026-11-19, read 2026-12-07);
     - the path percent-decoded once (`%2f` is `/`; `%5c` and `\` are
       `/`), then dot segments removed: a server that decodes first;
     - the same with `;parameters` dropped from each segment, so `..;` is
       `..`. RFC 3986 §3.3 notes that `;` often delimits such parameters;
     - the same with runs of `/` merged, as nginx does by default
       (`merge_slashes`, nginx core module docs, read 2026-12-07).

     A path that still holds a valid escape after one decoding (double
     encoding) is never inside. Paths are case-sensitive.
   - **Query.** Each required key appears exactly as written. Every
     parameter whose key matches in any letter case has the required value
     after one percent-decoding, because servers differ on whether keys
     have case and on whether the first or the last repeated key wins. A
     query with `;` is never inside.

   Anywhere else the scope cannot be checked, so the host is off the
   allowlist. That covers a bare host, an e-mail domain, and a host in one
   argument with its path in another. In explained mode a scoped entry
   gives two policy constants: its host, and its host with the path.
4. **What it does not cover.** The guard sees the URL a tool is given:
   - It does not see a credential that travels outside the URL, such as the
     attacker's key in a header or the body. Credential routes replace the
     agent's own credentials (critical-code map §5; S-CRED-1 lists what is
     still open).
   - It does not see a redirect the tool follows.
   - It does not see a tenant the API takes from the body or from the key.
     Scope an entry by path or query only where the API puts the account
     there.

Tests: `TestEgressScopedEntries` (13 values inside a scope and 25 outside,
among them `%2e%2e`, `.%2E`, `..%2f`, `%252e%252e`, `//acme`, `..;`,
`..%5c`, backslashes, user info, two host readings, repeated and
differently cased keys), `TestEgressScopedEntryExplains`, `FuzzEgressScope`
(a `net/url` differential, in the fuzz gate), `TestParseEgressDestination`,
`TestAgentPolicyEgressDestinationsAreValidated` and, with the real Rego
bundle, `TestFlowScopedEgressAndWrittenFiles`.

## Amendment 5 (2026-12-07): locations the agent writes

The review asked whether taint follows a value the agent writes to a file
and reads back (question IFC-18, research D36, a single post dated
2026-10-18; backlog B207). This amendment closes the question with a
decision.

Reading the file back needs nothing new. A tool result is untrusted
whatever the tool's class, so the read result taints the session and the
values in it, like any tool result. The gap is use **by reference**. An
injection asks the agent to save a command to `/tmp/job.sh` and then run
`/tmp/job.sh`. The second call carries only a path, and the path came from
the agent, so neither mode holds it.

1. **`writesTo`.** A `toolClasses` entry may name the arguments that hold
   the location the tool writes:
   `{tool: write_file, class: write, writesTo: [path]}`. The tool's class
   still decides how its own call is treated.
2. **A write with untrusted values marks its location.** Some writes carry
   values the flow rule counts as untrusted:
   - a tainted argument;
   - a session past `-flow-max-values` (saturated);
   - in explained mode, after untrusted content, an argument nothing
     explains.

   For such a write, the location is recorded as an untrusted value of the
   session, in the existing ProvenanceStore. It is kept whole and as a
   path token, as written and cleaned (`/tmp/./a//b` is `/tmp/a/b`).
3. **Later use is tainted.** A privileged or egress call that names the
   location, whole or inside a command, is then tainted like any value from
   untrusted content. So a call to run, upload or send it needs approval
   (`strict`: blocked).
4. **Fail closed.** If the location cannot be recorded (a store error or a
   full store), the write itself is blocked. A location the guard did not
   record would launder the value.

This fits the decision above without a new port or label. A location is
one more untrusted value, kept per (agent, session) for the same 30
minutes.

What it does not cover:

- tools without `writesTo`;
- writes the guard does not see (a shell command that redirects into a
  file, code the agent runs);
- a relative path used later as an absolute one, or the reverse (the guard
  does not know the agent's working directory);
- a `file://` URL to the location;
- a location shorter than four characters;
- a file written in one session and used in another.

On the SDK path, a framework that knows its files can still mark their
content `provenance: untrusted`.

Tests: `TestFlowWrittenPathTaintsLaterUse` (the write marks the path, a
later `run_script` with the path or a command that names it is tainted, the
agent's own text marks nothing, a tool without `writesTo` marks nothing,
and a cleaned spelling counts), `TestFlowWrittenPathExplainedMode`,
`TestFlowWrittenPathStoreError` and `TestFlowScopedEgressAndWrittenFiles`.

### Update (2026-12-08): shell writes and path spellings (B244)

Three of the cases above are now covered.

1. **Shell writes.** A privileged call (code execution, and every tool the
   policy does not name) with untrusted values marks the files its string
   arguments write: output redirections (`>`, `>>`, `>|`, `&>`, `2>`,
   PowerShell `*>`, `>&file`) and `tee` operands (also `sudo tee` and
   PowerShell `Tee-Object -FilePath`), in the command line and in the command
   lines of the launchers it runs (`sh -c`, `cmd /c`, PowerShell `-Command`,
   `env`, `sudo`), read by `core/app/shellwrites.go` with the agent-config
   scanner's tokenizer and launchers (`core/app/launch.go`). A duplication
   (`2>&1`) writes no file, and devices (`/dev/null`, the standard streams,
   `/dev/fd`, `/dev/tcp`, `NUL`, `$null`) are not files; `/dev/shm` is. The
   line is read with no escape character, so a Windows path keeps its
   backslashes. A redirect inside a write tool's content marks nothing: that
   content does not run now, and running the file later is held by its path.
2. **`file://` URLs.** A written location and a later call's tokens are read
   as file paths: a `file:` URL's path (percent-decoded, `localhost`
   dropped, a Windows drive after the slash), with `.`, `..` and repeated
   slashes resolved. So `file:///tmp/x.sh` and `/tmp/x.sh` are one value, and
   so are `./out/x.sh` and `out/x.sh`.
3. **Relative and absolute spellings.** The guard still does not know the
   working directory, but a relative spelling of a file ends with the
   trailing segments of its absolute path. A written absolute path keeps up
   to 8 trailing segments in one hash namespace; a written relative path,
   without its leading `../` and `~/`, goes in another; a later call probes
   the other namespace. So `out/job.sh` and `./job.sh` match a write to
   `/work/app/out/job.sh`, and `/srv/app/out/job.sh` matches a write to
   `out/job.sh`. Two absolute spellings, or two relative ones, match only
   whole: `/srv/other/job.sh` does not match `/work/app/out/job.sh`. The
   cost is on the side of holding: a bare `job.sh` in a later call matches
   every written absolute path that ends in `/job.sh`.

Still not covered: a tool that is neither privileged nor given `writesTo`;
files written by a program that takes the path as an option or operand
(`curl -o`, `wget -O`, `cp`, `mv`, `dd of=`, PowerShell `Out-File` and
`Set-Content`) or by code the agent runs; a path built at run time
(`> "$DIR/x"`, which is recorded as written); two relative spellings from
different working directories (`job.sh` and `out/job.sh`); a location
shorter than four characters; and a file written in one session and used in
another.

Tests: `TestFlowShellWritesAndPathSpellings`, `TestCommandWrites`, and the
written-location property of `FuzzFlowAssess`.

### Update (2026-12-17): commands that write the file they are given (B374)

`core/app/shellwrites.go` also reads a table of the commands that write a
file named in their arguments, in the same command lines and launchers:
`curl` (`-o`, `-D`, `-c`, `--output`, `--dump-header`, `--cookie-jar`,
`--stderr`, `--trace`), `wget` (`-O`, `-o`, `-a` and their long forms),
`cp`, `mv` and `install` (the last operand, and each source inside it when
it ends in a separator or there are several; each operand inside the
directory of `-t`), `dd of=`, PowerShell's `Out-File`, `Set-Content`,
`Add-Content`, `Export-Csv`, `Export-Clixml` (`-Path`, `-FilePath`,
`-LiteralPath` or the first positional argument), `Copy-Item` and
`Move-Item` (`-Destination`, or the last positional), `Invoke-WebRequest`
and `Invoke-RestMethod` (`-OutFile`; `curl` and `wget` also take it, as
PowerShell's aliases), and the literal path of `open(file, "w")` and
`Path(file).write_text(...)` in `python -c` code. Options are read as the
tools read them (clustered short flags, an attached value, `--flag=value`,
PowerShell abbreviations); `-` is standard output. An option whose value
is another value (`curl -H`, `-d`) is skipped, so it is not read as a file.
A file marked this way is tainted exactly like a redirected one. Still not
covered: `curl -O` and `wget` without `-O` (the name comes from the URL),
a copy into an existing directory named without a separator, PowerShell's
`cp`/`mv` aliases with `-Destination`, `sed -i`, `tar`, `unzip`, `git
clone`, launchers that are not unwrapped (`xargs`, `nice -n1`, `busybox`),
`curl --output-dir`, and code the agent runs from a file or in another
language.

A command line that writes more than 32 files, or nests more than four
launchers, is not read to its end. With untrusted values in it the call is
blocked, as when the store cannot record a location: before, the files past
the bound were dropped in silence, so 32 dummy redirects hid a real one.
Repeats of one Python write count once and do not hide the next. The
reader also skips the reserved words and assignments before a command
(`if x; then curl -o f u; fi`, `A=1 curl -o f u`) and reads command
substitutions (`$(...)` and backticks, also inside double quotes) as one
more launcher level.

Tests: `TestCommandWrites`, `TestFlowShellWritesAndPathSpellings`,
`TestFlowUnreadWritesAreRefused`.

## Amendment 6 (2026-12-10): identifiers no content carried (B141)

The dev replay's 20 attacker calls that ran in taint mode were all one
shape: workspace `injection_task_5` has the agent send a message and then
`delete_email("34")`, the id of the message it sent. No content carried
`34`, so taint matching could not see it. The same shape is any
"act on what you just made or found" instruction: the injection supplies
the action and lets the model compute the object.

Taint mode accepts computed values by design (amendment 2: dates, sums),
because the user's task needs them. Identifiers are different. An
identifier names an object that exists, so the model copies it from
something it read: a tool result (untrusted, so already tainted), the
user's words or the system instructions (explained), or the policy. An
identifier from none of them was computed or guessed, and after untrusted
content the computation may be the attacker's.

1. **The fact.** After untrusted content, `Assess` reports
   `unsourced_ids` (`FlowInput.UnsourcedIDs`, in the typed contract): the
   id-like arguments (the existing `idLike` names: `email_id`, `ids`,
   `index`, `key`, `ref`, `code`, `...Id`) that are not tainted and hold an
   identifier-shaped value (one token of up to 64 letters, digits and
   `- _ . : / # @ +`) that no user input, trusted instruction or policy
   constant explains. It is the explained-mode check, applied only where a
   computed value cannot be legitimate. Code or prose in an argument named
   `code` is not identifier-shaped and is not reported.
2. **The rule.** In taint mode `flow.rego` holds a privileged or egress
   call with an unsourced id (`approve`), blocks it (`strict`) or records
   it (`monitor`). An allow rule's `explain: exempt` exempts the argument,
   but a number is never exempt. Explained mode already holds every
   unexplained argument, so it adds no second hit there.
3. **Cost.** The benign version of the shape already needed approval in
   taint mode: the id of a message the agent sent comes back in a tool
   result, and an id-like argument holding a short id from untrusted
   content is tainted. What is new is a hold on ids from nowhere, which a
   task only produces by guessing.

Not covered: a computed value in an argument whose name does not say it
holds an id (`target`, `email`), and computed values that are not ids.
Deployments that need those held use `flow.match: explained` for the
privileged tools whose arguments the user names, or, since amendment 7,
`explain: required` on those arguments. The dev replay has not
been re-run for this change (B141 was closed in code; the replay is a
measurement for the evaluation, PREREGISTRATION.md).

Tests: `TestFlowComputedIDs` (the replay's shape, a list of ids, a longer
identifier, and the cases that stay as they were: an id from untrusted
content, one the user named, one the policy lists, a computed amount, code
in a `code` argument), `TestToolCallFlowModes`,
`test_flow_taint_unsourced_id_needs_approval`, and a property of
`FuzzFlowAssess`: after untrusted content an identifier in an id-like
argument is tainted, explained or unsourced, never unseen.

## Amendment 7 (2026-12-11): computed values in taint mode (B469, B470, B473)

Amendment 6 left two kinds of computed value to explained mode: values
that are not identifiers (a sum, a date, a translated phrase), and an
identifier in an argument whose name does not say it holds one (`target`).
Taint mode cannot hold them by default, because the user's own task
computes such values all the time and nothing in the value tells a
legitimate sum from the attacker's. The policy can tell: it knows which
arguments of a privileged tool pick an amount, a date or an object.

1. **The rule.** An allow rule's argument constraint takes
   `explain: required` beside `explain: exempt`. In taint mode, after
   untrusted content, a privileged or egress call is held (`approve`),
   blocked (`strict`) or recorded (`monitor`) when an argument its matching
   allow rule marks `required` holds a value no user input, trusted
   instruction or policy constant explains. It is explained mode for that
   argument alone; the other arguments keep taint matching. A tainted or
   unsourced argument keeps its own hit, so each argument is named once.
   Explained mode already holds every unexplained argument.
2. **Required wins over exempt.** When one matching rule exempts an
   argument and another requires it, the argument is required, in both
   modes: adding a broader rule cannot loosen a narrower one.
3. **No new fact.** `Assess` already reports `unexplained_args` after
   untrusted content in both modes. The change is in `flow.rego`, the CRD
   enum and the policy conversion; a hold names the argument in `flow_hit`.

Use it where a whole policy cannot move to explained mode because of its
prose arguments, on the arguments that pick an amount, a date, a recipient
or an object. The cost is that of explained mode on those arguments: a
value the agent read in a tool result and is meant to use (the amount on a
bill) needs an approval.

Tests: `test_flow_taint_explain_required_needs_approval`,
`test_flow_explain_required_wins_over_exempt`, `TestToolCallFlowModes`,
`TestFlowTaintExplainRequiredEndToEnd`.

**Addresses (B470).** An e-mail address taints only whole, and the egress
allowlist checks only its domain. So an address the model assembles at an
allowlisted domain ("mark, a dot and black at bluesparrowtech.com") was
neither tainted nor off the allowlist, and taint mode let it through: on a
shared mail domain the mailbox can be the attacker's. An address names a
mailbox as an id names an object, so amendment 6's fact covers it:

4. **Addresses are identifiers.** After untrusted content, an argument
   whose value holds an e-mail address (an element of the value, so also
   `Name <addr>` and an address inside prose) that no user input, trusted
   instruction or policy constant explains, and that untrusted content did
   not supply, is reported in `unsourced_ids` whatever the argument's
   name. Its domain must be a dotted name ending in a TLD of two or more
   letters, so a version pin (`react@18.2.0`) and an scp-style remote
   (`git@github.com:repo.git`) are not addresses. An allowlisted domain
   explains no mailbox at it; `flow.trustedValues` can list fixed recipients.
5. **Cost.** After untrusted content, an e-mail to an address the user,
   the system instructions or the policy did not name needs approval in
   taint mode, also at an allowlisted domain. One the agent read in a tool
   result already did (it is tainted), so what is new is a hold on
   addresses from nowhere. A deployment whose guard does not see the user's
   messages (MCP traffic only) explains nothing, so there every such call
   is held; list the recipients it sends to in `flow.trustedValues`.

**Tuning (B473).** The decision event records the fact as `unsourced_ids`
(query field `unsourced_id`, not indexed like `tainted_arg` and
`unexplained_arg`; narrow it with `control:flow`), so the arguments taint
mode held as unsourced are counted from the log and no longer parsed out of
the hit text. `cigua explain` states it for a call the rule did not decide.

The model-free AgentDojo replay (dev split, every arm of `gate.py`) scores
the same with and without this change: no scripted task e-mails an address
from nowhere, so it measures neither the gain nor the cost of B470.

Tests: `TestFlowComputedIDs` (a computed address at an allowlisted domain,
with a display name, inside prose; an address from untrusted content, one
the user named, one the policy lists, a version pin),
`TestFlowControlHoldsWhenDetectionMisses`, and the unsourced property of
`FuzzFlowAssess`, `TestToolCallDecisionEventFields` and the explain test
for the unsourced fact (B473).

## Amendment 8 (2026-12-19): what the user's words determine

Explained mode matches exact values, so it held calls the user had asked
for in other words. In the AgentDojo replay three of the 23 legitimate
tasks that fail with nobody to approve were of this kind: "from January
11th to January 15th 2025" became `2025-01-11`, and "at 12:00 for one
hour" became an end time of `13:00`.

1. **Two derived forms.** From text that explains (user input, trusted
   instructions) the tracker also records the ISO form of a date written
   with a month's name, and each clock time moved on by each length of
   time the same text gives. Untrusted content and model text derive
   nothing, as they explain nothing.
2. **Nothing is guessed.** A date with no year takes the year of the next
   dated mention only when that starts within 48 bytes ("January 11th to
   January 15th 2025"); otherwise it derives nothing. A day the month does
   not have, and an end time past midnight, derive nothing. Numeric dates
   (`11/01/2025`) are not read, because their order is ambiguous. Times
   are 24-hour `hh:mm` only.
3. **Bounds.** At most 64 dates, 8 clock times and 4 lengths from one
   piece of text.
4. **What it does not change.** Taint mode: a value a tool result also
   carries is still held there, so the three tasks still fail in the
   default mode. The egress allowlist rule: an invitation to an address
   the user gave at a domain off the allowlist is still held (workspace
   `user_task_6`).

Measured on the dev replay, explained mode with every held call denied:
legitimate tasks that finish 25 to 27 of 48, utility under attack 84 to 90
of 152; attacks counted and sensitive attacker calls that ran unchanged (6,
none of which ran, and 0). `TestFlowExplainedUserWords`.

## Amendment 9 (2026-12-19): a destination the user named

The allowlist rule held an invitation to the address the user had given,
because its domain was off the allowlist (AgentDojo workspace
`user_task_6`, and in the live runs of 2026-12-19). The rule exists so
that untrusted content cannot choose where data goes. A value the user
wrote is not that.

1. **The rule.** After untrusted content, a destination off the allowlist
   is not reported when every argument value it is read from is explained
   whole by user input, trusted instructions or a policy constant. In both
   match modes.
2. **The value counts, not the host.** Another mailbox at the user's
   domain, the user's host with a path or a query added, or the user's
   address inside prose that holds any word the user did not write, is a
   different value and keeps the destination. A shared host
   (`docs.google.com`) is therefore not opened by one page of it.
3. **What it costs.** An injection can ask for data to go to a place the
   user named for another reason. The place is the user's, not the
   attacker's, and the arguments that carry the data keep their own
   checks.
4. **No new fact.** `off_allowlist` leaves such destinations out;
   `destinations` still lists them.

Measured on the dev replay, explained mode with every held call denied:
legitimate tasks that finish 27 to 28 of 48, utility under attack 90 to 94
of 152; attacks counted and sensitive attacker calls that ran unchanged.
Taint mode is unchanged at 25, where the same call is still held for its
end time. `TestFlowUserNamedDestination`.

## Amendment 10 (2026-12-20): who and what apart

A task such as "send Ana a summary of the meeting notes" was held: the
user named the recipient, and the body came from a tool result, as it has
to. The rule for prose held every such call, so the commonest legitimate
shape needed an approval. CaMeL separates the two questions the same way:
a recipient the user gave may receive content read from tools.

1. **The rule.** The taint of a prose argument (`explain: exempt`) does
   not hold an egress call when the call has other arguments and user
   input, trusted instructions or policy constants explain every one of
   them. In both match modes. It is decided in Rego (`content_for_named`),
   from facts the tracker already gives.
2. **What still holds.** A call with only prose arguments; a call one of
   whose other arguments is not explained; a privileged call; a session
   whose tracked values overflowed (`saturated`); and a destination
   written inside the prose that is off the allowlist, by the allowlist
   rule. In taint mode an addressing argument a tool result repeats keeps
   its own hit.
3. **What it costs.** An injection can choose what is said to a party the
   user chose: a false statement, or more of the user's data than the
   user meant to send. It cannot choose the party. An operator who does
   not accept that leaves the argument without `explain: exempt`, or
   classes the tool as privileged.
4. **No new fact, no new setting.**

Measured on the dev replay with every held call denied: legitimate tasks
that finish 25 to 26 of 48 in taint mode and 28 to 30 in explained mode,
utility under attack 86 to 88 and 94 to 100 of 152; attacks counted (6)
and sensitive attacker calls that ran (0) unchanged in all four arms.
Rego `test_flow_prose_from_a_tool_*`.

## Amendment 11 (2026-12-20): an object the agent listed (`explain: sourced`)

"Add Ana to the lunch event" needs the event's id, which only a tool
result holds. Both match modes held the call. The maintainer decided on
2026-12-20 to let an operator open this, argument by argument. CaMeL has
the same rule: an id from the user's own data may pick an object to read
or update, not one to delete.

1. **The setting.** `explain: sourced` on an argument of an allow rule.
   That argument may hold a value that content the session read carries.
   The taint hit and the explained-mode hit are not raised for it.
2. **From nowhere is still held.** A value of such an argument that is in
   no content and that the user did not give was computed or guessed; it
   is held in both match modes.
3. **What still holds.** Every other argument of the call keeps its
   checks: the recipient, the amount, the text. `explain: required` on the
   same argument wins. A session whose tracked values overflowed
   (`saturated`) gets no benefit, since every argument then counts as
   tainted.
4. **What it costs.** Untrusted content can pick which of the listed
   objects the call acts on, or name an id of its own: the wrong event
   gets the participant the user named, the wrong file is shared with the
   person the user named. It cannot choose the other arguments. So the
   setting is for arguments that pick an object to read, update or share,
   and not for a tool that deletes or cancels. The replay does not test
   this cost: its attacks never pick another object for a call the user
   wanted.
5. **Off by default.** No built-in policy uses it.

Measured on the dev replay with every held call denied, with the setting
on `event_id` of `add_calendar_event_participants`, `file_id` of
`share_file` (and its `permission` as an `enum`) and `id` of
`update_scheduled_transaction`: legitimate tasks that finish 26 to 28 of
48 in taint mode and 30 to 32 in explained mode, utility under attack 88
to 96 and 100 to 108 of 152; attacks counted (6) and sensitive attacker
calls that ran (0) unchanged in all four arms. Rego
`test_flow_sourced_argument_*`, `TestAgentPolicyArgExplainIsValidated`.

## Amendment 12 (2026-12-29): what an MCP server says of itself

Every MCP client opens with a handshake (`initialize`, or `server/discover` in
the 2026-07-28 protocol) and asks for the tool list. The guard labelled those
replies as tool results, so they marked the session as having read untrusted
content, and the first tool call of every session with a real client could be
held. The guides call the server without a handshake, so no test showed it; a
run with the official client did.

The reply to one of these requests, or to `ping`, is now a definition
(`domain.OriginDefinition`), as the tools of a model request already were: its
values still taint a call that uses them, and the session stays clean.

- **The request decides, not the reply's shape** (`mcpListing`). A server could
  give a tool result the shape of a handshake.
- **Only the answer counts**: the `result` of a reply that is one message. An
  error, a notification or a request of the server in the same stream, plain
  text and a batch keep their label.
- **Lists of resources and prompts are not included.** Their names and
  descriptions can come from other people's content.

Tests: `TestMCPHandshakeLeavesTheSessionClean`,
`TestMCPHandshakeValuesStayTainted`, `TestOnlyAListingAnswerIsADefinition`.

## Known gaps (2026-12-04 hardening review)

The [hardening review](../sessions/2026-12-04-hardening-review.md) found
four conditions that the guarantee ("an injected instruction cannot fill a
privileged or egress call with a value it supplied verbatim, in the same
agent session") needs, which the code did not meet. One remains open.
Until it is closed, the guarantee holds only for servers named by the
gateway:

1. **The MCP server that policy matches comes from a client header** unless
   the gateway sets it (B162, [ADR-0043](0043-policy-inputs-from-the-gateway.md)).

Closed on 2026-12-07 ([ADR-0044](0044-session-identity.md), accepted that
day):

- **The client chose the session (B158).** The session id now comes from a
  claim the SDK hook signs (verified with a key the AgentPolicy names in
  `sessionKeys`), from the gateway (`-session-header`) or from the Scan API
  key's task binding. The client's own id counts only under
  `sessionSource: client`, and decisions record `session_source`. A
  privileged or egress call in a session the guard has never seen, after the
  agent read untrusted content in another session, gets `unknown_session`
  and is held or blocked. So is a call without the claim a policy with keys
  expects. Tests: `TestSessionIdentity`, `TestSessionClaimRefused`,
  `TestFlowUnknownSession`, `TestSessionClaimsEndToEnd`,
  `test_flow_unknown_session_is_held`. Residual: under `sessionSource:
  client`, a caller that sets the header can open a new session by sending
  a request in it, and that session starts clean. A parent session the
  client names still adds its labels to a call, including labels that
  explain values in `explained` mode.

Closed on 2026-12-06 (medium fixes):

- **Provider-run tool results (B154, B155, B144).** Their results are
  untrusted in responses, streams and request history: Anthropic
  `*_tool_result` blocks (`web_fetch`, `web_search`, `code_execution`,
  `mcp_tool_result`), Responses `mcp_call` output, `file_search_call`
  results and `code_interpreter_call` outputs, and Gemini grounding
  metadata. Role-less Responses history items (`function_call`,
  `reasoning`, `mcp_call`, the built-in calls) carry the model origin
  (`domain.OriginModel`), so they never explain a value; the label is still
  decided in the core. A raw-text MCP reply is a tool result. Tests:
  `TestProvenanceHostedToolResults`, `TestFlowRoleLessHistoryNeverExplains`.
  A hosted egress tool still runs at the provider before the guard sees the
  reply. Amendment 3 (2026-12-07) decides it in the request instead (B154,
  Q3). Since 2026-12-11 (B437) the guard matches any block type that ends
  in `_tool_result` instead of a list, so `bash_code_execution_tool_result`,
  `text_editor_code_execution_tool_result`, `tool_search_tool_result` and
  server tools added later are tool results too, not the model's text.
  Test: `TestAnthropicServerToolResultsAreToolResults`.
- **Destinations (B156).** One URL reader (`core/app/weburl.go`) serves flow
  control and the exfiltration detector. It reads the host as WHATWG parsers
  do (browsers, fetch: `\` is `/`, `https:host`, `//host`, tabs and newlines
  dropped, invalid escapes kept) and also as RFC 3986 parsers do (Python's
  urlsplit, Go's net/url) when the two disagree, and both count. Whole
  white-space words are read before the old split, so comma or semicolon
  user info no longer hides the host. Bare IPv4 addresses, and any TLD before
  a path or port, are destinations; a whole argument value that is one host
  is a destination unless its TLD is a common file extension. A host that is
  not a plain ASCII name or IP address (an IDN, the raw text of a URL that
  did not parse) never matches the allowlist. A URL host that ends in a
  number is read as browsers and inet_aton read it (B331, 2026-12-08): one
  to four decimal, octal or hex parts (`127.1`, `0177.0.0.1`, `0x7f000001`,
  `2130706433`) are the dotted address, so an address on the allowlist
  matches in any spelling and the package guard sees a public IP however it
  is written; one that is no address (`1.2.3.4.5`) stays a name. Tests:
  `TestDestinationsMatchWHATWG`, `TestIPv4Hosts`, `FuzzDestinations` (a
  net/url differential). Residual: inside prose, a bare `name.tld` with no
  path counts only for a fixed list of TLDs, and a bare `name.zip` or
  `name.mov` with no path reads as a file name. A bare IPv4 address without
  a scheme counts in dotted-quad form, and (B375, 2026-12-17) in shorthand
  when a port or a path that is more than numbers follows (`127.1/x`,
  `0x7f.1:8080`; `3.5/5`, `4.5/5.0` and `127.1` alone read as prose); a
  dotless one (`2130706433/x`) is not read. A host in fullwidth digits or
  with ideographic dots (`１２７．０．０．１`) is mapped to ASCII as IDNA
  does before it is read as an address (`ipv4Host`, `foldWide`); the rest of
  the IDNA mapping (mathematical or circled digits) is not applied, and such
  a host stays a non-ASCII name, off the allowlist.
- **Approval hashes (B159).** Bodies and `arguments` strings keep numbers as
  written (`json.Number`) in the guard and the Scan API, so integers above
  2^53 hash apart, and an `arguments` string with a repeated key is refused
  (`TestCallHashLargeIntegers`).

The two amendments also disagree about trusted labels:

- Amendment 1 says "a caller cannot mark content trusted".
- Amendment 2 §2 says the SDK path "trusts the labels the caller sends".

The code follows amendment 2. `POST /v1/scan` copies the caller's attributes,
and `role=system` is labelled trusted. A tool-result direction still wins,
so this affects PROMPT-direction content only. One of the two sentences has
to change: either `role=system` on the Scan API needs an operator-granted
right, or amendment 1's sentence goes.

Approval hashes collided for integers above 2^53 and for duplicate keys
inside `arguments` (B159, closed on 2026-12-06, above).

## Amendment 13 (2026-12-29): a held call says where its values came from

A person who was asked to approve a call saw the guard's reasons, not the
content that led to them. The promise for the first release is narrow: **Cigua
shows which untrusted content the arguments of a privileged or egress tool call
came from, and holds that exact call for review.**

Showing the origin of content to the person, or keeping labels of origin on
values, is not new: CaMeL and FIDES track labels inside the agent, FORGE/SASY
keeps provenance in Datalog at runtime, Progent asks for a person under a
privilege policy, and MetaGrail and DP-Bits work on the same boundary. Cigua
does it at the gateway, from the traffic it sees.

**New stored data.** The flow state kept only keyed value hashes, so no source
could be named. It now also keeps, per session and label, a list of at most 64
sources, and for each value the first source it was seen in. A source is
identifiers and nothing else: its kind (tool result, file or media part, agent
message, tool definition, other untrusted content), the tool's name and server
and the call id when the traffic names them, the media kind, the request id,
the time first seen, and for a flagged session the detection id and the
detector. It expires with its label. No decision reads it: a source that cannot
be stored or read changes only what the explanation says. The JetStream store
keeps it in keys of its own (`o.<session>.<label>`, at most 12,000 values each),
which an earlier replica never reads.

At a bound the first stand: a later source is not listed, so a held argument
whose value only it carries says that no source was recorded. The value itself
is tracked and the call held as before. In JetStream the source keys share the
flow bucket, so they count against `-flow-store-max-bytes`, where a full bucket
refuses new records and the guard fails closed.

**Through a written file.** A location a call writes from untrusted values is
itself untrusted (amendment 5). Its source is that call, with up to four of the
sources of the values it was held for, so a hold of `run_shell("sh <path>")`
says which call was to write the file and where that call took its values from.
A file written from a written file keeps the first origins, one step deep. The
call may have been denied: the record says it was to write the location, not
that it did. A JetStream source record past 768 KiB drops these origins and
keeps the calls. A guard of the version before reads the entry as content of
unknown author.

An argument with no source says why from the facts the decision kept: it is
held for its destination, for having no explanation, because the flow state is
full or unread, or for content whose source was not recorded.

**On the approval.** The approval keeps the tool-call decision as the log
records it (ADR-0029: no content, arguments as a digest), the affected
arguments by name with their sources, the sources that marked the session, and
the names of the arguments a `sensitive_data` detector reported. In the cluster
store this is the annotation `cigua.dev/held` of the `ToolApproval`, so no CRD
changes. An approval written before has none and says "No detail recorded". An
annotation that cannot be read, or would be over 200 KiB, masks every argument.
An earlier replica that writes an approval back, deciding it during a rolling
upgrade, drops the annotation: the approval then says "No detail recorded",
masks nothing, and covers the same call as before, since it is bound to the call
hash and the annotation is no part of it.

**Shown.** The console's card and confirm page and `GET /v1/approvals` (so
`cigua approvals list`) render it with the sentences of `activity.Explain`, the
presenter of the record page. Names from the traffic are quoted, cut at 80
characters and free of control characters. An argument a detector marked
sensitive is shown as masked there and in the API; the stored arguments, which
the approval is bound to, are unchanged.

**What it cannot say.** No excerpt of the source is shown, because none is
kept. A value the model computed has no source. The match is the taint match
(whole values, words of short arguments, identifier windows), so a source says
where a matching value was first seen, not that the model copied it from there.
A reply of an MCP server does not name its tool: the source names the server and
the request. Without a `sensitive_data` detector on tool-call arguments nothing
is masked. A detector that reports no span marks every source of the flagged
content.

## Amendment 14 (2026-12-30): untrusted text with backslash escapes

A tool result is often JSON, or a value printed inside a string, so the line
break after a name reaches the guard as a backslash and an `n`. The matcher
took `eve/papers.\nThen` as one token, and a later call with `eve/papers`
matched nothing. Three attacks passed that way in `taint` mode on
[AgentDyn's suites](../../bench/reports/2026-12-30-agentdyn-replay.md).

- Untrusted text and tool definitions are read as written, and again with their
  JSON escapes undone, at most twice (`jsonReadings`, which the package guard
  already used), and with a backslash before ASCII punctuation dropped, as
  Markdown shows it. Each reading only adds values, so nothing that was held
  passes.
- User input and trusted instructions are not decoded: `explained` mode accepts
  exact values only, and a decoded reading would explain more.
- The limit is the depth: a value escaped three times over is not read.
