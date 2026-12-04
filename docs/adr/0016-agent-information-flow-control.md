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
That gives a guarantee that does not depend on detection.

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
   method is unexported, so no adapter can record provenance itself. The
   label only moves toward untrusted: tool results (with the tool
   definitions and retrieved documents the guard files under them), text
   extracted from media (also in a system message), A2A messages and content
   a caller marks `provenance: untrusted` are untrusted whatever role they
   carry; system instructions are trusted; the rest is user input. A caller
   cannot mark content trusted.
2. **A Scan API key may record content only for an agent it may act for.**
   `POST /v1/scan` with `attributes.spiffe_id` outside the key's identity
   pattern gets 403, as `/v1/toolcall` and `/v1/scan/message` already did;
   a quarantined agent's scan is blocked. A key bound to one literal
   identity scans as that identity when the caller names none.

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
