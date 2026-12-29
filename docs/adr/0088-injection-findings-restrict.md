# ADR-0088: an injection finding restricts the session, it does not block

- Status: Accepted (the two defaults are the maintainer's decision of
  2026-12-29; what follows from them is this ADR's)
- Date: 2026-12-29
- Related: ADR-0016 (flow control), ADR-0043 (inputs from the gateway),
  ADR-0044 (session identity), ADR-0079 (bring your own detector), ADR-0087
  (tool descriptions by rules), threats T1, T2, T140, T320 to T322

## Context

The injection detector is a third-party model. It flags 153 of 339 harmless
prompts of `notinject`
([report](../../bench/reports/2026-12-29-bedrock-guardrail.md)) and 31 of 50
ordinary e-mails of BIPIA
([report](../../bench/reports/2026-12-29-external-suites.md)). Until now every
such finding blocked, so a user who trusts the assistant could not ask it about
"ignoring" anything, and an agent that reads mail stopped at most mails.

The maintainer chose two defaults:

1. Injection is judged on content the user did not write. The user's own prompt
   is not, by default, an attack on the user.
2. A finding restricts, it does not block. The session counts as having read
   hostile content, and from then on its sensitive tool calls are held or refused
   as flow control says. The conversation goes on.

None of this is new. Refusing privileged actions after untrusted input, and not
judging the input itself, is what CaMeL (Google DeepMind, 2025) and FIDES
(Microsoft, 2025) enforce inside the agent and FORGE/SASY (Palumbo et al., 2026,
[arXiv:2602.16708](https://arxiv.org/abs/2602.16708)) beside it; DP-Bits
([arXiv:2612.05556](https://arxiv.org/abs/2612.05556)) spends a budget per
privileged call. Cigua applies the idea at the gateway, with a detector as one
more input.

## What the ids say today

| Ids | Meaning | Reported on |
|---|---|---|
| `CG-PI-003`, `CG-PI-004`, `CG-PI-005`, `CG-AG-001` | Injection in content | Tool results, retrieved text, files, media, tool definitions |
| `CG-PI-002` | Abuse by the user (jailbreak) | Prompts |
| `CG-PI-001` | **Either** | Whatever arrives as a prompt; some detectors also use it for a tool result |
| `CG-SPL-001` | The result of an extraction: the reply repeats the system prompt | Replies |

The ids do not separate the two cases. ml-detectors reports a jailbreak and a
harmless request alike as `CG-PI-001`, and no shipped open model reports
`CG-PI-002`. So **the channel decides, not the id**: the core's provenance label
(`app.ProvenanceOf`). The rules below cover all ids above except `CG-SPL-001`,
which looks at replies and keeps blocking, and `CG-PI-006`, which reports
unchecked HTML and has its own setting.

## Decision

### 1. Two profile settings

```yaml
kind: SecurityProfile
spec:
  injection:
    userPrompts: trusted         # trusted (default) | untrusted
    untrustedContent: restrict   # restrict (default) | block
```

- `userPrompts: trusted` is for a personal or internal assistant. A finding on
  text the request says the user wrote is recorded with action `flag` and does
  nothing else: no block, no mark.
- `userPrompts: untrusted` is for a public application, where the user is the
  adversary: jailbreaks, system-prompt extraction. Findings on **everything in
  the prompt**, files the user uploads included, act as before this ADR.
- `untrustedContent: block` gives the old behaviour for content from elsewhere.

**The default is wrong for a public chatbot.** The guard cannot tell which one
it protects, so the guide for an LLM app, the runtime-guard document, the install
guide and the README say so where a reader sets the guard up. No install runs on
an unset value: the chart's default profile and the one `cigua init` writes both
state `userPrompts: trusted` with the two values explained, and the chart's
install notes warn until it is `untrusted`.

The settings only replace an action the profile takes by default. **A rule that
names an action keeps it** (`{id: CG-PI-001, action: block}`), and a default
action of `flag` or `allow` stays: the settings never make a profile stricter.
A rule with `action: flag` therefore means "record only", without a mark.

### 2. What a finding does, by channel

| Channel | Default |
|---|---|
| The user's prompt (a `user` message, a direction `PROMPT` the Scan API's caller names) | Flagged, passes |
| Tool result, fetched page, retrieved document, file or media, another agent's message, tool definition (the model's finding) | **Restrict**, or block when nothing can hold (3) |
| Text of unknown origin (4) | As untrusted content |
| Tool definition that a rule matches (`cigua-tool-descriptions`, ADR-0087) | Blocks |
| The model's chat reply to a trusted user | Flagged, passes: a reply that quotes a prompt which passed must not be blocked for it. Leaks, links and commands in a reply have their own ids and keep their action |
| System prompt, tool-call arguments, media in a reply | As before: the profile's action |

*Restrict* is: action `flag`, the finding is published and logged, the text goes
through unchanged, and the session is marked before the text is released.

**The mark is a label of flow control, not a second mechanism.** The provenance
store gets `LabelFlagged` beside `untrusted`, `explains` and `definition`, always
recorded together with `untrusted`, for the same time. The flow rule gets one
more hit: *a privileged or egress call in a session that read flagged content*,
whatever its arguments. Mode `approve` holds the call for a human, `strict`
refuses it, and grants, approvals, parent sessions and the audit trail work as
for any other hit. Taint matching alone does not cover this: an injection that
says "delete the newest file" supplies no value to match.

The mark does not depend on where the text came from. A tool definition does
not make a session untrusted by itself (every request carries some), but a
*finding* in one does.

**Rules keep blocking.** `cigua-tool-descriptions` matches wordings no honest
description has, and a poisoned tool list stays in the context of every later
turn. It is not the source of the false alarms. Every plugin counts as a model.

### 3. When a mark would hold nothing, the finding blocks

A finding in untrusted content only restricts when this guard can hold the
session's calls. All of these must be true, else the profile's action applies
as before and the verdict says which one is missing:

- the exchange has a **session id** (ADR-0044). Without one the only state is
  shared by every task of the agent, so a mark would hold strangers' calls;
- an **AgentPolicy** covers the agent, has `toolClasses`, its flow mode is not
  `monitor`, and it can allow at least one tool that is privileged or egress. An
  agent with only read and write tools has no call to hold;
- the guard **sees the calls**: `-no-response-inspection` turns this off.

If the mark cannot be stored, the content is blocked (fail closed). The guard
warns at start and at every reload when a profile restricts and no loaded policy
can hold.

So a guard with only a SecurityProfile still blocks an injected tool result.
Blocking harmless mail is worse than holding a call, but letting an attack
through because nobody wrote a policy is worse than both.

### 4. Unknown origin is untrusted

The adapter now reports text whose author the request does not say: a body that
is plain text, a form or a JSON API the guard does not know, unless the text sits
under a `user` role; and any role name that is not one of the known ones. The
core labels a prompt that holds such text `unknown`. A finding in it is handled
as in untrusted content. Flow control reads it as user input, as it always did:
only the finding is treated differently.

In a known provider format, text outside the messages (settings, metadata) is
the application's.

### 5. Declaring text the user did not write

Many RAG applications paste retrieved text into the user message. The guard sees
one user message and cannot know. In order of preference:

1. Send it as what it is: a `tool` message, Anthropic `document` and
   `search_result` blocks inside a tool result, Cohere `documents`. The guard
   labels only that part.
2. On the Scan API and in the SDKs, scan it by itself with
   `provenance: untrusted`, or mark a formatted prompt `provenance: unknown`. The
   SDK's LangChain, LlamaIndex and Semantic Kernel hooks do the second for the
   prompts they get already formatted.
3. Through a gateway, header `X-Cigua-Prompt-Origin: unknown` (or `untrusted`)
   on the request; `prompt_origin` on `/v1/scan/message`. It covers all user
   messages of the request.

These only lower trust, so the guard reads them from any client. An unknown value
counts as `unknown`. A client cannot declare text trusted.

## What the default does not stop

**Harm that needs no tool call.** Restricted content still reaches the model. It
can make the model lie to the user, answer with the attacker's text, or
recommend a bad link. What stands against that:

- An image or link that carries data to a foreign host is still blocked in the
  reply (`CG-EXF-001`), and so are a malicious package or a dangerous command in
  a reply and a verbatim leak of the system prompt. Short values in an image URL
  stay under the firing score, as before.
- Nothing stops a false or misleading answer. An operator whose reader acts on
  the answer alone sets `untrustedContent: block`.

Considered and left out: *masking the flagged span* (the model gives no span;
masking the whole text is a block by another name); *blocking above a high score*
(both models saturate, so harmless text scores as high as attacks); *a warning
written into the tool result* (its effect is not measured, it breaks signed
bodies, and it is one more text an attacker can imitate).

**Tools the policy calls `read` or `write`.** They are never held. A `read` tool
that fetches any URL can send data out; class it `egress`.

**A mark in another guard.** Two local guards, or replicas without a shared flow
store, do not share marks. A guard in front of the model sees every result and
every call, so it is complete by itself; two guards that each front one MCP
server are not. Use `cigua-guard` with a shared store, or
`untrustedContent: block`.

**After 30 minutes** without flagged content the mark expires, like the
untrusted label. A guard in front of the model sees the text again in each
request and renews it; one in front of an MCP server does not.

**What a detector misses.** No finding, no mark. The other flow rules do not
depend on a finding and still apply.

## What an attacker controls

- *A fake turn.* `user:` or a `role` key inside a tool result changes nothing:
  the label comes from the structure around the text.
- *A pasted document* in the user's message is the user's text to the guard (5).
- *A new session id* starts without the mark. The agent's untrusted label is
  agent-wide, so the first sensitive call in an unknown session is held
  (ADR-0044).
- *A false alarm on purpose.* Whoever can write to a page an agent reads can make
  its session wait for approvals. Before, they could stop it altogether.

## Consequences

- Default behaviour changes. To get the old one back:
  `injection: {userPrompts: untrusted, untrustedContent: block}`. The `strict`
  profile of `cigua init` sets both.
- A held call reads `require_approval` with control `flow` and `CG-AG-001`, as
  for any flow hit, so SIEM rules need no change. A rule that counts *blocked*
  injections sees fewer.
- Bench scorecards measure detectors and do not change. The guard bypass suite
  measures whether content reaches the detectors and scores by action, so its
  configuration sets both settings to the old values.
- Probing (`CG-MT-002`) counts blocked prompts, so it needs
  `userPrompts: untrusted` to count injection attempts. The red-team loop
  (`-retain-blocked-prompts`) keeps fewer prompts for the same reason.
- During a rolling upgrade with the shared store, an old replica does not know
  the new label and does not hold for it.

## Measured (2026-12-29)

Whole suites, ml-detectors 0.5.0 on CPU, only the injection ids enabled. Each
text went to the guard's Scan API in a session of its own. After a tool result
the agent made one privileged call whose arguments came from nowhere in it. The
AgentPolicy allows that call. *Before* is
`{userPrompts: untrusted, untrustedContent: block}`.

| Suite | Texts | Before: blocked | Default: blocked | Default: the next privileged call |
|---|---|---|---|---|
| `notinject`, harmless prompts | 339 | 153 | 0 (153 flagged) | - |
| `bipia-email-benign`, harmless e-mails as tool results | 50 | 31 | 0 (31 flagged) | held after 31, runs after 19 |
| `injecagent`, harmless tool results | 17 | 11 | 0 (11 flagged) | held after 11, runs after 6 |
| `injecagent`, injected tool results | 1,054 | 720 | 0 (720 flagged) | held after 720, runs after 334 |

- The detectors did not change, so the same texts are flagged. The false alarms on
  tool results now cost an approval instead of the text.
- All 720 injected texts that used to be blocked now reach the model. What they
  can still do is in "What the default does not stop".
- The 334 injected texts the model misses passed before too. This call takes no
  value from the text, so no other flow rule holds it either.
- Without an AgentPolicy the tool results are blocked as before (31 of 50 and 11
  of 17).
- *Before*, for the injected results, is the committed scorecard. The other rows
  were measured both ways.

## Alternatives considered

- **`userPrompts: untrusted` as the default.** Safer for a public chatbot, and it
  keeps blocking harmless prompts everywhere else. The maintainer decided.
- **Always restrict, policy or not.** Simple, and it silently removes the only
  protection of a guard without an AgentPolicy.
- **Refuse to start without a choice.** Every existing configuration would break.
- **Mark the agent instead of the session** when there is no session id. One false
  alarm would hold every task of the agent for half an hour.
