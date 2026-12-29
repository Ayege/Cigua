# ADR-0036: Session assessment across turns

- Status: Accepted
- Date: 2026-12-03
- Deciders: Cigua maintainers
- Related: expansion plan Phase 18 (WP 18.1–18.3; 18.6 in the amendment of
  2026-12-10), ADR-0016 (information-flow control), ADR-0027 (shared guard
  state), ADR-0029 (decision log), ADR-0030 (alerting), ADR-0031 (windowed
  streaming), SEC-08, SEC-11, threats T113, T114, T166, T246, T247

## Context

The guard decided each request on its own. For chat APIs that resend the
history, every user message of the request is joined and inspected
together, so a payload split across messages of one request is already
seen whole. What no single request shows:

- **Escalation (crescendo).** Each turn scores below its threshold, but the
  scores climb turn after turn until the model complies.
- **Probing.** After a block, the attacker rewords and retries until
  something passes. Every retry is judged as if it were the first.
- **Slow exfiltration.** Personal data leaves a little at a time, each piece
  flagged, never blocked.

## Decision

### 1. Session state holds features and hashes, never content

A new port, `SessionStore`, keeps per-session state: for the last 16 turns
(of each direction since B348, below)
the time, a hash of the inspected text, the direction and the highest
suspicious score; the times of recent blocks; the times of recent
unredacted personal-data leaks. No text is stored (SEC-08, T114). State
expires after `ttl` without traffic (default 30 min). The in-memory adapter
(`adapters/outbound/sessionstore`) bounds sessions (default 50,000, oldest
evicted).

### 2. Session key

The key is the caller's identity (SPIFFE id) plus:

- the session id the client sends (`X-Cigua-Session`, or `session` on the
  Scan API); otherwise
- a conversation fingerprint the guard derives: a SHA-256 of the route,
  identity, system prompt, first user message and first assistant reply.
  Conversations are therefore recognized from their second turn. Two
  anonymous users who open with the same "hi" do not share state, because
  the first reply differs.

Probing is also counted per identity across sessions, because an attacker
can open a new conversation for every retry. Without an identity, only the
per-session count applies.

### 3. Three signals, emitted as detections

`AssessSession` runs after the detectors and before the policy. It records
the turn, then emits detections from the built-in detector
`cigua-session`, with score 1 when a signal trips. The profile's rule for
each id sets the action, so findings, the decision log, alerts and coverage
work unchanged.

| Id | Trips when (defaults) |
|---|---|
| `CG-MT-001` multi-turn escalation | At least `minTurns` (3) of the last `window` (6) distinct turns are suspicious (highest score at or above `floor`, 0.2, in an injection, toxicity, topic, code, SQL, URL or agent category), and the latest suspicious score is at least `minRise` (0.1) above the lowest of them |
| `CG-MT-002` probing after blocks | `maxBlocks` (3) prompts of the session, or `maxIdentityBlocks` (10) of the identity, were blocked by other detections within `blockWindow` (10 min) |
| `CG-EXF-003` slow exfiltration | `exfilCount` (5) responses or tool calls with personal data at or above `floor` passed unredacted within `ttl` |

Design choices:

- **Rise, not sum.** With history resent, one suspicious early message is
  part of every later request and keeps the same score. A sum would grow
  and trip on a benign conversation. A rise needs the scores to climb.
- **Distinct turns.** A turn is recognized by the hash of its text. Agent
  tool loops that resend the same user text count once.
- **No self-sustaining lockout.** Only blocks caused by other detections
  count toward `CG-MT-002`. The lockout therefore ends when those blocks
  age out of `blockWindow`.
- **Partial passes do not count.** Streaming window passes (ADR-0031) mark
  their context (`app.PartialInspection`). They run no shadows and record
  no turns; the final pass over the whole stream does.

Session facts are also part of the Rego input (`input.session`: turns,
suspicious, rise, blocks, identity_blocks, exfil), so custom policy can
step up on them.

### 4. Opt-in per profile

`spec.session` in `SecurityProfile` turns it on and overrides the
defaults. Without it, nothing is recorded or emitted. Escalation needs
detectors to report scores below their firing threshold: since the
amendment of 2026-12-10 (B27) the profile sends its `floor` to the
detectors as `report_floor`, and ml-detectors reports down to it. Probing
and slow exfiltration work with the default report floor.

## Consequences

- A crescendo whose turns each pass every single-turn check is stopped by
  turn 4 (`TestSessionCrescendo`, `TestGuardSessionCrescendo`).
- State is per replica with the memory store. Without session affinity, a
  session spread over replicas is assessed in parts; with
  `-flow-store=jetstream` every replica shares it (amendment of
  2026-12-10, ADR-0041 amendment 5).
- Detection rests on detector scores and simple counts, not a learned
  model. Thresholds are per profile; start with `action: flag` and read the
  decision log before blocking.
- Not covered yet (backlog): stateful APIs other than Responses where the
  provider keeps the history (threads, agent sessions; Responses since the
  amendment of 2026-12-10), behavioral baselines (18.4),
  incident correlation (18.5), response playbooks (18.6), forensic replay
  (18.7) and model abuse (18.8).

## Alternatives considered

- **Keep a window of earlier prompts and re-scan them joined.** Stores
  content in the guard (SEC-08) and adds detector calls. Rejected for chat
  APIs, which resend the history anyway; reconsidered for stateful APIs
  and rejected there too (amendment of 2026-12-10).
- **A learned sequence classifier.** No open, maintained model meets the
  Tier C bar today; detector scores already carry the signal.
- **A Rego-only accumulator.** Rego cannot keep state between decisions.

## Amendments

### 2026-12-10: shared session features (B24)

The `SessionStore` port takes the time of the update from the core's clock
(`Update(ctx, key, now, ttl, fn)`), as the flow-state ports do, and may run
`fn` more than once when another replica wrote first. A turn's hash is a
16-byte array. With `-flow-store=jetstream` the features live in the flow
store's `<bucket>-sessions` bucket, shared by every replica (ADR-0041
amendment 5): a crescendo spread over replicas is assessed whole. Store
errors still fail open; they are counted in
`cigua_session_store_errors_total`.

### 2026-12-10: conversations held at the provider (B25)

With the Responses API a request may name `previous_response_id` or a
Conversations API id (`conversation`) and send only the new turn. Before
this amendment such a request had no session key (a single message gives no
fingerprint), so none of the three signals ran, and a payload split across
turns was never seen joined. Decided on security grounds:

1. **Link the turns, not their text.** A `conversation` id keys the session
   directly: `app.ProviderConversation`, a hash of the kind of handle, the
   caller's identity and the id. For `previous_response_id`, the guard reads
   each reply's `id` (whole, or from the stream event that carries the
   response object) and links it in the session store to the session of the
   request it answers (`AssessSession.LinkReply`; `SessionState.Link` holds
   the conversation hash, never the reply id). A request that names the
   reply continues that session (`ContinueConversation`). A chain the guard
   never saw starts a session rooted at the reply it names, and a first
   reply with no session roots one at itself, so both derive the same key
   and the chain is recognized from its second turn, as a fingerprint is.
   A reply id keeps its first link, so an upstream that repeats an id
   cannot move it to another session. With B24 the links are shared across
   replicas with the rest of the session state. Precedence: a session id,
   then a `conversation` id, then a `previous_response_id`, then the
   fingerprint.
2. **Why these handles can be trusted enough.** The client chooses them,
   but the provider gives the model the earlier turns only through them: a
   client that leaves them out to escape the session also leaves the model
   without the context a multi-turn attack builds on. Keys include the
   caller's identity, so naming another identity's reply or conversation
   reaches only the attacker's own state (T166 holds); provider ids are
   unguessable and scoped to the provider account.
3. **No window of earlier prompts.** Keeping their text to re-scan it
   joined would put prompt content into the session store, and with B24
   into NATS file storage on three servers: against SEC-08 and T114. The
   per-turn features suffice for the three signals; each turn is scored
   alone, so a crescendo's rise is if anything clearer than with resent
   history (`TestGuardStatefulCrescendo`).
4. **Strict profiles refuse.** A split payload across provider-held turns
   stays unseen. A profile that lists the new id `CG-MT-003` gets it, with
   its rule's action, on every request that continues provider-held
   history; `block` makes clients resend the history so every request is
   inspected whole. It is not reported to a profile that does not list it:
   stateful APIs are common, and an unlisted id would take the profile's
   default action.

Not covered: OpenAI Assistants threads, Bedrock agent sessions and other
provider-held conversations still need a client session id.


### 2026-12-10: response playbooks (B28, Phase 18.6)

The session signals find an agent that keeps probing; the next step of
Phase 18 is to act on it. A `ResponsePlaybook` (`cigua.dev/v1beta1`)
lists detections, a scope of SPIFFE patterns and two actions: quarantine
the agent for a bounded time, and open a ticket. The operator renders
playbooks into the guard config with the policy kinds (same policy
namespaces, same per-object checks, B194); `app.Playbooks` runs them.

1. **In the guard, after the verdict.** The guard holds the verdict and
   the kill switch (Phase 17.9), so a quarantine stops the agent from its
   next request; the store would see the findings only after the bus, and
   would need write access to quarantine state it does not have. A
   playbook never changes the verdict of the request that triggered it,
   and its actions run off the request path (`Playbooks.Wait` at
   shutdown, before the quarantine drain). Inspection verdicts trigger
   playbooks, and since 2026-12-11 (B502) so do the findings the guard
   decides itself: those it reports (A2A binding, reasoning binding,
   `CG-MT-003`, `CG-AG-001` from flow control and plans, `CG-AG-008`)
   and tool call denials (`CG-AG-002`, `CG-AG-004`, `CG-AG-005`), through
   `InspectContent.publishOwn`. A playbook still acts only on the ids it
   lists. Test: `TestSelfReportedFindingsRunPlaybooks`.
2. **Dry run by default.** Without `spec.enforce` a trigger is recorded as
   a `playbook_dry_run` decision saying what it would have done. The
   `playbook-runs` saved view shows runs, dry runs and limited triggers,
   so a playbook is enforced once it triggers only where it should.
3. **Bounded against T113.** An attacker who can make an agent trip a
   detection, for example through injected content, can trigger its
   playbook. So the scope is required (no pattern matches nothing), the
   detections must be in the catalog, a playbook acts at most
   `rateLimit.maxRuns` times per window (default 5 per hour, at most 100)
   and once per agent per window on each replica, a trigger past the limit
   is recorded once as `playbook_limited`, the quarantine lasts 1 minute
   to 24 hours and always ends (SEC-11: reversible; a person lifts it at
   once with `DELETE /v1/quarantine`), and a playbook never replaces a
   quarantine in force, so a person's indefinite quarantine is never
   shortened. A longer or broader action stays a person's decision.
   Since 2026-12-11 (B501) the write is create-only too
   (`Quarantines.AddNew`, `QuarantineStore.Create`): a quarantine a
   person set after the playbook's check, which a cache-backed list may
   not show yet, is kept as it is and the run fails with "already
   quarantined"; only an expired entry is replaced, at the
   resourceVersion read. Tests: `TestPlaybookNeverReplacesAQuarantineSetMeanwhile`,
   `TestAddNewNeverReplacesALiveQuarantine`,
   `TestQuarantineCreateKeepsALiveEntry`.
4. **Audited before it acts.** Each action is written to the audit log
   first (`agent.quarantine` and `playbook.ticket`, actor
   `playbook <name>`), as the Scan API does for a manual quarantine; an
   action the log refuses is not taken, and a failed one is recorded with
   `.failed`. Each run is a `playbook_run` decision naming the detection,
   session and request, and `cigua_playbook_runs_total{playbook,outcome}`
   counts runs, dry runs, limited and failed triggers.
5. **Tickets through the alert channels (ADR-0030).** A guard reads them
   with `-playbook-channels` (the alerts file format, channels only; a
   file with rules is refused). The chart does not mount channel secrets
   into guard pods: in a cluster, leave `actions.ticket` out and let a
   cigua-store alert rule on the `playbook-runs` view with
   `kind:playbook_run` open the ticket, so the data plane keeps no
   ticketing credentials and no internet egress.

Limits: the rate limit is per replica (N replicas allow N times the runs);
without `--state=kubernetes` the quarantine holds on the replica that ran
the playbook only, as a Scan API quarantine does; the Rego trigger and the
other actions of the expansion plan (revoke a skill, block a session,
red-team replay, secret rotation with approval) are not built.

### 2026-12-10: the report floor follows the profile (B27)

Escalation counts turns that score at or above the session `floor`
(default 0.2), but ml-detectors reports injection scores only at or above
`CIGUA_REPORT_FLOOR` (default 0.5), so `CG-MT-001` saw nothing from it
unless an operator lowered a plugin-wide setting. Lowering that default
for every deployment was rejected: it changes nothing for profiles without
sessions except cost. Instead the floor follows the profile:

1. **The guard sends it.** For a profile that turns sessions on, every
   detector request carries `report_floor` set to the effective `floor`
   (`withProfileAttributes`, `app.AttrReportFloor`); for any other profile
   none. A caller's own `report_floor` (Scan API attributes) is dropped,
   as `allowed_render_domains` is.
2. **The plugin only lowers.** ml-detectors reports at
   `min(CIGUA_REPORT_FLOOR, report_floor)` (`report_floor()`); a value
   that is not a number in [0, 1] is ignored. Lowering cannot make content
   pass: the profile's rule threshold still decides what fires, and
   sub-threshold detections reach only the Rego input and the session
   features (decision events, findings and `cigua_detections_total` hold
   fired ids only).
3. **Translation follows what is reported.** With the translation pass in
   flagged mode, text is translated when its original reading would be
   reported, now at the lowered floor. The classifiers over-flag benign
   non-English text (ADR-0032); an untranslated 0.3 would count as a
   suspicious turn and could feed a false `CG-MT-001`.

Cost, by construction: no extra model call (every classifier already runs
on every prompt), at most one more detection per message, and on session
profiles with translation on, a translation (about 0.7 s on CPU) for each
non-English prompt that scores between `floor` and 0.5. Not measured: that
latency on real traffic and the false-positive rate of `CG-MT-001` with the
real models on a benign multi-turn suite; both need the ml-detectors
models.

### 2026-12-17: the last turns are kept per direction (B348)

The last 16 turns were one ring for prompts, replies, tool calls and tool
results, so tool results pushed a crescendo's prompts out before a window
of 10 prompt turns filled, and an agent whose tool output kept failing a
check added several tool-result turns per prompt. Each direction now keeps
its own last 16 turns (`domain.MaxSessionTurns`). Counting only prompt
turns toward the cap was the other choice; it leaves the reply's window,
which escalation also checks, to the same eviction and the other
directions without a bound. Per direction, a session keeps at most 64
turns, about 2 KiB in the JetStream record. Test:
`TestSessionToolResultsKeepPromptTurns`.

### 2026-12-17: a session past its identity's bound fails closed (B505)

Since ADR-0041 amendment 7 the session store bounds the live session keys
of one identity (`-session-max-per-agent`). A turn whose session the store
refuses at that bound was decided on its own, so an identity that opened
sessions without end slipped its later sessions past escalation, session
probing and slow exfiltration. Maintainer decision: fail closed.

1. **A detection.** The turn gets `CG-MT-004` (session not tracked, medium,
   all four directions) from `cigua-session`, score 1, and the profile's
   rules decide it like the other session signals. Unlisted, it takes the
   profile's default action (block in the default profile).
2. **Shared identities.** Every caller without an identity shares one
   bound, and with the chart's defaults callers have none, so blocking
   would let one client's flood block every other. For the anonymous
   identity the shipped default only flags (`runtime.rego`; the decision
   input carries `input.session.anonymous`); a profile rule for `CG-MT-004`
   sets the action for both kinds of caller, and blocking anonymous floods
   needs caller identities. An app identity that serves many users is one
   identity to the guard: its operator raises the bound or sets the rule to
   `flag`. A custom runtime policy without the exception blocks the
   anonymous identity too (its default action).
3. **The identity still counts.** A refused session still updates the
   identity's probing record (its own bound, CG-MT-002), on the turn and
   when its block is recorded, so the flood does not hide the identity's
   probing; a `CG-MT-004` block itself counts toward neither probing nor
   exfiltration (session detections never do).
4. **Failure modes.** `CG-MT-004` is a decision, not a store failure: the
   route's failure mode does not apply to it. A store that fails otherwise
   (NATS down, a lost record) still fails open, as decided above. A live
   session of an identity at its bound is still assessed, and a key counts
   for up to twice its TTL in the shared store (exactly its TTL in memory),
   so the detection can fire for up to a TTL longer there, never shorter.

Tests: the `sessionstoretest.PerAgent` contract (memory and JetStream:
another replica, another identity, the identity record, expiry),
`TestSessionBoundEntry`, the `runtime_test.rego` cases for `CG-MT-004`.

## Amendment (2026-12-17): thresholds below 0.5 lower the report floor (B504)

`report_floor` is no longer the session floor alone. `reportFloor` sends the
lowest of the session floor (sessions on) and the thresholds of the enabled
rules that are below `DefaultReportFloor` (0.5, ml-detectors' default); a
profile with neither sends none. Before, a rule with `threshold: 0.3` never
fired with ml-detectors unless sessions were on, because the plugin reported
nothing below 0.5. The floor is the profile's lowest, not per detector: a
rule on one id lowers the floor every detector gets, which costs the
sub-threshold detections it reports (and, with the translation pass, the
translation they trigger). A detector that does not read the attribute cannot
be known to the guard; the plugin index states it (`reportsFrom`,
`readsReportFloor`) and `ReviewThresholds` raises CG-POS-028 for a threshold
below the floor of every detector that implements the id and ignores the
attribute. Tests: `TestProfileThresholdsSetTheReportFloor`,
`TestReviewThresholdsBelowWhatDetectorsReport`.

