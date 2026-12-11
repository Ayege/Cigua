# ADR-0036: Session assessment across turns

- Status: Accepted
- Date: 2026-12-03
- Deciders: Cigua maintainers
- Related: expansion plan Phase 18 (WP 18.1–18.3), ADR-0016 (information-flow
  control), ADR-0029 (decision log), ADR-0031 (windowed streaming), SEC-08,
  threats T113, T114, T166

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
detectors to report scores below their firing threshold: for ml-detectors,
set `CIGUA_REPORT_FLOOR` at or below `floor`. Probing and slow
exfiltration work with the default report floor.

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
- Not covered yet (backlog): stateful APIs where the provider keeps the
  history (`previous_response_id`, threads), behavioral baselines (18.4),
  incident correlation (18.5), response playbooks (18.6), forensic replay
  (18.7) and model abuse (18.8).

## Alternatives considered

- **Keep a window of earlier prompts and re-scan them joined.** Stores
  content in the guard (SEC-08) and adds detector calls. Rejected for chat
  APIs, which resend the history anyway; reconsidered for stateful APIs.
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
amendment 2): a crescendo spread over replicas is assessed whole. Store
errors still fail open; they are counted in
`cigua_session_store_errors_total`.
