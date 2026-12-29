# ADR-0041: Shared flow state on NATS JetStream key-value

- Status: Accepted, built 2026-12-07
- Date: 2026-12-04

## Context

Flow state and plans are per guard replica (ADR-0040). A deployment with
more than one replica must route every request of an agent session to one
replica, or a tool call on another replica does not see what the session
read. Approvals, grants and quarantines are shared through Kubernetes
resources (ADR-0027), but flow state changes on every tool result: far too
often for the API server.

## Proposal

1. A `ProvenanceStore` and `PlanStore` adapter on NATS JetStream key-value
   (NATS is CNCF Incubating, already approved with an ADR as the
   alternative bus). One bucket per deployment; a key per (agent, session,
   label) holding the hash set and expiry; bucket TTL as the label TTL.
2. A per-deployment HMAC key from a Secret, rotated with a grace window in
   which both keys are hashed and looked up.
3. Compare-and-swap updates (revision numbers) so concurrent records from
   two replicas union instead of overwrite; the store-wide bound becomes a
   per-key bound plus the bucket's size limit.
4. The adapter passes `flowstoretest`. Errors fail closed in the core as
   for the memory store.

## Open questions

- Latency on the tool-result path (one write per inspection) and whether
  writes can be batched per request.
- Whether sessions should stay affine anyway and the shared store be only
  a fallback.

Tracked as B138.

## Amendment (2026-12-07)

The maintainer accepted this ADR with four amendments. They follow Jepsen's
analysis of NATS 2.12.1 (2025-12-08) and the open Envoy Gateway issue #10822
(consistent hash on a side-call cluster):

1. NATS server 2.14 or later, three replicas, file storage.
2. `allow_direct` is off on the bucket, so reads go to the leader.
3. Each session keeps a write counter, in the signed session claim or in the
   store. A replica that finds no record for a session whose counter is above
   zero treats the state as lost and fails closed.
4. One write per inspection is measured before the store becomes the default.

Session affinity stays as a latency optimisation. Prompt P5 tests first
whether it reaches the guard; prompt P6 builds the store.

## Built (2026-12-07)

Prompt P6 built the store in `adapters/outbound/flowstore/jetstream` (NATS
is CNCF Incubating, approved in ADR-0001; this ADR is its first use, and the
allowlist names it). The guard turns it on with `-flow-store=jetstream`, the
chart with `guard.flowStore.backend: jetstream`; the default stays memory.

1. **Buckets.** `<bucket>` holds flow state, `<bucket>-plans` plans. Each
   uses file storage, `replicas` copies (three by default) and allow_direct
   off. Its TTL is the label TTL (30 min) or the plan TTL (8 h by default,
   `-plan-ttl` since B79) plus two renewal slacks of ttl/40: one for
   counted expiries, one for clock skew between the guards and NATS. The
   guard refuses a server older than 2.14.
2. **Keys.** One key per (agent, session, label) holds the sorted value
   hashes, the label's expiry and a write counter. An agent key holds the
   agent-wide expiries, and index keys of up to 512 entries hold the live
   sessions and plans, each with its share of the bound. Expiry is read from
   the record, so a label expires exactly; the bucket TTL only collects
   garbage.
3. **Compare-and-swap.** Every write names the revision it read and retries
   on a conflict, so records from two replicas union. The agent key and the
   session index are rewritten at most once per slack, so one record is one
   write in steady state.
4. **HMAC key.** Key names, value hashes and a MAC on every record are
   HMAC-SHA256 under the key in `current`. The core hashes without a key of
   its own, and the store keys every hash, so rotation is the store's
   concern. Lookups read under `previous` too. A record that verifies under
   neither key fails closed. A key is its file's bytes without the ASCII
   white space around them (space, tab, LF, VT, FF, CR), the rule of the
   session keys (ADR-0044, B483), kept once in `internal/keyfile`; other
   white space, such as U+00A0 or U+0085, is part of the key. Until B512
   the store dropped Unicode white space too, which could shorten a key of
   raw bytes ending in one of those encodings; such a key is a different
   key after the upgrade, so rotate it through `previous`
   ([key rotation](../operations.md#key-rotation)).
5. **Write counter (amendment 3).** Each record carries its count of writes,
   and each replica remembers, per key, the count it last wrote or read
   while the record was live. A record that is gone, or holds fewer writes,
   returns `ErrStateLost` until the lost state would have expired. Recording
   again does not clear it. The rule is in the adapter because it detects a
   storage fault, an acknowledged write the store no longer holds, which the
   core already fails closed on through the store-error path. The memory
   store cannot lose a write, so the core has nothing to check.
6. **Measured (amendment 4).** On one laptop, with one client, the store
   added 0.11 ms at p50 and 0.30 ms at p99 with one NATS replica, and 0.38 ms
   and 0.79 ms with three. With sixteen clients, throughput fell by 62% (one
   replica) and 81% (three replicas), so memory stayed the default. Those
   runs recorded every request into one key: amendment 9 and
   [operations](../operations.md#load-baseline) have the measurement on
   separate nodes.

A2A bindings joined the store on 2026-12-10 in a third bucket,
`<bucket>-a2a` ([ADR-0048 amendment](0048-a2a-ids-bound-to-identity.md#amendment-2026-12-10-scoped-listtasks-a-shared-store-declared-delegation-b227),
B227), and session features the same day in a fourth, `<bucket>-sessions`
(amendment 5 below, B24). Encrypted reasoning items joined on 2026-12-11 in
a fifth, `<bucket>-reasoning`, with a counted index for their store-wide
bound ([ADR-0049 amendment 2](0049-reasoning-items-bound-to-session.md#amendment-2-2026-12-11-items-in-the-shared-store-b227),
B227). The two-replica test against a NATS cluster is
`hack/e2e/flow-nats.sh` (amendment 10); it does not use A2A ids.

## Amendment 5 (2026-12-10): session features (B24)

The session features of ADR-0036 move into the same store, so a session
spread over replicas is assessed whole (`Stores.Sessions`, a
`ports.SessionStore`; `-flow-store=jetstream` turns it on with the rest).

1. **Bucket.** `<bucket>-sessions`, one key per session (and per identity,
   for probing): `s.<mac(k, session, key)>`. File storage, `replicas`
   copies, allow_direct off, as the others. It has no bucket TTL: every
   record carries a per-message TTL (NATS `allow_msg_ttl`) of its own TTL
   plus two slacks, never shorter than what the key held before, so the
   bucket keeps only live state whatever `ttlSeconds` or
   `blockWindowSeconds` a profile sets.
2. **No hash of the text.** Each turn's 16-byte hash is encrypted with
   AES-256 under a key derived from the HMAC key (one block per hash), so
   the core still compares hashes to recognize a resent turn and the bucket
   holds nothing a dictionary of short prompts can be matched against.
   Times, scores and directions are features, stored as they are.
3. **The same rules as flow state.** Compare-and-swap on every write, a MAC
   on every record, a write counter, and the previous key read during a
   rotation (a session written under it moves to the current key).
4. **Fail open, reported once.** Session assessment adds signals to a
   single-turn decision and fails open on store errors (ADR-0036). A record
   that is gone or older than this replica saw it (`ErrStateLost`), or that
   does not verify (`ErrTampered`), is reported on the update that finds it
   (a reason on the verdict, `cigua_session_store_errors_total`), and the
   update goes in over an empty state, so the session is assessed again from
   that turn on. Unlike flow state, staying in error until the lost state
   expires would only keep the session unassessed for longer.
5. **Bounds.** The memory store evicts the oldest of 50,000 sessions; the
   bucket is bounded by `-flow-store-max-bytes` instead, and a full bucket
   refuses new sessions, which are then decided turn by turn. Either way an
   attacker who floods sessions weakens assessment and blocks no one
   (T166).

Tests: `TestSessionsContract` (the `sessionstoretest` contract the memory
store also passes), `TestSessionSpreadOverReplicasIsAssessedWhole` (a
crescendo alternating between two replicas trips `CG-MT-001` on its third
suspicious turn; with per-replica memory stores it never tripped),
`TestSessionLossAndForgeryReportedOnce`, `TestSessionKeyRotation`,
`TestSessionStoredDataIsKeyed`, `TestSessionRecordExpiresInNATS`.

## Amendment 6 (2026-12-17): sessions counted once across replicas (B454)

`cigua_tool_call_sessions_total` counted a session at every replica it
reached, so with several replicas and no session affinity the approvals per
session ratio read low. The flow store now also tells which replica sees a
session first:

1. **A port, `ports.SessionSeenStore`.** `FirstSeen(agent, session, now,
   ttl)` is true for exactly one of the replicas that ask, and false for
   every later call until the session's entry expires after `ttl` (24 hours,
   `wiring.SessionSeenTTL`; a session seen again after that counts again,
   as the memory count forgets). The `flowstoretest.SessionsSeen` contract
   covers it, with a fake and the JetStream adapter.
2. **Keys in the sessions bucket.** `f.<mac(k, first-seen, agent,
   session)>` holds an expiry and carries a per-message TTL, like the
   session features. The adapter reads the key (and the previous key's,
   while rotating) and creates it, or replaces an expired one, by
   compare-and-swap: one of two racing replicas wins. The bucket keeps no
   id, only the MAC.
3. **Asked once per session per replica.** The metrics keep their own
   bounded memory of the sessions they saw (the last 10,000 to 20,000) and
   ask the store only for a session new to the replica, so the call path
   pays one store round trip per session per replica, not per call. With
   the memory store, or with the store unreachable, nothing changes in what
   the call is decided on.
4. **A store error leaves the session uncounted.** It never blocks the call
   and never counts the session twice: the replica does not ask again for it
   while it remembers the session. It counts in
   `cigua_flow_store_errors_total{op="session_seen"}`, the one operation
   there that does not fail closed.
5. **Bound.** Only the bucket's size limit (T271); since amendment 7, also a per-identity bound.

## Amendment 7 (2026-12-17): a per-identity bound and the session bucket's discard (B505)

The sessions bucket was bounded only by `-flow-store-max-bytes`, and also
held the first-seen keys (amendment 6). A client that opened sessions
without end filled it; NATS then refused every write (`DiscardNew`), and
since session assessment fails open, escalation, probing and slow
exfiltration were off for every agent.

1. **A per-identity bound.** `-session-max-per-agent` (default 10000,
   `guard.sessions.maxPerAgent`) bounds the live session keys of one agent
   identity: its sessions, conversations and reply links. Its identity
   record (probing across sessions) has a bound of its own that holds only
   it, so an identity at its bound is still counted across sessions
   (`CG-MT-002`; `TestSessionProbingPastTheSessionBound`).
   A counted index per agent, `a.<mac(k, session-agent, agent)>`, holds a
   lease per key, updated by compare-and-swap so racing replicas cannot
   pass the bound; a new key past it is `ports.ErrLimit`, nothing is
   written, and a live key is never refused. A lease is held one TTL past
   the key's write, so a busy session renews it once per TTL, and the
   replica remembers its leases, so a turn reads the index only then; a key
   counts for up to twice its TTL after its last write. First-seen keys
   have their own index under the same bound (`first-seen-agent`), so a
   busy agent's 24-hour first-seen keys never crowd out its session
   features. The memory session store keeps the same bound per replica.
   The index records carry a per-message TTL, their last lease's.
2. **Discard.** The sessions bucket drops its least recently written
   records when full (`DiscardOld`); the other buckets still refuse new
   records, which fail closed (`DiscardNew`). A refused write turned
   assessment off for every new session; a dropped record costs only the
   history of the stalest session, as the memory store's eviction of its
   least recently updated session does, and the replica that knew the record
   reports it once (`ErrStateLost`). With the bound, one identity holds at
   most its own share, so its flood drops no one else's records unless the
   bucket is smaller than the bounds of its active identities. An existing
   bucket is updated on attach.
3. **Alert.** The chart's PrometheusRule has `CiguaSessionStoreErrors`
   (`cigua_session_store_errors_total` above 0 for 10 minutes).

Residuals: an identity past its bound had its own new sessions decided
turn by turn (fail open), so a flooding identity evaded session signals in
the sessions it opened after the flood. Decided 2026-12-17 (maintainer):
fail closed, with `CG-MT-004` (ADR-0036 amendment of that date). Callers
without an identity share one bound. A dropped index record under-counts until its keys
expire. Tests: `TestSessionsPerAgentContract`, `TestMemoryPerAgentContract`,
`TestSessionsSeenPerAgent`, `TestFullSessionBucketDropsOldest`,
`TestSessionFloodByOneIdentity`, `hack/chart-prometheus-rule-test.sh`.

## Amendment 8 (2026-12-17): the playbook rate limit is shared (B500)

A `ResponsePlaybook` acts at most `maxRuns` times per window and once per
agent per window (T113). Each guard counted that in its own memory, so N
replicas allowed N times the runs, and an attacker whose requests reached
different replicas got them.

1. **One port, two stores.** `ports.PlaybookRunStore.Admit` applies one rule,
   `domain.PlaybookRuns.Admit`, to a playbook's state for an agent. The
   memory store (`flowstore.PlaybookRuns`) and the JetStream store keep the
   state; both pass `flowstoretest.PlaybookRuns`.
2. **One record, one swap.** The JetStream store keeps a playbook's runs and
   the agents it acted on (keyed hashes with times) in one record,
   `p.<mac(k, playbook, name)>` in the `<bucket>-playbooks` bucket, and
   decides a trigger by compare-and-swap on it: of replicas asking at once,
   the swaps that fail read the record again, so the runs never pass
   `maxRuns` and one agent is acted on once. The record carries the write
   counter and MAC of the other buckets (amendment 3): a deleted or older
   record is `ErrStateLost`, a record without the key `ErrTampered`. The
   bucket is `DiscardNew` with a TTL past the longest window (24 hours), so
   a full bucket refuses writes instead of dropping the limit. During a key
   rotation an agent acted on under the previous key is not acted on again,
   and its runs count toward the limit. The record holds at most
   `domain.MaxPlaybookSeen` (4096) agents, held to the server's message size.
3. **Fail closed.** A limit that cannot be read or written (an error, a lost
   or forged record, no store) stops the playbook: a `playbook_limited`
   decision names the failure, the run counts as `failed` and
   `cigua_flow_store_errors_total{op="playbook_admit"}` rises, and the
   chart's `CiguaPlaybookLimitUnavailable` alert fires. An attacker who
   breaks the store cannot make the guard act without a limit. The price is
   said plainly: while the store is down every playbook stops, its
   quarantine of an attacking agent among them, and so does a trigger whose
   swap lost 32 times in a row. Verdicts do not change (a blocked request
   stays blocked); the automatic response is what is lost, and the alert
   asks for a quarantine by hand. Failing open instead would let whoever can
   cut the guard from NATS make playbooks act on every agent they can trip.
4. **Memory.** With `-flow-store=memory` the limit stays per replica, as
   before; `docs/operations.md` says so.
5. **Clocks and keys.** The state is per playbook, with one entry per agent
   (a keyed hash), as `domain.PlaybookRuns` says; one playbook's runs never
   count against another's. Each replica stamps a run with its own clock and
   decides the window on it, so a skew of s moves a window's end by up to s;
   a record's expiry is never moved back by a replica whose clock is behind.
   Because `maxRuns` now holds over all replicas, identities that trip a
   playbook use up its runs for every replica at once (T113: the bound on
   what an attacker can make the guard do, not a quota per agent).

Residual: a NATS server that loses the bucket's data loses the limit once
the replicas that wrote it restart; the replicas that did not lose their
write counters read the loss. The same per-replica class remains in
`MintCredential`'s per-agent mint rate (`ratePerMinute` of the broker), which
lives in each broker replica's memory.

## Amendment 9 (2026-12-29): a key is written once for the changes that wait on it (B302)

The load generator of amendment 4 named its agents in an attribute the guard
does not read, so every request of that measurement recorded into one key.
At 16 clients on three nodes, 7 to 10% of the records into one key lost 32
compare-and-swaps in a row and failed, and 32 to 44% at 64 clients. That is
what a real agent without a session id does: all its requests share one key,
and a failed record of untrusted content blocks the content.

1. **One writer per key in a replica.** An update of a key that is being
   written waits; all that waited are applied in turn to one read and written
   once (`bucketKV.commit`). Each caller keeps its own result: the session
   bound refuses exactly the sessions past it, and a failed read or write
   fails every change that had no result of its own. The stores with a loop
   of their own (A2A bindings, plans, reasoning items, session features) hold
   the key while they run it. A caller whose deadline passes while it waits
   leaves with nothing written; one already being written waits for that
   write, so an operation can take up to two store timeouts.
2. **Replicas back off.** Every compare-and-swap loop pauses a random time
   after a lost swap, up to 100 µs and doubling to 20 ms, in place of reading
   again at once.
3. **Loss is judged on what the store holds.** A combined write checks the
   write counter (amendment 3) against the value read, never against what
   another waiting change is about to write.
4. **Not built: skipping the read** when the replica holds the key's latest
   revision. ext_proc cannot be pinned to a replica
   ([operations](../operations.md#session-affinity-behind-envoy-ext_proc)), so
   with N replicas the last writer of a session is this replica one time in N,
   and a swap on a stale revision costs a round trip and then a read and a
   write. That is two round trips on average with two replicas, as now, and
   more with three. A swap on a remembered value would also overwrite, unread,
   another replica's record if a stream that lost data gave it the same
   sequence number, which the read detects today.
5. **A2A renewals.** An owner's use of a binding wrote the binding and both
   counted indexes, and the owner's index is 160 KB at 10,000 bindings. The
   indexes are now written one renewal slack (ttl/40, 36 minutes by default)
   past the binding and left alone, by a replica that wrote them without
   being read, until the binding outlives that (B482). An expired binding
   that was renewed counts for at most one slack more; one never renewed
   makes room when it expires.
6. **Measured** on separate nodes: [operations](../operations.md#load-baseline).
   The store costs a quarter to two fifths of the throughput at 16 clients,
   on a guard node that is CPU bound either way. Memory stays the default:
   the chart does not ship a NATS server, so `jetstream` cannot be what a
   default install runs.

## Amendment 10 (2026-12-29): a silent server is left, and a new cluster is waited for (B301)

`hack/e2e/flow-nats.sh` ran for the first time: two guards behind Envoy
Gateway with a three-server NATS cluster on three nodes. Taint and hold
worked across replicas, and every failure was a refusal. Two faults of
availability showed, both in the adapter.

1. **A killed server left its guards refusing for minutes.** The guard reaches
   NATS through a Service address. A server pod deleted by force sends
   nothing, so the connection stays open in the guard, and every operation on
   it times out. The client library notices after unanswered pings, two
   minutes apart by default: measured, 4 min 40 s of refused records on a
   guard whose server was deleted. The guard now pings every 2 s and drops the
   connection when two pings are unanswered.
2. **Guards restarted twice at install.** On three new servers, no bucket's
   first creation answered within the client's 5 s, and each timeout ended the
   guard. A guard now asks again for up to 60 s while the cluster is not
   ready (a timeout, no responder, or a 503 from JetStream), and the chart
   gives it a startup probe of 90 s, past which liveness takes over as before.

In the run that passed, 40 of 40 sessions split over the two guards through
Envoy were held; during the three kills 175 were held and the content of 22
was refused while a leader was being elected, and no call was allowed.

## Amendment 11 (2026-12-30): the chart does not run several guards on per-replica state

Decided by the maintainer. A session mark or taint written on one replica is
not seen by another, and since ADR-0088 that mark is what holds privileged
calls. The chart's defaults were two replicas on the memory store, with a
warning at install.

- `guard.replicas` defaults to 1, on the memory store. A default install
  works, and its notes say what a second guard needs.
- `guard.flowStore.backend` is empty by default. With more than one replica,
  or autoscaling, a `guard.flowStore.url` selects jetstream; with no address
  the render fails and names the two ways on: give the address and the HMAC
  key Secret, or set `guard.flowRouting`.
- `guard.flowRouting=accept-split` accepts per-replica state; the install notes
  say what it costs. `session-affine` keeps its meaning: you route every
  session to one replica yourself. No new value was added.
- `backend: memory` set by hand with several replicas is refused too.
- The chart still deploys no NATS.

Not chosen: keeping two replicas as the default, which made a first install
fail. One guard is not highly available: while it restarts, Envoy refuses the
traffic (fail closed). There is no released version, so no upgrader is moved
from two guards to one without notice; anyone who ran the old default from the
repository reads [upgrading](../compatibility.md#upgrading). The binary is
unchanged: `cigua-guard` run by hand still defaults to `-flow-store=memory`.

What jetstream costs is measured in the
[load baseline](../operations.md#load-baseline): about 2 ms a request between
zones and, at 16 clients, 26% to 38% of the memory store's throughput.
