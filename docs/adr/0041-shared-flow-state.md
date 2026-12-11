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
   neither key fails closed.
5. **Write counter (amendment 3).** Each record carries its count of writes,
   and each replica remembers, per key, the count it last wrote or read
   while the record was live. A record that is gone, or holds fewer writes,
   returns `ErrStateLost` until the lost state would have expired. Recording
   again does not clear it. The rule is in the adapter because it detects a
   storage fault, an acknowledged write the store no longer holds, which the
   core already fails closed on through the store-error path. The memory
   store cannot lose a write, so the core has nothing to check.
6. **Measured (amendment 4).** Laptop numbers are in
   [operations](../operations.md#load-baseline). With one client, the store
   adds 0.11 ms at p50 and 0.30 ms at p99 with one NATS replica, and 0.38 ms
   and 0.79 ms with three. With sixteen clients on one laptop, throughput
   falls by 62% (one replica) and 81% (three replicas), so memory stays the
   default (B302).

A2A bindings joined the store on 2026-12-10 in a third bucket,
`<bucket>-a2a` ([ADR-0048 amendment](0048-a2a-ids-bound-to-identity.md#amendment-2026-12-10-scoped-listtasks-a-shared-store-declared-delegation-b227),
B227). Not built: reasoning items stay per replica (B227), and so do
session features (B24). A two-replica e2e test against a NATS cluster is
B301.
