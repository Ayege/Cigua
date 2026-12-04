# ADR-0041: Shared flow state on NATS JetStream key-value

- Status: Proposed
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
