# ADR-0027: Shared guard state in Kubernetes resources

- Status: Accepted (implements D-16)
- Date: 2026-12-02

## Context

The guard kept human approvals, runtime task grants with their use counters,
and runtime quarantines in process memory. The Helm chart runs two guard
replicas by default, so in production:
- an approval decided through one replica was invisible to the other;
- a single-use approval could be used once per replica;
- a grant's `maxCalls` held per replica rather than fleet-wide;
- a kill switch issued through the Scan API stopped the agent at only one
  replica.

Quarantines created as `AgentQuarantine` resources reached every replica, but
only through the operator's ConfigMap render and the kubelet's sync, which can
take a minute or more. That misses the 5-second target.

## Decision

1. **New resources** (`cigua.dev/v1alpha1`):
   - `ToolApproval` for held tool calls;
   - `AgentGrant` for runtime task grants;
   - `GrantUsage` for fleet-wide use counters.

   Runtime quarantines reuse `AgentQuarantine`, so a kill switch from the API
   is visible with `kubectl` and lifted by deleting it. All state lives in
   `spec`, so one `Update` is one compare-and-swap.
2. **Ports:** `QuarantineStore` and `GrantStore`, plus the existing
   `ApprovalStore`. `domain.Approval.Version` carries the optimistic
   concurrency token. A stale update returns `ports.ErrConflict`, and callers
   fail closed: the call is held or blocked, never approved twice.
3. **Atomic grant claims.** `GrantLedger.Use` is now a claim that returns
   false when another replica took the last call. The tool-call decision
   then blocks (SEC-01).
4. **Reads:**
   - Quarantines and grants are read on the request path, through a
     namespace-scoped watch cache (controller-runtime informers). Propagation
     is well under the 5-second kill-switch target.
   - Approvals and counters, which sit behind a compare-and-swap, are read
     directly from the API server. A lagging cache therefore never turns an
     approved call into a spurious conflict.
5. **Defaults:**
   - `cigua-guard --state=kubernetes|memory`.
   - The Helm chart sets `guard.state: kubernetes`, with a namespaced Role
     (get, list, watch, create, update on the state kinds; create and delete
     on quarantines) and `POD_NAMESPACE`.
   - The chart **refuses** `state: memory` with more than one replica.
   - The local guard and single-replica installs keep memory.
6. **No new dependency:** the Kubernetes API and controller-runtime are
   already in the trusted core. A separate datastore (Valkey) is still
   unneeded at current volumes. Approvals and grants are human-scale, not
   per-request.

## Consequences

- Approvals, grants and the kill switch behave as one guard across replicas
  and restarts. This is proven by `hack/e2e/state-shared.sh` on kind.
- Each held or granted tool call costs one or two API-server round trips.
  Plain chat and allowed tool calls are unaffected.
- State objects are collected by the guards themselves, every 10 minutes
  with one hour of grace (approvals: see the amendment of 2026-12-08):
  - expired approvals and runtime grants are deleted, along with counters of
    runtime grants that are gone;
  - counters of AgentPolicy grants are kept, so their `maxCalls` budget
    never resets;
  - a counter whose session is not its grant's (a live runtime grant, or
    an AgentPolicy grant the replica has loaded) is deleted, because no
    call reads it again since ADR-0044 counts per grant and agent (B237);
    the counters of a policy grant the replica has not loaded are kept;
  - deletes are idempotent, so every replica can collect.
- With shared state, hand-made `AgentQuarantine` resources in the guard's
  namespace are read live by the store; the operator-rendered copy of that
  namespace is not merged, because it lags and would keep a lifted
  quarantine alive. Those of the other policy namespaces come from the
  rendered config (amendment of 2026-12-11, B342).
- Token budgets, and since 2026-12-28 request limits, remain per replica. Use Envoy Gateway global rate limiting
  for a fleet-wide ceiling (documented in `docs/operations.md`).

## Alternatives considered

- **Valkey or Redis:** a new datastore to run, secure and back up for
  human-scale state. Kept as an option behind the same ports if volume
  grows.
- **ConfigMap of all state:** one object for everything means constant
  write conflicts and a 1 MiB limit.
- **Sticky sessions to one replica:** breaks on rollouts and doesn't share
  the kill switch.

## Amendment (2026-12-03): runtime quarantines

- Quarantining an agent again replaces its stored `AgentQuarantine`
  (`Put` is an upsert), so the Role needs `update` on quarantines too.
  A response playbook writes with `Create` instead (2026-12-11, B501):
  it creates the object, or replaces it only when it has expired, at the
  `resourceVersion` read, and leaves a live one as it is
  (`ports.ErrExists`), so it never replaces a quarantine a person set.
- An expired runtime quarantine is removed by `QuarantineStore.Expire`, a
  delete with a `resourceVersion` precondition: one replica wins, a renewed
  quarantine is not lifted, and the release is recorded once. A background
  worker in `core/app` does it, not the request path.
- Only the entries the guard wrote (`source: api` in a listing) are
  deleted. A resource made by hand (`source: crd`) stops applying at its
  `until` and stays until its owner deletes it.
- The chart's Role therefore has get, list, watch, create, update and
  delete on every state kind, not the verbs in decision 5.

## Amendment (2026-12-04): flow state and plans

Flow provenance and declared plans are not in the Kubernetes store: they
change on every tool result, which would cost an API-server write per
inspection. They now sit behind `ports.ProvenanceStore` and
`ports.PlanStore` with a memory adapter
([ADR-0040](0040-flow-state-behind-ports.md)); until the shared backend
([ADR-0041](0041-shared-flow-state.md), proposed, B138) lands, a guard with
more than one replica needs session-affine routing (`guard.flowRouting` in
the chart).

## Amendment (2026-12-08): kill switch reads and expiries

- A read error of the quarantine store never lifts a quarantine (B80).
  `Quarantines` keeps the last list it read and applies it until a read
  succeeds; its entries still end at their `until`. A guard that has not
  read the list yet holds the traffic of every agent identity. Failures
  count in `cigua_quarantine_errors_total{op}`. With `--state=kubernetes`
  reads come from the watch cache, which fails only before its first sync,
  and the guard does not start until the cache has synced.
- A re-quarantine is an upsert of the same object, so its
  `creationTimestamp` is the first quarantine's. `Put` writes the time of
  the latest one in the `cigua.dev/quarantined-at` annotation, and the
  listed `since` comes from it (B83).
- The end of a hand-made `AgentQuarantine` (`spec.until`) is recorded once,
  like a runtime one (B81). As the 2026-12-03 amendment says, the guard
  does not delete it: whoever made it owns it. `QuarantineStore.Expire`
  still deletes only the entries the guard wrote; a hand-made one it marks
  with the `cigua.dev/expiry-recorded` annotation set to the `until` that
  ended, by an update at the resourceVersion it read, so one replica wins
  and records the release. The store's list leaves a marked resource out
  until its owner sets another `until`. In memory state (`AgentQuarantine`
  read from the rendered config) the guard records the ends that fall
  after it started.

## Amendment (2026-12-08): approvals are pruned and selected in place (B86)

`kubestate.Store` now implements `ports.ApprovalSelector` and
`ports.ApprovalPruner`, as the memory store does:

- Every `ToolApproval` carries the label `cigua.dev/agent-hash` (a short
  SHA-256 of the agent identity, which is not a valid label value). One
  agent's approvals are listed by it, so the per-agent count and a bound
  key's listing no longer load every approval. A resource written before
  the label existed gets it when a guard starts (`LabelApprovals`, an
  update at the version listed; B350, 2026-12-11), so the per-agent cap
  counts it from then on. Before, it got the label only at its next
  update and was left out of the cap for up to one TTL.
- Approvals are removed by the approval use case's sweep, as in memory:
  a denied, used or expired approval is deleted once it has been finished
  for `-approval-retention` (default 24 h). The retention is never shorter
  than the approval TTL, so a denial is kept for as long as it stands. The
  guards' periodic collection no longer deletes `ToolApproval` resources:
  its fixed hour after expiry could delete a denial that still stood when
  the TTL was above one hour, and it ignored the retention flag.
- The Role keeps `delete` on `toolapprovals`; it is now used by the prune.

## Amendment (2026-12-08): the approval cap under racing replicas (B88)

The per-agent cap on pending approvals (`-approval-max-pending`) was checked
by the use case and then the approval was created, so racing requests
passed it by the number in flight, and two identical first calls could open
two approvals for one call. The check is now part of
`ApprovalStore.Create`, by one rule (`ports.AdmitApproval`): an older
pending approval for the same call is returned instead, and an agent with
as many pending calls as the cap is refused. The memory store applies it
under its lock. The Kubernetes API has no transaction over several
objects, so `kubestate.Store` checks against the cache, creates the
`ToolApproval`, lists the agent's approvals again from the API server (by
`cigua.dev/agent-hash`) and deletes its own approval when that listing
refuses it:

- The cap holds: of the requests that stay, the last one created saw all
  the others. Racing requests at the cap may all be refused; each call is
  held and named as over the cap, and a retry asks again. A `ToolApproval`
  written before the agent label is not counted until its next update
  (B86 amendment above).
- Of two identical requests that see each other, the newer (by `created`,
  then id) withdraws and returns the older. Both stay when one request
  created and read back before the other created, and the other still
  ranks first: `created` is the replica's clock when the request began,
  kept to the second, so a slower request can rank before one that
  finished first. Each is still single use.
- A withdrawal that fails leaves one approval over the cap until it
  expires.

## Amendment (2026-12-10): one name per request (B88)

The read-back above ranked two identical requests by `created`, the
replica's clock when each began, kept to the second. A request that began
first but created last could rank before one that had already created and
read back without seeing it, so both stayed. No rank fixes this: the rank
would have to follow the order in which the API server created the two,
and the only server-side order is `resourceVersion`, which clients must
treat as opaque, or `creationTimestamp`, kept to the second.

The store now relies on the one atomic check the API server has, name
uniqueness:

- A request (a pending approval) is named
  `approval-<first 16 bytes of sha256(call hash), hex>-<n>`, where `n` is
  one past the highest `n` of the call's approvals in the agent's listing
  from the API server. Identical racing requests derive the same name: the
  API server creates one, and the others get `AlreadyExists`, read the
  approval under that name and return it (`ErrExists`). A name taken by an
  approval of the call that finished since the listing, or by another
  call's, moves to the next `n` (at most four tries, then `ErrConflict`).
  The id the use case generated is kept only for a record that is not a
  request. Approval ids are not secrets: every route checks the caller's
  agents, and the call hash is already a label.
- The read-back stays for the cap. Two identical requests derive different
  names only when a prune removes the call's newest approval between their
  listings; then the old rule applies to them.
- A refused request withdraws its approval with a context that outlives the
  request, for up to ten seconds, and only at the version it created: a
  caller that left no longer leaves an orphan counted against the cap, and
  a decision made in between stays. A withdrawal that the API server
  refuses still leaves one approval over the cap until it expires.
- A request that returned an identical request's approval may find it
  withdrawn when that request was refused at the cap; the call stays held
  and a retry asks again.

## Amendment (2026-12-11): quarantines from every policy namespace (B342)

The operator renders the `AgentQuarantine` resources of every policy
namespace into the guard config ([ADR-0047](0047-policy-namespaces.md)).
With `--state=kubernetes` the guard read only its store, which watches the
guard's own namespace, so a hand-made quarantine in any other policy
namespace did nothing.

- The guard now merges the rendered entries of every namespace except the
  store's (`--state-namespace`, `SharedState.Namespace`), which it still
  reads live. The guard gets no new RBAC: the operator already reads the
  policy namespaces.
- A rendered entry applies, and is lifted, when the guard reloads the
  config (every 2 s, after the operator re-renders and the kubelet updates
  the mounted ConfigMap), as with memory state. A runtime quarantine
  through the Scan API stays the fast path.
- Each replica records the end of a rendered entry (`spec.until`) as
  memory state does: once per replica, since the guard cannot mark a
  resource outside its namespace.

## Amendment (2026-12-11): the deletion of a hand-made quarantine is recorded (B343)

A hand-made `AgentQuarantine` that its owner deleted before its end left
no release in the decision or audit log.

- `Quarantines` keeps the hand-made entries (`source: crd`) that were live
  at its last look, one set for the rendered config and one for the shared
  store. One that is no longer listed while it has not ended was deleted
  by its owner (or its `spec.agent` was changed): the guard records a
  `released` decision, reason "quarantine deleted by its owner", and an
  `agent.release` audit record with `cause: deleted` and the resource in
  `by`. An entry that ended first is not a removal: its expiry is
  recorded if the guard looked between its end and its deletion, and
  nothing is recorded otherwise. The end compared is the one the resource
  had last, and a store read overtaken by a later one is not applied, so
  a late read does not record a deletion twice.
- Nothing is left to mark once the resource is gone, so every guard
  replica that applied it records it, in its own audit chain; the decision
  log then holds one release per replica. A runtime entry (`source: api`)
  that disappears is not recorded: the replica whose Scan API call lifted
  it already did, and a delete with kubectl cannot be told apart from that.
- A deletion while the guard is down, or before it read the entry once, is
  not recorded, as an expiry before the guard started is not.

## Amendment (2026-12-11): the cold-start hold is visible (B344)

Until a guard has read the quarantine store once it holds the traffic of
every agent identity (2026-12-08 amendment, B80), but nothing showed that,
so an operator could not tell why every agent was blocked.

- `GET /v1/quarantine` lists the hold as one entry: agent `*`, source
  `guard`, by `cigua-guard`, the hold's reason, and `since` the first
  request it held. Every key sees it, bound or not, since it holds every
  key's agents. `DELETE /v1/quarantine?agent=*` lifts nothing: only a read
  of the store ends the hold.
- The guard logs the hold's start (a warning) and its end, once each, and
  sets the gauge `cigua_quarantine_store_unread` to 1 while it lasts.
- The console does not show it yet.

## Amendment (2026-12-11): an approval that expires undecided is noted once (B455)

`cigua_approval_wait_seconds` observes decided approvals only, so a slow
approver pool showed as fewer observations rather than as calls left
waiting. An expiry has no event of its own: `expired` is derived from the
clock.

- The approval sweep (at most once a minute per replica, on a request or a
  listing, with a store that prunes: memory and Kubernetes) now finds the
  approvals still pending past their expiry and stores the status
  `expired` (`domain.Approval.Expire`), by the same compare-and-swap
  update as a decision. The replica whose update wins counts it in
  `cigua_approvals_expired_total`; the others get a conflict and count
  nothing. An approved call that was never used is not counted: a human
  decided it.
- A stored `expired` reads as before (`StatusAt` already derived it), and
  the `ToolApproval` CRD already allows the value. `List` by stored status
  no longer returns such an approval as `pending`.
- The sweep lists the expired approvals besides its prune: one more listing
  from the watch cache a minute, and one write per approval that expires
  undecided.
