# ADR-0047: Policy namespaces

- Status: Accepted
- Date: 2026-12-07

## Context

The operator read `SecurityProfile`, `GatewayPolicy`, `AgentPolicy` and
`AgentQuarantine` from every namespace and rendered all of them into the one
guard ConfigMap. An `AgentQuarantine` labelled matching pods in any
namespace. So anyone who could create one of these objects in any namespace
changed decisions for every guard in the cluster: they could allow a tool
for another team's agent, switch flow control to `monitor`, or quarantine
another team's pods. The [hardening review](../sessions/2026-12-04-hardening-review.md)
recorded this as risk 9 (B193, T200). It cited the Kyverno confused-deputy
advisory CVE-2026-22039 (2026-01-27) as the same pattern: a namespaced
object that a controller applies with cluster-wide rights.

How bad this is depends on who is meant to write these objects. The review
asked the maintainer (question Q1).

## Decision

Maintainer decision, 2026-12-07 (Q1): these four kinds are platform-admin
objects. Tenant teams do not create them in their own namespaces.

1. **Only the policy namespaces count.** The operator reads the four kinds
   only from the namespaces in `-policy-namespaces` (comma-separated). The
   default is the operator's own namespace (`-namespace`, which the chart
   sets to the release namespace). The chart value is
   `operator.policyNamespaces`; an empty list means the release namespace.
2. **The cache is scoped.** The operator's informer cache for the four
   kinds is limited to the policy namespaces
   (`cache.Options.ByObject`). Objects in other namespaces are never read,
   not just filtered out after reading.
3. **A quarantine still reaches agents in any namespace.** An
   `AgentQuarantine` in a policy namespace labels the matching agent pods
   wherever they run. Agents run in tenant namespaces, and quarantine is a
   platform-admin action. The quarantine reconciler therefore still watches
   pods across the cluster.
4. **To give a tenant policy rights, use RBAC on a policy namespace.** Do
   not add the tenant's own namespace to `operator.policyNamespaces`. Any
   object in a policy namespace applies to the whole fleet, so whoever may
   write in that namespace holds fleet-wide policy rights.

## Alternatives considered

- **Per-tenant policies:** an object would match only the identities in
  its own namespace. This needs a trusted mapping from a SPIFFE id to a
  namespace. Cigua does not yet validate SPIFFE ids (B192), so the mapping
  would rest on an unchecked string. This can be added later as a new mode,
  on top of this decision.
- **Keep reading every namespace and rely on RBAC to limit who creates the
  kinds:** this is safe only if no role anywhere in the cluster grants
  `create` on them. Nothing in Cigua could check that.

## Consequences

- Upgrade: policy objects outside the release namespace are ignored. Move
  them into the release namespace, or list their namespaces in
  `operator.policyNamespaces`. An object outside the policy namespaces gets
  no event or warning.
- Tests: `TestOperatorHonoursPolicyNamespacesOnly` (an `AgentPolicy`,
  `SecurityProfile` and `AgentQuarantine` in a tenant namespace are not
  rendered, and the tenant quarantine labels no pod), and
  `TestGuardConfigRendersConfigMap` (two policy namespaces).
- Done on 2026-12-07 (B217, B194):
  - RBAC follows the decision. The operator reads and writes ConfigMaps and
    leases through a Role in the release namespace, and its ConfigMap cache
    is scoped to that namespace. The operator and the console read the four
    kinds through a Role in each policy namespace. No ClusterRole grants
    ConfigMaps, leases or the four kinds (`hack/chart-rbac-test.sh`). Each
    policy namespace must exist before the install.
  - The console (`--policy-namespaces`, which the chart sets from
    `operator.policyNamespaces`) reads the four kinds from the policy
    namespaces only. So do `cigua inventory --cluster` and
    `cigua posture --cluster` (`--policy-namespaces`) and the operator's
    inventory run. An AgentPolicy that the guards ignore no longer counts
    as coverage. Tests: `TestClusterModeReadsPolicyNamespacesOnly`,
    `TestKubernetesAgentPolicyFromPolicyNamespacesOnly`.
  - An invalid object no longer stops config updates. The operator skips
    it, keeps its last valid version and records a Warning Event
    `InvalidConfig` on it (`TestGuardConfigSkipsInvalidObjects`).
  - SPIFFE ids are now validated (B192). That removes one blocker for
    per-tenant policies (Alternatives); the trusted mapping from an id to a
    namespace is still missing.
- Still open:
  - Pods stay cluster-wide (decision 3).
- Done on 2026-12-07 by [ADR-0051](0051-campaign-images-and-namespaces.md)
  (B221, B222): campaigns run only in listed campaign namespaces, where the
  operator gets Argo Workflows by a Role (no longer in the ClusterRole),
  and `spec.image` must be a digest on the operator's list.

## Amendment (2026-12-17, B478): grant ids hold the namespace

An AgentPolicy grant's id names its use counters. It was
`<policy>/<grant>`, so same-name AgentPolicies in two policy namespaces
spent one budget and their counters were collected as one (B237). The id
is now `<namespace>/<policy>/<grant>` (a policy without a namespace, as in
a standalone config directory, keeps `<policy>/<grant>`), and a grant name
may not hold `/`, so one id names one grant. Decisions record the new id,
and a policy grant's `grantedBy` is `AgentPolicy <namespace>/<policy>`.

Upgrade, decided with the change: a spent budget is not spent again and no
live grant is lost. With shared state the ledger reads the counter written
under the old id as well, never writes it, and adds its calls; its first
use starts the TTL. An old counter that two namespaces shared counts
against both. A failed read of it fails closed, as any counter read does.
Old counters are kept by the collector, as counters of a policy grant that
is not loaded are. Residual: while old and new replicas run side by side,
calls racing on the two counters can pass `maxCalls` by the calls in
flight, and a rollback to a guard from before this change reads only the
old counter, so calls spent after the upgrade count again. An AgentPolicy
whose grant name holds `/` is refused after the upgrade (the operator
renders no version of it): rename the grant first. Tests: `TestPolicyGrantNamespaceAndUpgrade`,
`TestAgentPolicyGrantIDHoldsNamespace`.
