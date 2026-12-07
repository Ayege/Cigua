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
- Still open (B217):
  - The operator's RBAC is still a ClusterRole for ConfigMaps, pods and
    Workflows.
  - The console (`consoledata`) and `cigua posture --cluster` (the
    inventory adapter) still list `AgentPolicy` objects from every
    namespace. As a result, their posture can count a policy that the
    guard ignores.
  - One invalid object still stops config updates for every guard (B194).
