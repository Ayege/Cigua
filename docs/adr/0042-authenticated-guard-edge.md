# ADR-0042: Authenticated guard edge

- Status: Proposed (decision 1 implemented on 2026-12-06, see the amendment)
- Date: 2026-12-04

## Context

The guard decides on identity: AgentPolicy, approvals, grants, flow state and
minted credentials are all keyed by the agent's SPIFFE id. The 2026-12-04
hardening review ([session record](../sessions/2026-12-04-hardening-review.md),
B188, B189) found that the guard does not check who is calling it:

- The ext_proc gRPC server has no transport credentials.
- No NetworkPolicy selects the guard. The chart has policies for plugins,
  store, worker and broker only.
- `x-forwarded-client-cert` is trusted whenever it is present, and so is the
  identity header when one is configured.

Behind Envoy this is mostly safe: Envoy's default `SANITIZE` removes a
client's XFCC before filters run. A pod that dials the guard directly
bypasses Envoy, so it can name any agent. The guard then mints credentials
for that agent and returns them in the header mutation, spends the agent's
approvals and grants, and writes decision records in its name. T110 limits
the broker to the guard, so this port is now the boundary that protects
upstream credentials.

SEC-07 already requires mTLS and a default-deny NetworkPolicy for every
component. This ADR applies it to the guard and fixes what identity headers
may be trusted.

## Decision

1. **Only the gateway reaches the guard.** The chart renders a NetworkPolicy
   for the guard: ext_proc ingress only from `guard.allowedClients`, the
   gateway's pods. The Scan API port is open only to `guard.scanAPIClients`.
   The chart fails when `guard.allowedClients` is empty, as it already does
   for `console.identityHeader`.
2. **ext_proc uses mTLS.** The guard serves ext_proc with a SPIFFE SVID
   (SPIRE) or a cert-manager certificate. It accepts only a peer whose
   identity equals `--gateway-id`. Plaintext ext_proc stays available on
   loopback, for local mode.
3. **Identity headers are read only from an authenticated gateway peer.**
   This covers XFCC, `--identity-header` and the `x-cigua-*` headers that
   [ADR-0043](0043-policy-inputs-from-the-gateway.md) still allows. A request
   on a connection that is not authenticated has no identity: zero trust
   blocks it (CG-AG-004).
4. **XFCC is parsed per Envoy's grammar.** Quoted values and escapes are
   handled, and an element with more than one SPIFFE URI is refused.
5. **Shipped gateway configs set `forward_client_cert_details:
   SANITIZE_SET` explicitly.** They do not rely on Envoy's default.

## Consequences

- One e2e case (a pod in another namespace dials the guard) proves the
  boundary, and T189 moves to the live table.
- Installs need a gateway identity: the gateway's SPIFFE id, or a
  certificate the guard can verify. That is one more value in the chart.
- Local mode and tests keep a plaintext loopback listener.
- With mTLS in place, the XFCC parser is defence in depth rather than the
  boundary.

## Alternatives considered

- **NetworkPolicy only.** Cheap, and it should ship first, but it does
  nothing on CNIs that do not enforce policy and it does not authenticate the
  peer. Kept as the first step.
- **Drop XFCC and use only the mTLS peer identity of the agent.** This does
  not work with Envoy in front: the guard sees Envoy's identity, not the
  agent's.
- **Sign identity headers at the gateway.** It would need a custom Envoy
  filter, which is more code to maintain than mTLS on one port.

## Amendment (2026-12-06): decision 1 shipped, with changes

The chart now renders the `cigua-guard` NetworkPolicy (B188, first part). It
differs from decision 1 in three ways:

- The values are `guard.networkPolicy.extprocFrom` and
  `guard.networkPolicy.scanAPIFrom` (NetworkPolicy peers), next to the
  existing `console.allowFrom`, `store.allowFrom` and `worker.allowFrom`.
- `extprocFrom` defaults to the `envoy-gateway-system` namespace, where Envoy
  Gateway runs its proxies, so a default install keeps working. With Envoy
  Gateway's Gateway namespace mode, or another gateway, it must name that
  gateway. The chart fails when the list is empty.
- The Scan API port (8080) stays open to the cluster when `scanAPIFrom` is
  empty. Its callers are applications in other namespaces and every `/v1`
  call needs a key, so a closed default would break installs for little
  gain. When the list is set, the port admits it and the console.

The metrics port stays open for scraping. The policy is ingress only; guard
egress to plugins is [ADR-0046](0046-plugin-output-is-untrusted.md). The
policy narrows the attack in T189 to pods in the gateway's namespace, on CNIs
that enforce NetworkPolicy. Decisions 2 to 5 (mTLS, identity headers only
from the authenticated gateway, XFCC grammar, `SANITIZE_SET`) remain
proposed, and T189 stays in the planned table until they ship. Test:
`hack/chart-netpol-test.sh`.
