# ADR-0042: Authenticated guard edge

- Status: Accepted (2026-12-07). Decision 1 implemented on 2026-12-06 (amendment), decisions 2 to 5 on 2026-12-07 (implementation section)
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

The metrics port stayed open for scraping at first; since then it admits only
`guard.networkPolicy.metricsFrom` (default the `monitoring` namespace), because
the metrics show whether policy runs unsigned and which detector fails. The
chart fails on an empty list, and `metricsFromAnySource: true` restores any
source. The policy is ingress only; guard
egress to plugins is [ADR-0046](0046-plugin-output-is-untrusted.md). The
policy narrows the attack in T189 to pods in the gateway's namespace, on CNIs
that enforce NetworkPolicy. Decisions 2 to 5 (mTLS, identity headers only
from the authenticated gateway, XFCC grammar, `SANITIZE_SET`) remain
proposed, and T189 stays in the planned table until they ship. Test:
`hack/chart-netpol-test.sh`.

## Implementation (2026-12-07)

The maintainer accepted decisions 2 to 5 on 2026-12-07 (B188, B189). What
shipped, and where it differs from the text above:

- **mTLS (decision 2).** `-gateway-id` takes one or more SPIFFE ids
  (comma-separated; a trailing `*` matches any suffix, as `-broker-id`
  does). Each must be a valid SPIFFE id pattern with a path below the trust
  domain. With it, ext_proc is served with the guard's certificate
  (`-svid-cert`, `-svid-key`; the same flags the broker client uses): TLS 1.3
  only, the client certificate verified against `-svid-bundle`, its URI SAN
  matched against the ids, and the files read again on every handshake, so
  a rotated SVID or cert-manager certificate is used without a restart
  (`cmd/cigua-guard/extproc.go`, `credentials.ServerTLS`). Plaintext is
  served on loopback or a Unix socket (`-extproc unix:/path`), where the
  local peer counts as the gateway. Beyond loopback the guard refuses to
  start unless `-insecure-extproc-plaintext` is set, and then it trusts no
  peer. `-gateway-id` with `-insecure-extproc-plaintext` is refused.
- **Headers only from the gateway (decision 3).** The peer is checked once
  per ext_proc stream (`extproc.PeerTrust`). From any other peer the guard
  reads no XFCC, no `-identity-header` and no `x-cigua-*` header, so the
  request has no identity; once an AgentPolicy exists its tool calls are
  blocked (`CG-AG-004`). A route with a credential audience now refuses a
  request without an identity before the broker is called. XFCC and the
  identity header are read only when the request carries exactly one line
  of them. The headers the guard ignored are recorded in the decision
  (`DecisionEvent.UntrustedInputs`, `untrusted_inputs` in the activity
  record), capped like other request values.
- **XFCC grammar (decision 4).** `extproc.SPIFFEFromXFCC` splits elements
  and pairs outside quotes, unescapes `\"`, refuses unterminated quotes and
  text after a closing quote, reads the last element, and returns nothing
  when that element has more than one SPIFFE URI. Only the text format is
  read: Envoy's JSON format (1.38.0, changelog, 2026-04-23) gives no
  identity. `FuzzXFCC` is part of `make fuzz`.
- **SANITIZE_SET (decision 5).** `deploy/envoy/envoy-extproc.yaml` sets
  `forward_client_cert_details: SANITIZE_SET` with
  `set_current_client_cert_details: {uri: true}`;
  `deploy/gateway/envoy-gateway/gateway.yaml` sets the ClientTrafficPolicy
  `headers.xForwardedClientCert.mode: SanitizeSet`. Both gateway configs
  open ext_proc with mTLS: the standalone one with an `UpstreamTlsContext`
  (TLS 1.3, because Envoy's client default maximum is TLS 1.2, Envoy 1.40.2
  API, 2026-10-27), the Envoy Gateway one with
  `EnvoyProxy.spec.backendTLS.clientCertificateRef` (Envoy Gateway v1.1.0,
  2024-07-23) and a BackendTLSPolicy that accepts only the guard's SPIFFE
  id.
- **Chart.** `guard.extprocTLS.enabled`, `guard.extprocTLS.gatewayID` and
  `guard.extprocTLS.volume` (default: the `broker.tls` CSI volume, one
  certificate for both edges). The chart refuses `enabled` without a
  gateway id. With TLS the readiness probe is a TCP check, since the
  kubelet's gRPC probe does not speak TLS, and the Service port loses its
  `h2c` app protocol.

Differences from the decisions:

- **The chart default is plaintext that trusts no peer**
  (`-insecure-extproc-plaintext`), not mTLS. A fresh cluster has no
  certificate source (neither cert-manager nor SPIRE), so a secure default
  would make `helm install` fail or leave the guard not ready. The default
  fails closed instead: no request has an identity, `x-cigua-*` headers are
  ignored, tool calls are blocked once an AgentPolicy exists, and credential
  routes inject nothing. Content inspection works. The install notes say
  so, and `docs/install.md` gives the three steps to turn mTLS on.
- **Loopback counts as the gateway.** Local mode runs Envoy and the guard on
  one host, so a loopback or Unix-socket peer is trusted. Only processes on
  that host can reach it.
- **Envoy attributes are read from any peer** (ADR-0043). A peer without the
  gateway's certificate has no identity, so the route it names cannot mint
  a credential or spend an approval; it only picks the profile that
  inspects its own request.
- **The boundary e2e uses a pod in the gateway's namespace**, not another
  namespace. The NetworkPolicy already stops other namespaces where policy
  is enforced; a pod beside the gateway's proxies passes it, so only mTLS
  stops it.

An Envoy Gateway limitation found by the e2e: v1.10.0 delivers the client
certificate to Envoy only when a route of the Gateway has a TLS backend
(Envoy Gateway issue #9726, opened 2026-08-12, open on 2026-12-07). The
ext_proc cluster names the Secret, but only route backends add it to xDS.
With plaintext backends only, the handshake fails and ext_proc fails closed.
The shipped config's provider Backends are TLS; `gateway.yaml` notes it, and
the e2e checks both cases.

Tests: `TestExtprocListener`, `TestExtprocMutualTLS` (a gateway certificate
is accepted; an agent certificate from the same CA, plaintext and another
CA are refused; a rotated certificate is used), `TestPeerTrust`,
`TestIdentity`, `TestSPIFFEFromXFCC`, `FuzzXFCC`,
`TestUntrustedPeerToolCallIsBlocked`, `TestNoCredentialWithoutIdentity`,
`TestUntrustedHeadersAreRecordedInDecisions`,
`TestDecisionEventsRecordUntrustedInputs`, `hack/chart-extproc-tls-test.sh`,
and `hack/e2e/gateway-inputs.sh` (standalone Envoy 1.40.2 and Envoy Gateway
v1.10.0 on kind, 2026-12-07).
