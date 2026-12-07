# ADR-0043: Policy inputs from the gateway, not the client

- Status: Accepted (2026-12-07, implemented the same day; see the implementation section)
- Date: 2026-12-04

## Context

Several values that policy matches on come from request headers that the
client can set, unless the gateway overwrites them:

| Header | Decides |
|---|---|
| `x-cigua-peer` (fallback `:authority`) | The MCP server name that AgentPolicy rules match. `tools/call` has no server field. |
| `x-cigua-route` | Profile, MCP auth and credential audience (B57) |
| `x-cigua-session`, `x-cigua-parent-session` | Flow state, approvals, grant budgets ([ADR-0044](0044-session-identity.md)) |
| `x-cigua-grounding` | Whether the prompt counts as grounding |

The standalone Envoy example sets the identity headers with a
`header_mutation` filter before ext_proc, which is correct. The Envoy Gateway
example sets `x-cigua-route` with an HTTPRoute `RequestHeaderModifier`. Envoy
normally applies route-level header changes in the router filter, after
ext_proc. If Envoy Gateway translates the modifier that way, the guard sees
the client's value. This has not been tested end to end.

Research from the same period shows this class again and again: an
authorization input read from a value that the next hop interprets
differently. Examples are the OPA-Envoy path differential (CVE-2026-26205,
2026-02-18) and Envoy's `claim_to_headers` sanitizing fix (1.40.0,
2026-10-13). Session record: B162, B191.

## Decision

1. **The server, route and cluster come from Envoy.** The ext_proc filter
   asks for `request_attributes: ["xds.route_name", "xds.cluster_name",
   "xds.virtual_host_name"]`. The guard reads the MCP server name and the
   route from `ProcessingRequest.attributes`. A route or cluster name that
   no policy names is no match, so zero trust applies.
2. **Client copies of `x-cigua-*` are removed before ext_proc.** Every
   shipped gateway config removes them with a filter that runs before
   ext_proc: `header_mutation` on Envoy, `EnvoyPatchPolicy` or a
   listener-level filter on Envoy Gateway. Route-level modifiers are not used
   for policy inputs.
3. **Header fallbacks are opt-in.** `x-cigua-peer` and `x-cigua-route` are
   read only with `--trust-gateway-headers`, and only from an authenticated
   gateway peer ([ADR-0042](0042-authenticated-guard-edge.md)). Without the
   flag, a client value is recorded in the decision as untrusted and is not
   matched.
4. **Tested per config.** An e2e case for each shipped gateway config sends
   `x-cigua-route: admin` and `x-cigua-peer: trusted`, and asserts that the
   guard decides on the gateway's values.

## Consequences

- AgentPolicy `server` names become route or cluster names, which operators
  already control. Existing policies that match `:authority` need a mapping
  (`servers: {name: cluster}`) in GatewayPolicy.
- One fewer way for a client to choose a lenient rule.
- It depends on the Envoy version filling `xds.*` attributes for ext_proc.
  The compatibility matrix gets that floor.

## Alternatives considered

- **Keep the headers, document "the gateway must overwrite them".** This is
  what T9 does today for the identity header, and the chart default shows how
  easily it is missed (B190).
- **Put the server name in the URL path and match on `:path`.** Paths have
  their own normalization differentials, and Envoy routing decides the
  upstream anyway.

## Implementation (2026-12-07)

The maintainer accepted this ADR on 2026-12-07 (B162, B191). What shipped,
and where it differs from the text above:

- **Server and route from Envoy (decision 1).** The guard reads
  `ProcessingRequest.attributes["envoy.filters.http.ext_proc"]`. The route
  is `xds.route_name`, or `xds.virtual_host_name` when the route has no
  name. The server is `xds.cluster_name`, or the route when Envoy sends no
  cluster. `:authority` is no longer used for either. Envoy sends the
  attributes with the request headers once the filter lists them in
  `request_attributes` (implemented in Envoy 1.30.0, changelog, 2024-04-16;
  `xds.virtual_host_name` from 1.33.0, changelog, 2025-01-14; checked on
  Envoy 1.40.2 on 2026-12-07). The standalone config lists all three, so it
  needs Envoy 1.33.0 or later.
- **Envoy Gateway sends only the route.** Its EnvoyExtensionPolicy accepts
  only `connection.`, `source.`, `destination.`, `request.`, `response.`,
  `upstream.` and `xds.route_` attributes (`api/v1alpha1/ext_proc_types.go`,
  v1.10.0, 2026-11-06), so `xds.cluster_name` is refused and the server is
  the route. Envoy Gateway names an HTTPRoute rule's xDS route
  `httproute/<namespace>/<name>/rule/<i>/match/<j>/<host>` and its cluster
  `httproute/<namespace>/<name>/rule/<i>` (`internal/gatewayapi/helpers.go`,
  v1.10.0). The guard keys such a name as `<namespace>/<name>`, so all
  rules and hostnames of one HTTPRoute share a route, and a GatewayPolicy
  matches its `targetRef` and `<its namespace>/<targetRef>`
  (`internal/wiring/guard.go`). AgentPolicy rules name the MCP server
  `<namespace>/<HTTPRoute>`.
- **Client copies removed before ext_proc (decision 2).** The standalone
  config removes `x-cigua-route` and `x-cigua-peer` in its `header_mutation`
  filter and overwrites the identity header. The Envoy Gateway config uses a
  ClientTrafficPolicy `headers.earlyRequestHeaders` rule (Envoy Gateway
  v1.2.0, 2024-11-06), which Envoy applies before routing and before every
  HTTP filter. It removes `x-cigua-route`, `x-cigua-peer` and
  `x-cigua-agent`; the JWT `claimToHeaders` sets `x-cigua-agent` again
  afterwards. No EnvoyPatchPolicy is needed, and none is used: it is off by
  default, and its users "can inject arbitrary configuration to proxies"
  (`api/v1alpha1/envoygateway_types.go`, Envoy Gateway v1.10.0).
- **Header fallbacks opt-in (decision 3).** `-trust-gateway-headers` (chart:
  `guard.trustGatewayHeaders`) reads `x-cigua-route` and `x-cigua-peer`
  only from the authenticated gateway peer (ADR-0042) and only where the
  attribute is missing. Without it, a client value is recorded in the
  decision (`untrusted_inputs`, as `name=value`) and never matched.
- **E2e per config (decision 4).** `hack/e2e/gateway-inputs.sh` sends
  `x-cigua-route: admin` and `x-cigua-peer: trusted` through both shipped
  configs. Route `admin` has an MCP OAuth policy, and server `trusted` may
  call `delete_*`. The guard decided on the gateway's route and server: no
  401, and `delete_records` was denied before it reached the server.

Question Q2 is answered: with Envoy Gateway v1.10.0, the guard saw the
client's `x-cigua-route` and never the value an HTTPRoute
`RequestHeaderModifier` set (2026-12-07, kind, Kubernetes v1.36.1). Envoy
applies route-level header changes in the router filter, after ext_proc.
Before this change, the shipped Envoy Gateway example let a client choose
its route.

Differences from the decisions:

- **Session, parent session and grounding headers are not removed.** They
  are client inputs today (the SDK sends the session id), and ADR-0044
  decides how a session is trusted. The guard still reads them only from
  the authenticated gateway peer.
- **No `servers: {name: cluster}` mapping in GatewayPolicy.** AgentPolicy
  rules that named an `:authority` must be renamed to the cluster name
  (standalone Envoy) or `<namespace>/<HTTPRoute>` (Envoy Gateway). Until
  they are, those calls match no rule and fall to the policy's default
  action, which blocks unless the policy says otherwise.
- **Attributes are read from any peer.** See ADR-0042's implementation
  section.

Tests: `TestGatewayInputs`, `TestRouteKey`, `TestIdentity`,
`TestGatewayPolicyRouteKeys`, the MCP authorization and credential route
tests in `adapters/inbound/extproc` (now keyed by `xds.route_name`), and
`hack/e2e/gateway-inputs.sh`.

## Amendment (2026-12-07)

The GatewayPolicy `servers: {name: cluster}` mapping is dropped until someone
asks for it (B241). Operators name AgentPolicy servers after Envoy's cluster
names. The text above that names the mapping describes an option that is not
built and will not be built now.
