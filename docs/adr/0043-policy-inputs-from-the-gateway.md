# ADR-0043: Policy inputs from the gateway, not the client

- Status: Proposed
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
