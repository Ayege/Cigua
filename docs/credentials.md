# Credential broker (Phase 17)

A hijacked agent can only misuse what it holds. With the credential broker,
an agent holds **no reusable secret**: it presents only its SPIFFE identity,
and the guard asks the broker for a short-lived, audience-bound credential
for each upstream call and injects it into the request (SEC-06).

```
agent ──(SVID only)──► guard ──mTLS──► cigua-broker ──► source (STS, Secret, cloud)
                         │                 │ grant check, TTL cap, cache,
                         │                 │ rate limit, audit every issuance
                         ◄── credential ───┘
                         └─► upstream call with the injected Authorization header
```

> **Status** ([roadmap](roadmap.md), Phase 17): 17.1–17.4 are built: the `CredentialBroker` port,
> the `MintCredential` use case, five sources, the `cigua-broker` service and
> its Helm chart (off by default), and the MCP OAuth 2.1 enforcement point.
> The guard calls the broker on routes with
> `GatewayPolicy.spec.credentialAudience` (or `-credential-route`): it
> removes the agent's own credential headers, injects the minted header or
> signs AWS requests with SigV4, and blocks the request when a mint is
> refused (`adapters/inbound/guard/credentials.go`); requests without a body
> are handled at request headers ([below](#requests-without-a-body)). Still open: the broker
> checks its own `grants` list, not AgentPolicy grants (task grants, 17.5,
> apply to tool calls in the guard); mint audit is a JSON-lines stream per
> replica. The in-cluster path (Envoy, guard, broker over mTLS, Kubernetes
> Secret) runs in `hack/e2e/phase17-containment.sh`, nightly in the `e2e`
> workflow's `containment` job.

## Rules the broker enforces

| Rule | Where | Detail |
|---|---|---|
| Lifetime at most 15 minutes | `core/app.MintCredential` | Requested TTLs are capped at `maxTTL` (never above 15 min). A source that reports a longer expiry, or none (static Secrets), is treated as expiring at the cap |
| Audience-bound | use case, `credentials.Client` | Each audience has exactly one source. A credential the source binds to another audience is refused |
| Grants | `GrantCheck` | No grant check, or no matching grant, denies (SEC-01). The grants come from the broker configuration; AgentPolicy grants (17.5) are not fed to the broker yet |
| Cache | use case | One credential per (agent, audience, tool, task), replaced a minute (or a fifth of its life) before expiry. The guard sends the request's session id as the task; a request with no session has an empty task, so such an agent's requests for one tool share a credential until it expires (B626: the request id as the task minted a credential a call and hit the rate limit after 30 to 60 calls a minute). The task is only the cache key and a label in the audit and the AWS session name: no grant or token claim depends on it. A cached credential that would outlive the requested TTL is not reused: the request gets a fresh one with the shorter life |
| Rate limit | use case | `ratePerMinute` fresh mints per agent (cache hits are not counted) → HTTP 429. Each replica counts its own: the chart gives each `ceil(broker.ratePerMinute / broker.replicas)` (at least 1), so the replicas together stay within the value plus rounding (less than `replicas` more); a replica count changed outside the chart (`kubectl scale`, your own HPA) multiplies it (B590). A guard replica keeps its connection to the broker, so its requests stay on one broker replica: an agent whose requests all pass one guard replica has the allowance of one broker replica, `ceil(rate/replicas)`; one spread over several guard replicas that sit on different broker replicas has up to `rate`. Alert on the refusals (see [operations](operations.md#slos-and-alerts)) |
| Audit | `ports.Auditor` | Every issuance (also from the cache) and every denial is recorded before the credential is returned. If the record cannot be written, the request is refused (HTTP 503). Records never contain credential values |
| Only the guard asks | `cigua-broker` | mTLS with X.509-SVIDs; the caller's SPIFFE id must match `--allowed-callers`. Agents are refused at the TLS handshake and again in the handler |
| Files are read as written | sources | A client secret file and a JWT-SVID file lose only the ASCII white space around them (`keyfile.Trim`, as every key file Cigua reads, B524), so a secret that ends in a no-break space authenticates as it is |
| Secrets stay out of logs | sources, server | Credential values, subject tokens and JWT-SVIDs are never logged; transport errors are stripped of URLs; source errors carry the HTTP status and OAuth error code only |

## Sources

All sources speak plain HTTP with the Go standard library. There are no
cloud SDKs.

| `type` | Upstream | Proves the broker's identity with | Credential |
|---|---|---|---|
| `kubernetesSecret` | Any API that only accepts a static key | the broker's service account (Role limited to the named Secrets) | `Authorization: Bearer <key>` or a custom header. Secrets are encrypted at rest with KMS v2 by the cluster |
| `tokenExchange` | An RFC 8693 STS, e.g. Keycloak | the agent's JWT-SVID as `subject_token`; optionally the broker's JWT-SVID as `actor_token` (delegation) | `Authorization: Bearer <access token>` |
| `awsWebIdentity` | AWS STS `AssumeRoleWithWebIdentity` | the broker's JWT-SVID (IAM OIDC provider trusts the SPIRE issuer) | key pair + session token in `fields`, for SigV4 signing |
| `gcpWorkloadIdentity` | Google STS, optional service-account impersonation | the broker's JWT-SVID (workload identity pool trusts the SPIRE issuer) | `Authorization: Bearer <token>` |
| `azureFederated` | Microsoft Entra client credentials with a federated credential | the broker's JWT-SVID as `client_assertion` | `Authorization: Bearer <token>` |

AWS credentials cannot be injected as a header: the request must be signed.
The guard signs it (AWS Signature Version 4, standard library only, one
implementation in `adapters/outbound/credentials/sigv4.go`, checked against
AWS's published SigV4 test suite):

- the service and region come from the route's audience host
  (`bedrock-runtime.us-east-1.amazonaws.com` signs as `bedrock`,
  `us-east-1`); a source can override them with `service` and `region`
  fields; a host outside `amazonaws.com` without an explicit service is
  refused (fail closed);
- the agent's own credential headers are removed, and `Authorization`,
  `X-Amz-Date`, `X-Amz-Security-Token` and `X-Amz-Content-Sha256` are set;
- the signature covers the exact body forwarded: a request the guard
  decoded (Content-Encoding) is forwarded identity-encoded, and a redacted
  request is signed over the redacted body, which the guard renders before
  it signs (until 2026-12-08 it signed an empty body for a redaction, so
  AWS refused the request; B49);
- the upstream must receive the request with host = the audience: route it
  with an Envoy host rewrite (`host_rewrite_literal`) to that host.

### AWS requests the agent signed

On a route without a credential audience the agent signs its own AWS
requests. SigV4 and SigV4a sign the hash of the body, so a body the guard
changed would fail AWS's check. A redaction of a request the agent signed
(an `Authorization` line with an `AWS4-` scheme, or `X-Amz-Signature` in
the query) is therefore a block, with a reason that says why: the decision
then records what happened, and the agent gets Cigua's reply rather than an
AWS signature error (`guard.SignsBody`, B49). To keep redaction on such a
route, give it a credential audience, so the guard holds the credential and
signs what it forwards. A body the guard forwards in place of the agent's,
on any route, goes without the request's digest and checksum headers
(`Content-MD5`, `x-amz-checksum-*` with `x-amz-sdk-checksum-algorithm`,
`Content-Digest` and the others `guard.BodyDigests` lists): they describe
the agent's bytes. An S3 request that must carry a checksum (Object Lock)
is then refused by S3 rather than stored unredacted (B362).

## Configuration

```yaml
# /etc/cigua/broker/broker.yaml (rendered from Helm values broker.*)
maxTTL: 15m
ratePerMinute: 60
jwtSVID: {dir: /var/run/cigua/jwt}   # <audience>.jwt files from spiffe-helper
grants:
  - agents: ["spiffe://acme.dev/ns/support/*"]
    audiences: [api.github.com]
    tools: ["lookup_*"]
sources:
  - audience: api.github.com
    type: kubernetesSecret
    kubernetesSecret: {namespace: cigua, name: github-app-token, key: token}
  - audience: crm.internal
    type: tokenExchange
    tokenExchange:
      endpoint: https://keycloak.internal/realms/agents/protocol/openid-connect/token
      clientID: cigua-broker
      clientSecretFile: /var/run/secrets/keycloak/client-secret
      actorToken: true
  - audience: s3.eu-west-1.amazonaws.com
    type: awsWebIdentity
    aws: {roleARN: "arn:aws:iam::123456789012:role/cigua-agents", region: eu-west-1}
```

Secret values are never inline: they come from Kubernetes Secrets, mounted
files or JWT-SVIDs.

## API

`POST /v1/mint` on port 8443 (mTLS):

```json
{"agent": "spiffe://acme.dev/ns/support/sa/bot", "audience": "api.github.com",
 "tool": "lookup_issue", "task": "session-42", "ttl_seconds": 300,
 "subject_token": "<agent JWT-SVID, optional>"}
```

| Status | Meaning |
|---|---|
| 200 | `{"id", "audience", "header", "value", "fields", "expires_at"}`, `Cache-Control: no-store` |
| 400 | malformed request, agent not a SPIFFE id |
| 403 | caller not allowed, no grant, unknown audience |
| 429 | rate limit |
| 502 | the source failed |
| 503 | the issuance could not be audited |

Metrics on port 9090: `cigua_broker_mints_total{result,audience}`,
`cigua_broker_mint_seconds`. An audience the broker has no source for is
counted as `audience="unknown"`, so a caller cannot add series. Health:
`/healthz` on 9090 and 8443. With `networkPolicies.enabled` the chart admits
port 9090 only from `guard.networkPolicy.metricsFrom` (default the
`monitoring` namespace), the same value as the guard's metrics.

Log lines name the caller, agent, audience, tool and task. Each value is
capped with `domain.CapField`: at most 256 bytes, and control characters
become U+FFFD (B174).

## Deployment

```sh
helm upgrade --install cigua deploy/helm/cigua --reuse-values --set broker.enabled=true -f broker-values.yaml
```

- Its own Deployment and service account; no detectors run in its pods.
- The API token is mounted only when a `kubernetesSecret` source exists, and
  the Role allows `get` on those Secret names only.
- NetworkPolicy: ingress on 8443 from the guard only; egress to DNS and
  HTTPS (token endpoints, Kubernetes API).
- mTLS identity: by default an X.509-SVID from cert-manager
  `csi-driver-spiffe`; any volume providing the certificate, key and bundle
  works (`broker.tls.volume`).
- The default allowed caller is the guard's service account:
  `spiffe://<operator.trustDomain>/ns/<namespace>/sa/cigua-guard`.
- The guard's `-broker` must be an https URL. Its client is Go's default
  transport with the guard's certificate, as its sink's client (B372):
  `HTTPS_PROXY` and `NO_PROXY` apply, through a CONNECT tunnel, so mTLS
  stays end to end with the broker. If the guard's pods set a proxy, list
  the broker's service (for example `.svc`) in `NO_PROXY`. The client does
  not follow redirects: a mint request carries the agent's subject token, and
  a broker's 3xx answer is an error.

## Open items

| Item | Next step |
|---|---|
| The broker's grants come from its own configuration | Feed AgentPolicy `spec.grants` (17.5) through the `GrantCheck` hook |
| Audit is a JSON-lines stream per replica | Give the broker the hash-chained audit log (Phase 20): `app.AuditTrail` implements `ports.Auditor` |
| No in-cluster run with SPIRE and the broker | Add it to `hack/e2e/phase17-containment.sh` |

## Requests without a body

Envoy sends ext_proc no body message for a request without a body (a `GET`,
a streamable-HTTP stream open). Its request headers then carry
`end_of_stream`: "there is no message body associated with this request"
([ext_proc `HttpHeaders`, Envoy v3 API, read 2026-12-07](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/ext_proc/v3/external_processor.proto)).
So on a route with a credential audience the guard acts at request headers
(B167):

- every request has the agent's credential headers removed there, before
  any body arrives;
- a request without a body gets its credential minted and injected there,
  with the same checks as a body (query credentials refused, audience
  binding, a refused mint blocks with 403);
- a request with a body is minted when the body is inspected, as before,
  so the tool call is known.

The local guard reads every body, empty or not, before it forwards, so it
mints in one place. A SigV4 route signs a body-less request over the empty
body.

## Only for an authenticated agent

The minted credential is returned in the ext_proc header mutation, so it
goes to whoever sent the ext_proc request. The guard mints only for an
identity it read from the trusted gateway peer: ext_proc served with mTLS
and `-gateway-id`, or the loopback listener in local mode
([ADR-0042](adr/0042-authenticated-guard-edge.md),
[runtime-guard.md](runtime-guard.md#guard-edge-ext_proc)). A request on a
credential route without an identity is blocked before the broker is
called ("the request has no authenticated identity"). With the chart's
default plaintext ext_proc no request has an identity, so credential routes
need `guard.extprocTLS.enabled`. The route that selects the audience is
Envoy's route name (`xds.route_name`), not a header. The guard's
certificate serves both edges: the broker's mTLS client and the ext_proc
server (one set of `-svid-*` flags). Test: `TestNoCredentialWithoutIdentity`.

## Credentials in the query string

On a route with a credential audience the guard replaces the credential
headers the agent sent. A credential in the query string would still reach
the upstream beside the minted one, so such a request is refused (403 for
chat, a JSON-RPC error for MCP) before anything is minted. The parameters
refused are API keys (`key`, `api_key`, `apikey`, `api-key`, `x-api-key`,
`x-goog-api-key`, and Azure API Management's `subscription-key`), tokens
(`access_token`, Google's `oauth_token`, `token`, `id_token`,
`authorization`) and presigned-URL parts (`X-Amz-Signature`,
`X-Amz-Credential`, `X-Amz-Security-Token`, `X-Goog-Signature`,
`X-Goog-Credential`, `sig`, `signature`). Every credential header the guard
removes that an API also reads from the query is on the list under that
name: Gemini's discovery document lists `key`, `access_token` and
`oauth_token` (read 2026-12-08; B48). Names are compared without case
and after percent-decoding; a query string that cannot be decoded is
refused too. The reason names the parameter, never its value. Routes
without a credential audience are not affected. The guard refuses rather
than rewrite the URL: on a credential route the agent holds no credential,
so one in the query is a misconfiguration or an attempt to use another
key, and the refusal names the parameter to drop.
