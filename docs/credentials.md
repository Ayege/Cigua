# Credential broker (Phase 17)

A hijacked agent can only misuse what it holds. With the credential broker,
an agent holds **no reusable secret**: it presents only its SPIFFE identity,
and the guard asks the broker for a short-lived, audience-bound credential
for each upstream call and injects it into the request (SEC-06).

```
agent ──(SVID only)──► guard ──mTLS──► thureon-broker ──► source (STS, Secret, cloud)
                         │                 │ grant check, TTL cap, cache,
                         │                 │ rate limit, audit every issuance
                         ◄── credential ───┘
                         └─► upstream call with the injected Authorization header
```

> **Status (2026-12-02):** 17.1–17.3 are built: the `CredentialBroker` port,
> the `MintCredential` use case, five sources, the `thureon-broker` service and
> its Helm chart (off by default). The guard does not call the broker yet:
> wiring ext_proc header injection, AgentPolicy grants (17.5) and the MCP
> authorization point (17.4) come next.

## Rules the broker enforces

| Rule | Where | Detail |
|---|---|---|
| Lifetime at most 15 minutes | `core/app.MintCredential` | Requested TTLs are capped at `maxTTL` (never above 15 min). A source that reports a longer expiry, or none (static Secrets), is treated as expiring at the cap |
| Audience-bound | use case, `credentials.Client` | Each audience has exactly one source. A credential the source binds to another audience is refused |
| Grants | `GrantCheck` | No grant check, or no matching grant, denies (SEC-01). Until AgentPolicy grants (17.5) are wired, grants come from the broker configuration |
| Cache | use case | One credential per (agent, audience, tool, task), replaced a minute (or a fifth of its life) before expiry |
| Rate limit | use case | `ratePerMinute` fresh mints per agent (cache hits are not counted) → HTTP 429 |
| Audit | `ports.MintAuditor` | Every issuance (also from the cache) and every denial is recorded before the credential is returned. If the record cannot be written, the request is refused (HTTP 503). Records never contain credential values |
| Only the guard asks | `thureon-broker` | mTLS with X.509-SVIDs; the caller's SPIFFE id must match `--allowed-callers`. Agents are refused at the TLS handshake and again in the handler |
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

AWS credentials cannot be injected as a header: the upstream request must be
SigV4-signed. Until the guard signs requests, use AWS sources only for
callers that sign themselves (open item).

## Configuration

```yaml
# /etc/thureon/broker/broker.yaml (rendered from Helm values broker.*)
maxTTL: 15m
ratePerMinute: 60
jwtSVID: {dir: /var/run/thureon/jwt}   # <audience>.jwt files from spiffe-helper
grants:
  - agents: ["spiffe://acme.dev/ns/support/*"]
    audiences: [api.github.com]
    tools: ["lookup_*"]
sources:
  - audience: api.github.com
    type: kubernetesSecret
    kubernetesSecret: {namespace: thureon, name: github-app-token, key: token}
  - audience: crm.internal
    type: tokenExchange
    tokenExchange:
      endpoint: https://keycloak.internal/realms/agents/protocol/openid-connect/token
      clientID: thureon-broker
      clientSecretFile: /var/run/secrets/keycloak/client-secret
      actorToken: true
  - audience: s3.eu-west-1.amazonaws.com
    type: awsWebIdentity
    aws: {roleARN: "arn:aws:iam::123456789012:role/thureon-agents", region: eu-west-1}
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

Metrics on port 9090: `thureon_broker_mints_total{result,audience}`,
`thureon_broker_mint_seconds`. Health: `/healthz` on 9090 and 8443.

## Deployment

```sh
helm upgrade --install thureon deploy/helm/thureon --set broker.enabled=true -f broker-values.yaml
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
  `spiffe://<operator.trustDomain>/ns/<namespace>/sa/thureon-guard`.

## Open items

| Item | Next step |
|---|---|
| The guard does not call the broker yet | ext_proc: call `credentials.Client.Mint` per upstream call and set the header (17.1 wiring) |
| Grants come from broker configuration | AgentPolicy `spec.grants` (17.5) through the `GrantCheck` hook |
| AWS credentials need request signing | SigV4 signer at the egress point, or keep AWS for self-signing callers |
| Audit is a JSON-lines stream per replica | Implement `MintAuditor` with the hash-chained audit log (Phase 20) |
| MCP OAuth 2.1 enforcement point | 17.4 |
