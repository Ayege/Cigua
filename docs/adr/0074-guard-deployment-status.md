# ADR-0074: The guard reports how it is deployed on `GET /v1/status`

- Status: Accepted
- Date: 2026-12-18

## Context

The settings that decide whether the guard's identity, policy and flow state
can be trusted are flags and chart values: ext_proc mTLS and the gateway id
(ADR-0042), signed policy bundles (ADR-0045), plugin mTLS (ADR-0046), the
state and flow store backends (ADR-0027, ADR-0041), the default profile and
the reasoning and A2A bindings (ADR-0048, ADR-0049). No reader outside the
process could see what a running guard uses, so `cigua coverage` assumed the
profile named `default` and reasoning binding on (B309, B247), and the
console cannot show a deployment trust card (B306). The open decision O1 of
2026-12-07 weighed three sources: (a) the guard reports its settings on the
Scan API, (b) the console reads the Deployment's args, (c) the chart writes
a ConfigMap. Only (a) reports what runs.

Meanwhile `GET /readyz` answered without a key with each policy directory's
path and file count, the signer, digest and signing time, `allow_unsigned`,
the last refused reload with its error text, and the coverage gaps (B625).
Anyone who reaches the Scan API port, an agent's pod included, learned
whether unsigned policy is accepted and where the files are.

## Decision

1. **`GET /v1/status`, read only, on the guard's Scan API.** It is served
   whenever the process runs an engine (the guard), whether or not a store
   is attached: the check is registered with the engine's routes, not with
   the store's search routes. The worker, which has no engine, does not
   serve it.
2. **Query and approver keys only.** An application key acts as an agent,
   and the agent is the adversary (T151): it is answered 403. No key, a
   wrong key, and a key with anything added inside the header value (a
   doubled space, another case of `Bearer`, a second key after a comma)
   are answered 401. The key check is the Scan API's own
   (`API.authenticated`), as on every `/v1` route: HTTP drops whitespace
   around a header value, so a trailing space does not change the key, and
   a bare token without `Bearer ` is read as the token. With two
   `Authorization` headers the first counts. A guard with no keys configured
   (keyless loopback, or `-allow-unauthenticated-scan-api`) answers 401 as
   well: the route never answers an unauthenticated caller, so set
   `CIGUA_QUERY_KEYS` to read it. `HEAD` takes the same check; other
   methods are 405.
3. **Only booleans, enumerations, identifiers, versions and times.** No
   path, file name, header name, URL, Scan API key name or session key id.
   The fields:

   | Field | Value | Held by |
   |---|---|---|
   | `version` | the build version | `cmd/cigua-guard` (`version`) |
   | `extproc.mtls` | ext_proc is served over mTLS | `extprocListener` (`PeerTrust.GatewayIDs`) |
   | `extproc.gateway_id_set` | `-gateway-id` is set | the same; today equal to `mtls`, as mTLS is served only with a gateway id |
   | `extproc.trust_gateway_headers` | `-trust-gateway-headers` | `cmd/cigua-guard` |
   | `identity.identity_header_set` | `-identity-header` is set (not its name) | `cmd/cigua-guard` |
   | `identity.session_header_set` | `-session-header` is set (not its name) | `cmd/cigua-guard` |
   | `identity.session_keys_loaded` | at least one session key was loaded from `-session-keys` | `wiring.BuildGuard` |
   | `policy.allow_unsigned` | `-allow-unsigned-policy` | `wiring.PolicyStatus` |
   | `policy.bundles[]` | per `-policy-dir`, in flag order: `signed`, and when signed `signer` (`key <fingerprint>` of the public key, ADR-0045), `digest`, `signed_at` | `wiring.PolicyStatus` |
   | `policy.last_rejected` | the last refused reload: `reason` (`read`, `unsigned`, `signature`, `contents`, `rollback`, `state`, `compile`) and `at`, without the error text | `wiring.PolicyStatus` |
   | `plugins.tls` | no Detector or Extractor plugin is reached in plaintext beyond loopback or a Unix socket (`plaintext: true`) | the plugins file, read once by `BuildGuard` |
   | `plugins.identities_pinned` | every Detector and Extractor plugin is reached over mTLS with a pinned identity (a loopback plugin in plaintext makes it false) | the same |
   | `state` | `memory` or `kubernetes` | `-state` (`GuardOptions.Shared`) |
   | `flow_store` | `memory` or `jetstream` | `-flow-store` (`GuardOptions.FlowStores`) |
   | `default_profile` | the name of the profile routes that name none run | the configuration snapshot in force |
   | `reasoning_bind`, `a2a_bind` | `-reasoning-bind`, `-a2a-bind` | `GuardOptions` |
   | `require_agent_policy` | `-require-agent-policy` | `GuardOptions` |
   | `response_inspection` | not `-no-response-inspection` | `cmd/cigua-guard` |
   | `broker_enabled` | `-broker` is set (not its URL) | `cmd/cigua-guard` |
   | `approval_decided_by` | `true`: `POST /v1/approvals/{id}/{decision}` records `decided_by`. A client reads it before it relies on the field, since a guard without it ignores the field | the Scan API |

   Dropped from the list researched for O1: `scan_api_authenticated`. The
   route answers only an authenticated caller (decision 2), so the field
   would be `true` in every answer and say nothing. The replica count is
   not the guard's to know; the console reads it from Prometheus.
   `plugins.tls` and `plugins.identities_pinned` are true when the plugins
   file has no Detector or Extractor plugin; the plugins themselves are
   reported by the plugin status ConfigMap (B575).
4. **`/readyz` says ready or not, with a reason code.** It answers 200
   `{"status":"ready"}`, or 503 `{"status":"not_ready","reason":"draining"}`
   from SIGTERM (B554). The reasons are a fixed list (today only
   `draining`); no path, file name or error text. A refused policy reload
   keeps it ready, as ADR-0045 decided: the bundles in effect did not
   change. The policy facts moved to `/v1/status`; CG-POS-027 is read
   there (a bundle with `signed: false`), in `cigua_policy_bundles_unsigned`
   and as a posture finding. The guard's `/metrics` (port 9090) needs no
   key either; the chart's NetworkPolicy admits only the scraper to it
   (`guard.networkPolicy.metricsFrom`, default the `monitoring` namespace;
   `metricsFromAnySource: true` admits any peer): it still shows whether a directory runs unsigned
   (`cigua_policy_bundles_unsigned`) and refused reloads by reason
   (`cigua_policy_bundle_rejected_total{reason}`), without paths.

## Consequences

- `cigua coverage --scan-api URL` reads `default_profile` and
  `reasoning_bind` from the guard (B309, B247); the console reads the same
  answer for its deployment trust card on Settings (B306). The report
  trusts the guard it is pointed at, which https authenticates: a server
  that answers in its place can pick which profile of `--config` is rated,
  though never one `--config` does not hold, and `reasoning_bind: true`
  only gives the rating the report assumes without the flag.
- A reader that parsed `/readyz` for `policy` or `coverage_gaps` must call
  `/v1/status` with a query key. No shipped reader did: the chart probes the
  guard over gRPC and its liveness on `/healthz`.
- A query key now also tells its holder how the guard is deployed (threat
  T277): whether unsigned policy runs, whether ext_proc trusts a gateway,
  which stores hold state. That is less than what a query key already reads
  (every finding and decision), and nothing in it names where a file is or
  how to reach a backend.
- Every new field must keep to decision 3; the OpenAPI schema closes the
  object (`additionalProperties: false`) and a test checks that no answer
  holds a path, file name or header name the guard was given.

## Alternatives considered

- **(b) The console reads the Deployment's args.** Cluster mode only, needs
  `get deployments` RBAC, and breaks when a flag is renamed.
- **(c) The chart writes a ConfigMap.** Shows what the chart asked for, not
  what runs, and drifts when someone edits the Deployment.
- **Keep the details on `/readyz` behind a key.** The kubelet and load
  balancers call `/readyz` without a key; one route for both would either
  stay open or break the probes.
- **Admit application keys.** An agent would learn whether its guard
  accepts unsigned policy or trusts plaintext ext_proc, which is what it
  needs to choose a bypass.
