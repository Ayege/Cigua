# Operating Cigua in production

This guide covers sizing, high availability, SLOs, runbooks, key rotation,
backups and air-gapped installs. Open production gaps are tracked in the
[backlog](backlog.md).

## High availability

| Component | Default | Notes |
|---|---|---|
| `cigua-guard` | 1 replica by default, so a restart is an outage. With more: `guard.state: kubernetes`, a shared flow store ([below](#flow-state-across-replicas-nats-jetstream)), PodDisruptionBudget `maxUnavailable: 1`, topology spread across nodes | Approvals, runtime grants, grant counters and runtime quarantines are shared by every replica ([ADR-0027](adr/0027-shared-guard-state.md)). The chart refuses `state: memory` with more than one replica. Flow state and plans are shared only with the jetstream flow store, so the chart also refuses more than one replica, or autoscaling, on the memory store unless `guard.flowRouting` accepts per-replica state. The jetstream store costs about 2 ms a request and, at 16 clients, 26% (one NATS copy) to 38% (three) of the memory store's throughput ([load baseline](#load-baseline)). Optional CPU autoscaling: `guard.autoscaling.enabled=true` (needs metrics-server). NetworkPolicy: ext_proc (9002) in only from `guard.networkPolicy.extprocFrom`, default the `envoy-gateway-system` namespace, and the chart fails when it is empty; the Scan API (8080) is open to the cluster unless `guard.networkPolicy.scanAPIFrom` narrows it (the console is always admitted); metrics (9090) in only from `guard.networkPolicy.metricsFrom`, default the `monitoring` namespace, and the chart fails when it is empty (`metricsFromAnySource: true` admits any pod; the broker's metrics port follows the same value) ([ADR-0042](adr/0042-authenticated-guard-edge.md) amendment). The guards publish which detector plugins answered them (version, ids, directions, when) in the ConfigMap `cigua-plugin-status`, which the operator's policy review reads to rate plugins it cannot call itself; an entry older than 15 minutes reads as `configured`, and `state: memory` publishes nothing (B575, [ADR-0018](adr/0018-coverage-honesty.md) amendment). Egress: DNS, the API server (`state: kubernetes`), the plugin pods, the store and broker when enabled, and `guard.networkPolicy.egressTo` (default `knative-eventing`) ([ADR-0046](adr/0046-plugin-output-is-untrusted.md)). ext_proc is plaintext and trusts no peer until `guard.extprocTLS` is on (mTLS with the gateway's SPIFFE id, [ADR-0042](adr/0042-authenticated-guard-edge.md), [install](install.md#guard-edge-mtls)): until then no request has an identity, so tool calls under an AgentPolicy are blocked |
| Detectors (`cigua-coraza`, ML plugins) | PodDisruptionBudget, no egress (NetworkPolicy), ingress from the guard and the Bench job; mTLS with their own X.509-SVID (`plugins.tls`) | A detector that is down triggers the route's failure mode: tool calls fail closed, chat follows the profile |
| `cigua-worker` | 1 replica; NetworkPolicy: CloudEvents in on 8080 from the namespace and `worker.allowFrom` (Knative broker); egress to DNS, HTTPS, the namespace and `worker.egressTo` | Processes scan events and syncs the registry name lists (CG-CODE-004). It never needs the guard, the store or the console |
| `cigua-store` alerts | Rules in `store.alerts` (ConfigMap), channel secrets in `store.alerts.secret`; with rules set, egress to DNS, HTTPS and `store.alerts.egressTo` | Evaluated every `store.alerts.interval`, four rules at a time. A channel that fails is retried with backoff (30 s doubling to 15 min, or longer if it asks, 6 attempts in all), and each failed attempt is an `alert_delivery_failed` event. Firings, cooldowns and attempt counts are read back from the decision log at start, so a restart neither repeats an alert nor resets the retry limit; a crash during a request may repeat that one request. A rule whose cooldown (or the 90-minute retry window) is longer than `store.retention` stops the store at start (ADR-0030) |
| `cigua-operator` | 1 replica with leader election | Renders guard config from CRDs. The guard keeps the last good config if a render fails. Kyverno and Argo Workflows are optional: without them the operator runs, ScanPolicies report `KyvernoNotInstalled` (and `KyvernoNotReady` until Kyverno reports the generated policy ready) and campaigns `ArgoNotInstalled` ([below](#a-scanpolicy-reports-kyvernonotinstalled)) |
| `cigua-console` | Off by default; 1 replica, read-only RBAC | Must sit behind the gateway's OIDC ([console](console.md)) |
| Envoy `ext_proc` | `failure_mode_allow: false` | If every guard is down, Envoy refuses traffic (fail closed) |

### Session affinity behind Envoy ext_proc

Flow state and plans are per guard replica (ADR-0040), so a session must reach
one replica, and **Envoy cannot do that by hashing**. Measured 2026-12-07 with
`hack/e2e/affinity.sh` (Envoy 1.40.2, standalone, two guards, 200 requests over
10 sessions, 20 each, replica read from Envoy's per-endpoint `rq_total`):

| Envoy configuration | Sessions that reached both replicas | Replica split |
|---|---|---|
| round robin (control) | 10 of 10 | 100 / 100 |
| `ring_hash`, route `hash_policy` on `x-cigua-session` | 10 of 10 | 93 / 107 |
| `maglev`, same `hash_policy` | 10 of 10 | 101 / 99 |
| `ring_hash` plus `grpc_initial_metadata` on the ext_proc service (per-route override) | 10 of 10 | 101 / 99 |
| one route per session, each with an `ExtProcPerRoute` `grpc_service` naming one guard's cluster | 0 of 10 | 100 / 100 |

The route's `hash_policy` is evaluated for the upstream request, not for the
side call: the ext_proc gRPC stream is opened with no hash, so ring_hash and
maglev choose at random (the same as Envoy Gateway issue #10822 for ext_authz).
`grpc_initial_metadata` is static text and gives the hash nothing to read.
The only affine setup is the last row: pinning is static, one route and one
guard cluster per session or per agent, so it fits a few known agents, not
dynamic sessions. A hash on the agent identity fails the same way, because the
cause is the missing hash input, not the header. So the shared store of
ADR-0041 is required for more than one replica, not an optimisation. Use
`guard.flowStore.backend: jetstream` (next section), run one guard replica
for agents with flow control, or accept the split
(`guard.flowRouting: accept-split`; the chart refuses two guards on the memory
store without it, or without `session-affine` for routes you pin yourself).
The shipped
`deploy/envoy/envoy-extproc.yaml` has a commented per-route option. Re-run the
script when you upgrade Envoy (B300).

### Flow state across replicas (NATS JetStream)

With `guard.flowStore.backend: jetstream`, every guard replica keeps flow
state, plans, A2A bindings, encrypted reasoning items, session features
and the rate limit of response playbooks in seven NATS JetStream key-value buckets ([ADR-0041](adr/0041-shared-flow-state.md)):

1. Run NATS server 2.14 or later with JetStream on three servers (file
   storage). Give the guard a NATS user with JetStream API access to the
   streams `KV_cigua-flow`, `KV_cigua-flow-plans`, `KV_cigua-flow-a2a`
   (since 2026-12-10, B227; not created with `-a2a-bind=false`),
   `KV_cigua-flow-reasoning` (since 2026-12-11, B227; not created with
   `-reasoning-bind=false`), `KV_cigua-flow-sessions` (since 2026-12-10,
   B24) and `KV_cigua-flow-playbooks` (since 2026-12-17, B500; the rate limit
   of response playbooks, always created, so grant the NATS user this stream
   before you upgrade) and `KV_cigua-flow-policy` (since 2026-12-17, B480; the
   policy rollback marks, no TTL, always created: grant it too). The guard creates them with three replicas, allow_direct off and a
   TTL just past the label TTL (30 min), the plan TTL (8 h by default,
   `guard.plans.ttl`), the A2A binding TTL (24 h, `-a2a-binding-ttl`) and
   the reasoning item TTL (24 h, `-reasoning-ttl`); session records carry
   their own TTL (per-message TTLs, a profile's `session.ttlSeconds`). It
   refuses an older server.
2. Create the HMAC key Secret: `kubectl create secret generic
   cigua-flow-keys --from-literal=current="$(openssl rand -base64 32)"`.
   If NATS needs credentials, put `nats.creds` (and `ca.crt` for a private
   CA with `tls://`) in another Secret.
3. Set `guard.flowStore.backend=jetstream`, `guard.flowStore.url`,
   `guard.flowStore.hmacKeySecret` and `guard.flowStore.credentialsSecret`.
   The NetworkPolicy opens TCP 4222 (`guard.flowStore.egressTo` narrows it).
   Every replica must use the same `-flow-max-sessions`, `-plan-max`,
   `-plan-ttl`, `-a2a-max-bindings`, `-a2a-binding-ttl`,
   `-reasoning-max-items`, `-reasoning-max-per-agent` and `-reasoning-ttl`
   (the chart passes the same
   values to every replica: `guard.reasoning.maxItems`, `maxPerAgent` and
   `ttl`, B559).
4. Keep the guards' and NATS servers' clocks in sync (NTP). The buckets
   allow ttl/40 of skew (45 s for flow state).

Failure modes are all fail closed. If NATS is down or slow (over 1 s per
operation), untrusted content of an agent session is blocked and sensitive
calls are held (`cigua_flow_store_errors_total{op}`); an A2A exchange is
blocked, and a request that carries encrypted reasoning items gets the
profile's `CG-AG-009` action. A record that NATS
lost while it should be live fails closed on every replica that wrote or read
it, until the state would have expired (amendment 3). So does a record that
was not written with the deployment's key. Session features are the
exception: session assessment fails open (ADR-0036), so a NATS error leaves
the turn to the single-turn checks, and a lost or forged session record is
reported once and replaced (`cigua_session_store_errors_total`; the chart's
`CiguaSessionStoreErrors` alerts on it). One agent identity keeps at most
`-session-max-per-agent` live session keys (default 10000; chart
`guard.sessions.maxPerAgent`), and apart from them as many first-seen keys;
past it the turns of its new sessions get `CG-MT-004`: blocked with the
profile's default action, or flagged for callers without an identity, who
share one bound, unless a profile rule for `CG-MT-004` says otherwise
(ADR-0036 amendment 2026-12-17). A full
sessions bucket drops its least recently written records instead of
refusing writes (ADR-0041 amendment 7, B505).

A NATS server that goes away without closing its connections (a pod deleted
by force, a node that dies) is noticed by the guard's pings within about 6 s,
and the guard connects to another; until then its operations fail closed. At
start, a guard asks a cluster that has only just formed for its buckets for
up to 60 s, and the chart's startup probe gives it 90 s.
Run the three servers on three nodes. On a one-node kind cluster a server
deleted by force came back with a corrupt stream and never became Ready,
while no call of an accepted session was allowed
([known gaps](known-gaps.md#a-nats-server-force-deleted-on-a-single-node-may-not-come-back)).
`hack/e2e/flow-nats.sh` runs two guards behind Envoy Gateway against three
NATS servers and checks all of this (ADR-0041 amendment 10).


guard replica. For a fleet-wide ceiling, also set Envoy Gateway global rate
limiting on the route (a `BackendTrafficPolicy` with `rateLimit.global`). Or
divide the budget by the replica count.

### Rollouts and shutdown

On SIGTERM (a rollout, a node drain, a scale-down) the guard drains like the
cloud-guardrails plugin (B99, B352; `sdk/go/pluginserve`, shared with every Go
plugin and, as a delay and a grace without a health status, the Python SDK, B555):

1. It reports `NOT_SERVING` on the gRPC health service, and the Scan API's
   `/readyz` answers 503 `not_ready` with reason `draining` for a load
   balancer that probes it
   rather than following the pod's endpoints (B554).
2. It keeps answering ext_proc, the Scan API and metrics for `-drain-delay`
   (`guard.drain.delaySeconds`, default 5s), while Kubernetes removes the
   pod's endpoint and Envoy and the Service stop sending it new calls. A call
   that reaches the pod in that window is answered: refused, it would fail
   closed (`failure_mode_allow: false`) and the agent would see an error.
3. It refuses new calls, ends open health `Watch` streams and lets the calls
   in flight finish for up to `-grace` (`guard.drain.graceSeconds`, default
   10s). Then it cuts them, and Envoy fails each cut request closed. An
   ext_proc stream lasts as long as its request, so a streamed reply that
   runs longer than the grace is cut: raise `graceSeconds` if your replies
   stream for longer.
4. It records queued playbook actions and quarantine releases (up to 10
   seconds each, B84), flushes its publishers and closes the stores.

Before, the guard refused new calls at the first signal and waited for the
calls in flight without a limit, so a long stream held the shutdown until
the kubelet killed the process, and the queued quarantine releases and
findings of step 4 were lost. The chart sets the pod's
`terminationGracePeriodSeconds` to the delay plus the grace plus 25 seconds
(40 with the defaults); set it yourself to at least that much when you run
the guard another way. A second signal ends the process at once.
`-drain-delay 0` refuses new calls at once.

## SLOs and alerts

| SLO | Target | Signal |
|---|---|---|
| Guard availability | 99.9% of requests get a verdict | `cigua_verdicts_total` rate vs. Envoy `ext_proc` errors |
| Added latency (guard + detectors), chat | p95 ≤ 150 ms on CPU with Coraza only; per-detector p95 ≤ 50 ms with GPU/KServe ML | `cigua_inspection_seconds` histogram |
| Detector health | < 0.1% failed or timed-out calls per detector | `cigua_detector_failures_total` |
| Kill switch | An agent is blocked at every replica within 5 s | `hack/e2e/state-shared.sh` |
| Coverage | No critical id `not-covered` on any route | `cigua coverage`, `CG-POS-020/021` PolicyReports (the operator rates each SecurityProfile in the policy namespaces at every inventory run, B308) |

The shipped `PrometheusRule` (`prometheusRule.enabled`) alerts on
block-rate spikes (`CiguaBlockedRateHigh`), detector failures
(`CiguaDetectorFailures`), goal-hijack detections
(`CiguaGoalHijackDetected`), posture findings the operator could not
publish for 15 minutes (`CiguaPostureFindingsUnpublished`, B450), a policy
review that has failed for 15 minutes (`CiguaPolicyReviewFailing`, B510) and
score drift (`CiguaDetectionScoreDrift`, B280). For score drift it records the
mean score detectors report per detection id and route over an hour
(`detection_id_route:cigua_detection_score:mean1h`) and alerts when that
mean moves more than `prometheusRule.scoreDrift.maxShift` (0.1) from its
7-day average, for 30 minutes, with at least `minScores` (50) scores in
the hour. A new model or plugin version, a dependency upgrade or a change
in the traffic moves recall and false positives before the verdict counts
show it. Detectors report only above a floor (ml-detectors: 0.5), so scores that fall below it lower the report rate and not the mean: a second rule records the reports per verdict of each id on a route (`detection_id_route:cigua_detection_score:reports_per_verdict1h`) and alerts (`CiguaDetectionReportRateDrift`, B496) when that moves more than `maxRateShift` (50%, relative) from its 7-day average, with at least `minVerdicts` (200) verdicts on the route in the hour; a detector that stops reporting reads as -100%. When it fires, see [A detector's scores drift](#a-detectors-scores-drift).
Measure your own baseline with the load generator:

```sh
go run ./hack/load -url http://<guard-or-envoy>/v1/chat/completions -c 32 -d 60s -size 2000
go run ./hack/load -url http://<guard>:8080/v1/scan -scan -token "$CIGUA_API_KEY" -c 16 -d 60s
```

Credential brokers are not covered by the shipped rules. If routes inject
credentials, add an alert on the broker's refusals for rate limiting, which
the guard shows an agent only as a blocked call (B626):

```yaml
- alert: CiguaBrokerMintRateLimited
  expr: sum by (audience) (increase(cigua_broker_mints_total{result="rate_limited"}[10m])) > 0
  for: 10m
  labels: {severity: warning}
  annotations:
    summary: The credential broker refuses to mint for {{ $labels.audience }}
```

A steady count means an agent needs more than its allowance of fresh
credentials a minute (`ratePerMinute`; per broker replica, see
[credentials](credentials.md#rules-the-broker-enforces)), for example many
sessions at once, or a loop that sends a new session id for each request.
Requests with no session id share one credential and do not count.

### Load baseline

Measured on 2026-12-02 with `hack/load`, on one laptop (Apple M2 Pro, 10
cores). The guard is `cigua guard --local` with `examples/guard/config`, in
front of the mock LLM; the detectors run on the same machine. These numbers
are a baseline, not a capacity guarantee. Re-run on your own nodes.

| Setup | Message | Clients | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| Mock LLM directly (no guard), reference | 200 B | 16 | 63,267 req/s | 0.2 ms | 0.6 ms | 0.9 ms |
| Guard + Coraza/CRS | 200 B | 16 | 1,657 req/s | 8.5 ms | 17.0 ms | 25.2 ms |
| Guard + Coraza/CRS | 16 KB | 16 | 39.5 req/s | 384 ms | 569 ms | 644 ms |
| Guard + Coraza/CRS + ML detectors (CPU) | 200 B | 4 | 9.1 req/s | 440 ms | 595 ms | 724 ms |

What this means:
- **Small chat messages:** with Coraza alone, the guard adds about 17 ms at
  p95 at 1,600+ req/s on one process. That is well within the SLO.
- **Large bodies are expensive with Coraza** (16 KB: about 0.5 s at p95 with
  16 concurrent clients). Set per-direction size limits, scale Coraza
  horizontally, and keep large-document traffic on routes with lighter
  profiles.
- **ML detectors on CPU are the bottleneck** (about 9 req/s). Serve them on
  GPU or with quantized models through KServe (ADR-0013) for production
  throughput. Per-detector p95 ≤ 50 ms needs GPU.
- In the ML run, 99 of 183 responses were blocks. That was the example
  profile's finance-topic guardrail matching the filler text, not
  infrastructure errors. The generator now uses neutral text.

**Shared flow store on separate nodes (ADR-0041 amendment 9).** Measured
on 2026-12-29 with `hack/e2e/flow-load.sh` on EKS 1.37: three m7i-flex.large
nodes (2 vCPU, 8 GB), one per Availability Zone of us-east-2. The guard has
one node, the NATS server that leads the flow bucket a second, the load
generator the third. One guard replica with built-in detectors only, Scan
API, 30 s per row after a 5 s warm-up, NATS 2.15.4 from its chart with file
storage in an emptyDir; with three copies the other two servers are on the
guard's and the generator's nodes. Every inspection records its values once.
"500 agents" spreads the requests over 500 flow-state keys; "one agent" has
every request record into the same key, the worst case, which an agent
without session ids reaches.

| Flow store | Clients | 500 agents: req/s, p50, p99 | One agent: req/s, p50, p99 |
|---|---|---|---|
| memory | 1 | 677, 1.41 ms, 2.24 ms | 675, 1.40 ms, 2.27 ms |
| jetstream, 1 copy | 1 | 286, 3.44 ms, 4.41 ms | 285, 3.46 ms, 4.58 ms |
| jetstream, 3 copies | 1 | 267, 3.64 ms, 4.79 ms | 269, 3.62 ms, 4.85 ms |
| memory | 16 | 4,796, 2.41 ms, 15.7 ms | 4,800, 2.40 ms, 15.6 ms |
| jetstream, 1 copy | 16 | 3,526, 3.83 ms, 10.5 ms | 3,264, 4.57 ms, 10.0 ms |
| jetstream, 3 copies | 16 | 2,980, 4.65 ms, 11.9 ms | 3,115, 4.42 ms, 10.7 ms |
| memory | 64 | 4,687, 5.28 ms, 185 ms | 4,728, 5.08 ms, 207 ms |
| jetstream, 1 copy | 64 | 3,896, 14.6 ms, 34.0 ms | 4,690, 11.7 ms, 28.3 ms |
| jetstream, 3 copies | 64 | 3,452, 16.7 ms, 37.5 ms | 4,331, 12.8 ms, 30.0 ms |

What this means:
- **The store adds about 2 ms per request** between zones (one leader read
  and one compare-and-swap write). A single client therefore gets 40% of the
  memory store's throughput; concurrent clients hide most of it.
- **At 16 clients the shared store costs a quarter to two fifths of the
  throughput** (500 agents: 26% with one copy, 38% with three), and 17 to
  26% at 64 clients. The guard's node was CPU bound in every row from 16
  clients up, so give guards more CPU or more replicas before NATS. The
  memory store's longer tail at 64 clients was not looked into.
- A key is written by one request of a replica at a time, and the records
  that wait on it go in one write. Before that, 16 clients of one agent got
  660 inspections/s with three copies, and 10% of their records failed (44%
  at 64 clients), each of them failing closed.
- The few failures left in the measured rows were the requests the generator
  cancelled when a row ended: `cigua_flow_store_errors_total` did not move
  during a run.

The default stays memory: the chart ships no NATS. An earlier table here
(2026-12-07, one laptop) put the cost at 62 to 81%. Its generator named the
agent in an attribute the guard does not read, so it measured one key, and
the failed records it caused answered HTTP 200 and were not seen. Watch
`cigua_flow_store_errors_total` when you measure your own.

**A2A binding renewals.** When an owner uses one of its A2A contexts or
tasks again, the guard renews the binding. Measured on the same cluster the
same day with `TestStoreLatency` of the JetStream adapter, run from a pod on
the guard's node, connected to the NATS server of that node, the flow and
binding streams led from another zone; 1,000 renewals one after another,
p50 and p99. "First" is the first renewal of a binding, "later" the ones
that follow within one renewal slack (ttl/40, 36 minutes by default).

| Bindings the owner holds | 3 copies, before | 3 copies, first | 3 copies, later | 1 copy, before | 1 copy, later |
|---|---|---|---|---|---|
| 1 | 6.4, 8.2 ms | 6.5 ms | 2.1, 2.9 ms | 4.9, 6.4 ms | 1.6, 2.4 ms |
| 100 | 6.5, 7.9 ms | 6.5, 9.8 ms | 2.1, 3.1 ms | 5.0, 6.4 ms | 1.5, 2.5 ms |
| 1,000 | 7.2, 10.1 ms | 7.2, 10.5 ms | 2.2, 3.3 ms | 5.4, 7.1 ms | 1.6, 2.4 ms |
| 10,000 | 12.2, 19.0 ms | 12.0, 21.4 ms | 2.2, 2.9 ms | 9.5, 12.6 ms | 1.6, 2.5 ms |

A renewal used to write the binding and both counted indexes, and the
owner's index is 160 KB at 10,000 bindings. A later renewal now writes the
binding only and costs what one flow record does (2.1 ms with three copies).
Where the client connects matters as much as the store: through the NATS
Service, a request can take two hops between zones, and the same operations
took about 1.6 times as long.

### Large documents

A body over 64 KiB is sent to each detector in 64 KiB windows, and each
detector gets one `detectorTimeoutMs` per window, up to ten
([runtime-guard.md](runtime-guard.md#large-content)). A window that misses
the deadline blocks the body whatever the failure mode (T129), so a plugin
short of CPU blocks large documents rather than letting them through.

Measured on 2026-12-10 on the same laptop with `cigua bench guard`, the
bench profile (`detectorTimeoutMs: 3000`), Coraza/CRS and the toy
detector. `ok-512k-document` is 11 windows:

| Setup | Result |
|---|---|
| The document alone, guard and each plugin on one thread (`GOMAXPROCS=1`) | allowed in 3.3 to 4.2 s, so 0.3 to 0.4 s a window |
| Whole suite, four exchanges at a time, 8 busy loops on the 10 cores | allowed in 3 of 3 runs, before and after B233 |
| As above with 12 busy loops and Coraza on one thread | one deadline per four windows (9 s): blocked in 3 of 3 runs; one per window (30 s): blocked in 1 of 3 |

On 2026-12-30 the whole `make bench-gate` script ran 10 times on an idle
2-vCPU cloud machine (m7i-flex.large, 8 GB) with the guard suite four
exchanges at a time, as the script now runs it: every gate passed each time,
and `ok-512k-document` was allowed in 8.6 to 9.2 s of the 30 s it gets.

Measured again on 2026-12-29 on a one-node kind cluster on an Intel i5-6500TE
(4 CPUs, 7.6 GB, Ubuntu 24.04), with the chart's defaults of that day:
plugin mTLS, two guard and two Coraza replicas, no CPU limit, and the 100m CPU and 128Mi
requests of each. `hack/e2e/window-times.sh` runs `cigua bench guard` in a Job
of the chart's Bench CronJob against the chart's Coraza, 20 documents a row,
on an otherwise idle machine. A document's time includes the guard's work, and
up to four of its windows are with a detector at once:

| Documents | Profile | p50 | p95 |
|---|---|---|---|
| One window (63 KB), one at a time | guard suite, 3,000 ms a window | 0.58 s | 0.59 s |
| Eleven windows (513 KB), one at a time | guard suite | 2.05 s | 2.09 s |
| Eleven windows, four at a time | guard suite | 6.6 s | 6.7 s |
| Eleven windows, one at a time | the chart's default, 1,000 ms a window | 2.05 s | 2.08 s |
| Eleven windows, four at a time | the chart's default | 6.6 s | 6.8 s |

All 100 documents passed. A second run the same day, with `coraza-crs` 0.9.0
and that day's guard, gave the same times within 0.1 s (one window 0.59 s p50,
0.62 s p95; eleven windows 2.05 and 2.08 s; four at a time 6.5 and 6.7 s), and
all 100 passed again. One window takes about half as long again as on the
laptop above, and with the chart's profile four large documents at once used
6.8 of the 10 seconds a body of ten windows or more gets. A node that also
runs other load, and more than four documents at once, were not measured.

**On cloud nodes** the same script, the same day, on EKS 1.37 with three
m7i-flex.large nodes (2 vCPU, 8 GB each), two guards, the chart's other
defaults and the Job,
the guards and Coraza spread over them:

| Documents | Profile | p50 | p95 | Passed |
|---|---|---|---|---|
| One window, one at a time | guard suite | 0.37 s | 0.39 s | 20 of 20 |
| Eleven windows, one at a time | guard suite | 3.7 s | 3.8 s | 20 of 20 |
| Eleven windows, four at a time | guard suite | 13.8 s | 14.7 s | 20 of 20 |
| Eleven windows, one at a time | the chart's default | 3.7 s | 3.7 s | 20 of 20 |
| Eleven windows, four at a time | the chart's default | 10.3 s | 10.6 s | **0 of 20** |

On nodes of this size, **four 513 KB documents at once are all blocked** with
the chart's default profile: each runs past the 10 s a body gets (1,000 ms
a window, up to ten).
Give Coraza more CPU, or give the route that carries such documents a larger
`detectorTimeoutMs`, before you send them in parallel.

To size a deployment:

1. Run `cigua bench guard` on the guard's and plugins' nodes, with the
   CPU they get at peak, and read the slowest plugin's time for one window.
2. Set `detectorTimeoutMs` at least that high.
3. A route that carries large documents uses a SecurityProfile with a
   higher `detectorTimeoutMs`, not the profile of the chat routes. A body of
   ten windows or more (about 480 KiB) gets ten timeouts in all and no
   more (B424): a detector needs about its one-window time for every window
   of the document, so for a document of N windows set
   `detectorTimeoutMs * min(N, 10)` above N times the slowest window at
   peak, or give the plugins enough CPU to answer windows side by side.
4. Keep ten timeouts under the gateway's `ext_proc` message timeout (30 s
   in the shipped configs), that is `detectorTimeoutMs` under 3,000,
   and lower when Coraza and the other detectors run in the same
   request. The chart sets 20,000 while `mlDetectors` is on, so that a prompt of
   one window is checked: a document of many windows then ends at the
   gateway's timeout when the plugin is short of CPU. The guard cannot read the gateway's timeout, so it does not
   check this at load: a product over it ends as the gateway's timeout, not
   as the guard's block.

An 11-window document was still blocked in 1 of 3 runs with 12 busy loops on
the 10 cores (the table above): the failure is a block, never a pass, and
the rule above is the remedy, not a larger built-in budget.

## Runbooks

### Guard pods are down or crash-looping
1. `kubectl -n cigua-system describe deploy cigua-guard` and the pod logs.
   Look for a config render error, a missing Secret, or the shared-state
   cache not syncing (RBAC). One restart at install with `default profile
   "default" not found` is expected: the guard started before the operator
   had rendered its ConfigMap, and finds it when it is started again.
2. While no guard answers, Envoy refuses traffic (fail closed). That is
   intended.
3. Shared state: `kubectl auth can-i list toolapprovals.cigua.dev
   --as=system:serviceaccount:cigua-system:cigua-guard -n cigua-system`.

### A detector is degraded
1. `cigua_detector_failures_total` rises, and verdicts carry
   `failed_detectors`.
2. Tool calls fail closed. Chat follows the profile (`failureModes`).
3. Roll back to the last good plugin image (digest-pinned). Its scorecard
   still holds because Bench gates upgrades.
4. A plugin degrades after five failures of one cause (timeout, unreachable,
   invalid reply, other error) since its last success. These are not
   counted, so padded requests cannot degrade it for everyone (B181):
   - timeouts on content past its input budget: the `max_input_bytes` it
     declares in `Describe`, which `maxInputBytes` in the plugins file or
     CiguaPlugin overrides; default 64 KiB, the guard's window (B226).
     ml-detectors declares 1,024 bytes, measured on 2 vCPUs for the 20 s the
     chart waits ([bench.md](bench.md)); with another `detectorTimeoutMs` or
     faster hardware, set `maxInputBytes`. Larger calls that time out leave
     the plugin ready, so one that hangs degrades only on its smaller calls,
     or on calls that fail another way;
   - refusals of the input (gRPC `InvalidArgument`, `ResourceExhausted`,
     `OutOfRange`);
   - replies that report content as not inspected (`uninspected`,
     ADR-0046);
   - timeouts at a deadline of the caller's that ends before the detector
     deadline: a request deadline, or a `cigua bench --timeout` shorter
     than the plugin's latency (B85);
   - calls that are not live traffic (`cigua bench`, `bench guard`, red-team
     campaigns), whatever way they fail: they neither count nor reset, and
     are not held back for a degraded plugin (B345).

   Timeouts degrade a plugin only when it is hung (B226): the fifth one
   starts a liveness check, a call with a few bytes (`cigua liveness check`,
   request id `cigua-liveness-check`) and 10 s to answer. A plugin that
   answers is slow, not hung, and stays in the path; its timed-out calls
   still fail and get the failure mode. A plugin that answers nothing is
   degraded. So a degraded plugin after timeouts is hung or more than 10 s
   behind: look at its CPU and its logs, not at the traffic.

   Set `maxInputBytes` to the size the plugin answers within the detector
   deadline (measure it with `cigua bench`). Those calls still fail, and
   the failure mode applies to them.
5. Verdicts list coverage gaps: "detector X did not check ..." or "did not
   inspect bytes ...; the failure mode applies". The plugin answered but
   skipped an id (a cloud backend down) or part of the content (over its
   size limit). That is not a degraded plugin; look at the plugin's own
   logs for the backend or the limit. When the reason ends in "... did, so
   the failure mode does not apply", another detector checked the same id on
   the same text and the traffic went on. `cigua_detector_failures_total`
   does not count that, so search the decisions for it.

### A detector's scores drift
1. `CiguaDetectionScoreDrift` names a detection id and a route. The
   Grafana panels "Mean detector score by id and route" and "Detector score
   p50 / p90 by id" show when the shift began.
2. Check what changed then: a plugin image or model, a dependency, the
   profile, or the traffic on that route (a new client, a new language).
3. Measure the detector again on its suites: `cigua bench check` (or the
   nightly `bench.enabled` job) gates it against its baseline, and
   `cigua bench run --sweep` followed by `cigua bench calibrate` proposes
   the threshold that now meets the false-positive budget, as a profile
   change to review ([bench](bench.md#calibration)).
4. A shift down with the same traffic is lost recall: roll the plugin back
   (digest-pinned) or lower the threshold after the sweep. A shift up is
   more false positives or an attack wave: look at the
   `cigua_detections_total` rate and the decisions on the route before
   changing anything.

### The guard cannot reach a plugin over mTLS
1. The plugin's calls fail (`cigua_detector_failures_total`) and the error
   names the TLS problem. "peer (SPIFFE id ...) is not [...]": the plugin's
   certificate is not the pinned identity. Check `operator.trustDomain`
   against csi-driver-spiffe's `app.trustDomain`, and the plugin's service
   account.
2. "plaintext to X refused": the plugins file names an endpoint that is
   not loopback or a Unix socket without `tls: true`, and the guard does
   not start. Set `tls` and `identity`, or `plaintext: true` for
   development.
3. A handshake failure without a pinning error: the plugin refused the
   caller's certificate. Check that its `CIGUA_TLS_CLIENTS` lists the caller
   (the chart sets the guard, and the Bench job for detectors). A Python
   plugin answers PERMISSION_DENIED "client identity is not in
   CIGUA_TLS_CLIENTS".
4. Pods stuck in `ContainerCreating` with a `spiffe.csi.cert-manager.io`
   mount error: csi-driver-spiffe is not installed or has no issuer, or the
   service account lacks the `cigua-svid` Role (the chart grants it).
5. To run without certificates in development, set `plugins.tls=false`.

### Stop an agent now (kill switch)
```sh
cigua agent quarantine --api https://cigua-guard:8080 --agent spiffe://… --reason "…"
# or: kubectl apply an AgentQuarantine (same effect, every replica)
cigua agent release --api https://cigua-guard:8080 --agent spiffe://…   # or delete the AgentQuarantine
```
Both are audited. An agent identity can't quarantine or release itself.
A quarantine with an `until` (`--until`, or `spec.until` on an
`AgentQuarantine`) stops applying at that time, and the guard records the
release in the decision log and the audit log. An `AgentQuarantine` you
made yourself stays until you delete it; the guard only marks it
`cigua.dev/expiry-recorded`, so it is not recorded twice.
With `guard.state: kubernetes`, one `--api` is enough: every replica shares
the quarantine. With memory state, repeat `--api` for every replica.

### A change of unknown outcome (`<action>.unknown`)
The guard writes the audit record before it makes a change. When the store
then fails without refusing it (a timeout after the write reached the API
server, for example), the guard writes a second record, `<action>.unknown`,
with the same `subject` and the failure in `detail.error`, and answers 503
with "the change may have been made". `<action>.refused` is different: the
change was not made. [Alert on the `.unknown`
records](integrations.md#alert-on-a-change-of-unknown-outcome), and read the
resource before you retry or undo anything.

| Record | `subject` | Read the state with | Then |
|---|---|---|---|
| `agent.quarantine.unknown` | agent | `GET /v1/quarantine` with an approver key (the guard's cache, which may lag), or `kubectl -n cigua-system get agentquarantines` | no entry of the agent with `source: api`: quarantine again |
| `agent.release.unknown`, `agent.quarantine.end.unknown` | agent | the same | an entry with `source: api` is still there: release again (a `source: crd` entry is lifted only by deleting its resource) |
| `agent.grant.unknown` | agent | `kubectl -n cigua-system get agentgrants` (`guard.state: kubernetes`); no API lists runtime grants, so with memory state take it as made until its `ttl` | listed and not wanted: delete the `AgentGrant` |
| `approval.approve.unknown`, `approval.deny.unknown` | approval id | `GET /v1/approvals/<id>` with an approver key (`status`) | still `pending`: decide again |

With `guard.state: memory` each replica holds its own state: read every one.
The store-mode worker keeps no audit log, so its suppression and feedback
writes leave no record either way.

### A response playbook quarantined an agent
A `ResponsePlaybook` (Phase 18.6) quarantines with `by: playbook <name>`
and an `until` at most 24 hours away. To undo one at once:
`cigua agent release --api … --agent spiffe://…` (audited like any
release). To see what playbooks did or would have done, search
`cigua decisions --view playbook-runs`: `playbook_run` (acted),
`playbook_dry_run` (`spec.enforce` is off) and `playbook_limited` (past
`rateLimit`, nothing done). `cigua_playbook_runs_total{playbook,outcome}`
counts them; `outcome="failed"` means an action was refused (the audit log
was unavailable, the agent was already quarantined), failed (the ticket
channel) or the rate limit could not be checked, and the run's reasons say
which. A playbook that triggers where it should not: set `enforce: false` or
delete it. The rate limit is per guard replica with the memory flow store,
and shared by every replica with `guard.flowStore.backend: jetstream` (B500).

### A response playbook did not run
With the JetStream flow store, a playbook asks the `KV_cigua-flow-playbooks`
bucket before it acts. When the bucket cannot be read or written (NATS down,
a record lost or forged, 32 conflicting writes in a row), **no playbook
runs, quarantines included**: each trigger is a `playbook_limited` decision
whose reason says "fail closed", `cigua_playbook_runs_total{outcome="failed"}`
and `cigua_flow_store_errors_total{op="playbook_admit"}` rise, and the
PrometheusRule fires `CiguaPlaybookLimitUnavailable`. This is the chosen
direction (ADR-0041 amendment 8): the limit is what keeps an attacker who
can trip detections from making the guard act on agents without end. The
verdicts themselves do not change, so a blocked request stays blocked; only
the automatic response is lost. While the alert fires, read the triggers in
`cigua decisions --view playbook-runs` and quarantine by hand
(`cigua agent quarantine`), then restore NATS. Each replica stamps runs
with its own clock, so keep the guards' clocks in sync (NTP): a skew of s
moves a window's end by up to s.

### A policy bundle is refused
Custom Rego rules load only from a signed directory
([ADR-0045](adr/0045-signed-policy-bundles.md)). When a new bundle is
refused, the bundle in effect keeps deciding, so nothing fails open, but the
change you shipped is not running.
1. Find the reason: `kubectl -n cigua-system get events --field-selector
   reason=PolicyBundleRefused` (operator), the guard's `GET /v1/status`
   with a query key (`policy.last_rejected.reason`; `/readyz` stays
   `ready` and names nothing, B625), its log line `policy reload rejected; keeping
   the policy bundles in effect`, and `cigua_policy_bundle_rejected_total`
   by `reason`:
   - `unsigned`: no `bundle.dsse`, or no trusted key configured.
   - `signature`: no trusted key signed it.
   - `contents`: a file is missing, extra or changed since it was signed.
   - `rollback`: signed before the newest bundle the guard or the operator
     loaded for that directory.
   - `read`: the directory could not be read.
2. Reproduce it where the bundle was built: `cigua policy verify DIR --key
   policy.pub` prints the same reason and compiles the rules.
3. Fix the cause, then sign the directory again (`cigua policy sign DIR
   --key policy.key`) and update the ConfigMap. Never set
   `guard.policyBundle.allowUnsigned` to get past a refusal: it is a
   coverage gap (CG-POS-027) and turns off the check for every later
   change too.

A refused older bundle is not a fault: someone (or something) put back a
bundle signed before the one in effect. The guard keeps the newest
signed_at it has loaded for each directory in `-policy-state` (the chart
sets it on an `emptyDir`), so a restarted guard container refuses the older
bundle at start and stays down until a newer one arrives; the operator
compares with the bundle it rendered. With `guard.state: kubernetes` the
guards also share their marks in the ConfigMap `cigua-policy-marks` (the
chart creates it and keeps it on uninstall; with `-flow-store=jetstream`
they are in the `<bucket>-policy` bucket), so a new pod refuses a bundle older
than any pod loaded. A guard that cannot read the marks starts no bundle and
refuses reloads (`cigua_policy_bundle_rejected_total{reason="state"}`).
**Upgrade:** `helm upgrade` creates the ConfigMap and the Role rule; a guard
installed without the chart must create `cigua-policy-marks` and may `get` and
`update` it. A deleted `cigua-policy-marks` stops new guard pods and refuses
reloads; `helm upgrade` creates it again empty, which is a new pod's only
mark until a running guard writes its own back at its next reload of a
changed bundle, and two guards that load at once refuse the older bundle
(reason `rollback`). Without shared state and `-policy-state`, the guard has no mark
in a new pod. To make sure an old signed bundle never loads again anywhere
else, rotate the key (see key rotation).

To go back to older rules on purpose, sign them again: `cigua policy sign`
stamps the current time, so the bundle is newer than the mark. A mark set
by a bundle signed with a clock in the future refuses every bundle until
that time; stop the guards, delete the `-policy-state` file and the key of the
directory in `cigua-policy-marks` (or the `<bucket>-policy` bucket), and start
them on a bundle you trust.

### A ScanPolicy reports KyvernoNotInstalled
`kubectl get scanpolicy NAME -o jsonpath='{.status.conditions}'` shows
`Ready=False`, reason `KyvernoNotInstalled`: the API server does not serve
`policies.kyverno.io/v1` `ImageValidatingPolicy`, so nothing enforces the
policy and `status.generatedPolicy` is empty
([ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md) amendment).
1. Install Kyverno (the e2e suites use chart 3.10.0, Kyverno 1.20.0). The
   operator retries every minute and renders the policy without a restart;
   the condition turns to `KyvernoNotReady` and then, once Kyverno reports
   the policy ready, to `KyvernoReady`. From then on the operator also
   watches the generated policy and puts it back if someone edits or
   deletes it (B358).
2. Until then, `cigua admit` in CI is the only gate on those artifacts.

The operator logs once when the Kyverno policies or the campaigns'
Workflows are not served, and again when it starts watching them.

### A ScanPolicy reports KyvernoNotReady
`Ready=False`, reason `KyvernoNotReady`: the operator wrote the
`ImageValidatingPolicy` named in `status.generatedPolicy`, but Kyverno has
not reported it ready (`status.conditionStatus.ready`), so nothing says it
is enforced. The message carries Kyverno's own reasons (B384,
[ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md) amendment).
1. Right after a create this lasts until Kyverno processes the policy,
   usually seconds; Kyverno's status change reconciles the ScanPolicy.
2. If it stays: `kubectl get imagevalidatingpolicy NAME -o yaml` shows
   Kyverno's conditions, and `kubectl -n kyverno get pods` whether its
   admission and background controllers run. The operator checks again
   every minute.

### A ScanPolicy reports NameConflict
`Ready=False`, reason `NameConflict`: an `ImageValidatingPolicy` named
`cigua-<ScanPolicy name>` exists that this ScanPolicy does not control (no
owner reference with `controller: true` and its UID). The operator never
rewrites or adopts it, so the ScanPolicy is not enforced and
`status.generatedPolicy` is empty (B537,
[ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md) amendment).
1. `kubectl get imagevalidatingpolicy cigua-NAME -o yaml` shows its owner.
   A ScanPolicy deleted and created again under the same name waits for
   garbage collection to remove the old policy.
2. Otherwise rename the ScanPolicy, or delete the other policy if it is not
   needed. The operator checks again every minute and renders its own.

### Posture PolicyReports are missing
`kubectl get policyreport -A -l app.kubernetes.io/managed-by=cigua` shows
nothing, or the operator's metric `cigua_posture_findings_unpublished` (its
metrics endpoint, port 8080) is above 0: the API server does not serve
`wgpolicyk8s.io/v1alpha2` `PolicyReport` or `ClusterPolicyReport`. Their
CRDs ship with Kyverno. The inventory run still writes the AIAssets; the
findings it could not publish are counted in that gauge, which the shipped
`PrometheusRule` alerts on after 15 minutes (`CiguaPostureFindingsUnpublished`,
B450), and the operator logs once "posture findings not published" (B383).
1. Install Kyverno, or only the `wgpolicyk8s.io` CRDs. The next inventory
   run (`--inventory-interval`, chart `operator.inventoryInterval`)
   publishes the reports, logs that they are published again and sets the
   gauge to 0.
2. Until then, `cigua posture` and `cigua coverage` show the same findings
   from a laptop or CI.

### The policy review fails
The operator's metric `cigua_policy_review_failed` is 1, or the shipped
`PrometheusRule` fires `CiguaPolicyReviewFailing` (after 15 minutes, B510):
the inventory run could not rate the policy objects, and the operator logs
"inventory run failed" with "policy review: ...". The run still publishes
the posture findings, but the coverage findings (`CG-POS-020`, `CG-POS-021`,
`CG-POS-028`) are those of the last review that ran, so a weakness added
since does not show yet (B456).
1. Read the error in the log. The review reads the guards' plugins file
   (`--plugins`, chart `cigua-guard-plugins`), the plugin index
   (`--plugin-index`), the Bench scorecards (`--scorecards`) and the
   policy objects in `operator.policyNamespaces`.
2. Fix the file or the object it names (`cigua coverage` with the same
   files shows the error from a laptop). The next inventory run sets the
   gauge to 0 and publishes the new review's findings.

### Approvals pile up
`cigua ui` or `cigua approvals list` shows pending approvals. A guard
removes denied, used and expired approvals once they have been finished for
`-approval-retention` (default 24 h, never less than the one-hour approval
TTL, so a denial stands its full hour); with `guard.state: kubernetes` it
deletes the `ToolApproval` resources (B86). It deletes expired runtime grants
and their counters every 10 minutes (one hour of grace). Policy-grant
counters are kept.

The dashboard's last row shows why (B248):

1. Approvals per session rising, with the flow-control hit rate: flow
   control holds calls the agent's tasks need. Classify the tools it calls
   (`toolClasses`), allow the destinations it must reach
   (`flow.egressDestinations`) or grant known flows ahead of time
   ([agent security](agent-security.md)); never lower the rule.
2. Approval wait p95 near the approval TTL (default one hour), or
   `cigua_approvals_expired_total` rising: approvers do not keep up, and
   calls expire undecided (those have no wait in the histogram; each is
   counted once in that counter, B455). Add approvers or route the pending
   list to them ([alerts](integrations.md#alerts-on-call-and-tickets)).
3. With more than one guard replica and no session affinity, a session
   counts at every replica it reaches, so approvals per session reads low;
   compare it over time, not with the bench's 0.32.

## Key rotation

| Secret | How to rotate without downtime |
|---|---|
| Scan API keys (`guard.apiKeysSecret`, key `keys`) | Keys are a comma-separated list. Add the new key, roll the guard, move clients, remove the old key, roll again |
| Approver keys (`guard.approverKeysSecret`) | Same procedure. Approver keys can decide approvals, so rotate them on any staff change |
| Console approver key (`console.approverKeySecret`) | Add a new approver key on the guard first, then update the console Secret, then remove the old one |
| Console query key (`console.queryKeySecret`) | Add a new key to `store.queryKeysSecret`, update the console Secret, roll the console, remove the old key |
| Console API tokens (`console.apiTokensSecret`, key `tokens`) | Tokens are a comma-separated list. Add the new token, roll the console, move the Backstage proxy, remove the old one |
| Broker credentials and SPIFFE SVIDs | SVIDs rotate automatically (SPIRE). Upstream credentials minted by the broker are short-lived (≤ 15 min) |
| Plugin mTLS certificates (`plugins.svid`) | csi-driver-spiffe renews each pod's X.509-SVID; the guard, the Go plugins and the Python SDK read the files again for each new connection, so nothing restarts. A cert-manager Certificate Secret (`plugins.overrides`) is renewed by cert-manager and picked up the same way |
| Signing (models, releases) | Keyless Sigstore. Identities, not keys, are pinned in policy. A ScanPolicy keyless `subject` is matched exactly; `subjectRegExp`, for several workflows or branches, must match the whole certificate subject (escape dots) |
| Flow store HMAC key (`guard.flowStore.hmacKeySecret`, files `current` and `previous`) | The guard reads the Secret at start. A key is the file without the ASCII white space around it (a trailing newline, for example; B512). 1. Add the new key as `previous` and roll the guard: every replica can now read what the new key writes. 2. Swap the keys (new as `current`, old as `previous`) and roll again: new records use the new key, lookups read both. 3. After the plan bucket's TTL (just over `guard.plans.ttl`: 9 hours with the default 8h), remove `previous` and roll. Never skip step 1: during a rollout, a replica that cannot read the other key's records fails closed on them |
| Policy bundle key (`guard.policyBundle.publicKey`, `--policy-key`) | The value may hold several PEM keys ([ADR-0045](adr/0045-signed-policy-bundles.md)). 1. `cigua keygen --out policy-2`, then append `policy-2.pub` to `publicKey` and `helm upgrade` (the operator and the guard roll and now trust both keys). 2. Sign with `policy-2.key` in CI (`cigua policy sign`) and update the ConfigMap. 3. When `kubectl get events --field-selector reason=PolicyBundleRendered` shows the new bundle, remove the old key from `publicKey` and upgrade again. Every bundle signed with the old key is refused from then on, including replays. Rotate on any suspected key exposure, and when an old signed bundle must never load again (see below) |

## Backups

- **CRDs and resources:** back up the `cigua.dev` resources with your
  cluster backup tool (for example Velero, CNCF):
  - configuration: profiles, policies, campaigns, assets;
  - state: approvals, grants, quarantines.
- **Audit log:** `--audit-log` writes a hash-chained log with signed
  checkpoints (Phase 20), one chain per guard pod; the chart sets it with
  `guard.auditLog` ([compliance](compliance.md#audit-log)). Ship it to WORM
  storage (an `s3://` location writes there directly), and verify it with
  `cigua compliance verify`.
- **Threat-intel cache and scorecards:** these can be rebuilt with
  `cigua intel sync` and Bench. No backup is needed.

## Upgrades

Apply the CRDs before `helm upgrade` (Helm never upgrades `crds/`). Steps,
rollback and the `v1alpha1` → `v1beta1` storage migration are in
[compatibility](compatibility.md#upgrading).

**Metrics are limited to the scraper (change in default).** The guard's and
the broker's metrics port (9090) shows whether policy runs unsigned, why
reloads are refused and which detector fails, so the chart now admits it only
from `guard.networkPolicy.metricsFrom`, by default the namespace named
`monitoring`. A release whose Prometheus runs in another namespace stops
being scraped at `helm upgrade` (targets show `context deadline exceeded`)
until you name it:
`--set-json 'guard.networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"my-prometheus-ns"}}}]'`
(add a `podSelector` in the same peer to narrow it to the Prometheus pods).
`guard.networkPolicy.metricsFromAnySource=true` restores the old behaviour,
any pod reads 9090; an empty `metricsFrom`, a `metricsFrom` that is not a
list and a quoted `metricsFromAnySource` (`--set-string`, `"false"`) fail the
render and are never read as any source. With `networkPolicies.enabled=false`
nothing changes. The broker's readiness and liveness probes are on 9090 too:
the kubelet probes from the pod's own node, which a NetworkPolicy does not
block, and under Istio ambient from `169.254.7.127`, which
`networkPolicies.ambient` admits. Under ambient the peers of `scanAPIFrom`
reach the guard's 9090 through HBONE too, and the chart refuses ambient with
no `scanAPIFrom`, where any meshed pod would ([install](install.md)).

## Air-gapped installs

- Images are digest-pinned and signed. Mirror them, then set
  `image.requireDigest=true`.
- **ML detectors start offline** when their models are cached. Bake the
  models into the image, or pre-populate the Hugging Face cache volume. Set
  `CIGUA_ML_ALLOW_DOWNLOAD=1` only to refresh them. Any network call is
  time-bounded, so a missing route can't hang startup.
- Threat intel: run `cigua intel sync` where there is network, then copy the
  cache directory (`CIGUA_INTEL_DIR`).
