# C4 model

This is the architecture of Cigua as a [C4 model](https://c4model.com):
system context, containers, components and selected code, plus dynamic views
of the main flows and the Kubernetes deployment.
[architecture.md](architecture.md) holds the rules this model applies: the
layers, the dependency rule and the single sources of truth.

Every element names the package, binary or chart template it comes from, so
a reviewer can check it. The model was checked against the code on
2026-12-30. It shows what the code does today. Proposed decisions (ADRs with
status *Proposed*) are drawn dashed or listed under
[Proposed changes and known gaps](#proposed-changes-and-known-gaps).

**Contents**

1. [Notation](#notation)
2. [Level 1: System context](#level-1-system-context)
3. [Level 2: Containers](#level-2-containers): [overview](#container-overview),
   [data plane](#data-plane), [control plane](#control-plane),
   [events and findings](#events-and-findings),
   [developer machine and CI](#developer-machine-and-ci),
   [container catalog](#container-catalog), [interfaces](#interfaces-between-containers),
   [events](#events)
4. [Level 3: Components](#level-3-components): [engine](#cigua-engine-core-library),
   [guard](#cigua-guard), [broker](#cigua-broker), [operator](#cigua-operator),
   [store](#cigua-store), [worker](#cigua-worker), [console](#cigua-console),
   [CLI](#cigua-cli)
5. [Level 4: Code](#level-4-code)
6. [Dynamic views](#dynamic-views)
7. [Deployment](#deployment)
8. [Trust boundaries](#trust-boundaries)
9. [Proposed changes and known gaps](#proposed-changes-and-known-gaps)
10. [Keeping the model current](#keeping-the-model-current)

## Notation

The diagrams are Mermaid flowcharts and sequence diagrams drawn with C4
conventions. Mermaid's own C4 syntax is not used, because its layout breaks
with this many elements.

```mermaid
flowchart LR
  P["Person<br/>[role]"]:::person
  S["Cigua container<br/>[technology]<br/>responsibility"]:::cigua
  C["Component<br/>[Go type or package]"]:::component
  D[("Data store")]:::store
  X["External system"]:::ext
  U["Plugin<br/>untrusted, sandboxed"]:::plugin
  N["Proposed<br/>ADR not yet accepted"]:::planned
  S -->|"synchronous call"| C
  C -.->|"asynchronous or optional"| D
  classDef person fill:#245A37,stroke:#183D25,color:#FFFFFF
  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
  classDef planned fill:#FFFFFF,stroke:#857A63,color:#17211E,stroke-dasharray:5 5
```

- **Solid arrow:** a synchronous call. The label names the protocol and,
  where it helps, the port.
- **Dotted arrow:** asynchronous delivery (CloudEvents), an optional path, or
  configuration.
- **Olive boxes:** plugins. They are untrusted, run out of process, and see
  inspected content ([ADR-0019](adr/0019-plugin-lifecycle.md),
  [ADR-0046](adr/0046-plugin-output-is-untrusted.md)).
- Colours come from the [brand palette](brand.md). Every box also carries its
  type in words, so colour is never the only signal.

## Level 1: System context

Cigua sits between AI applications and what they call, and beside the
pipeline that builds and admits them. It does not write its own ML detectors.
It orchestrates plugins, normalizes their output, decides with OPA/Rego and
enforces ([ADR-0017](adr/0017-detector-strategy.md)).

```mermaid
flowchart TB
  dev["Developer<br/>[Person]<br/>Builds AI apps and agents"]:::person
  sec["Security engineer<br/>[Person]<br/>Writes policy, decides approvals,<br/>quarantines agents"]:::person
  soc["SOC analyst<br/>[Person]<br/>Triages findings and alerts"]:::person
  ops["Platform operator<br/>[Person]<br/>Installs the chart, gateway,<br/>cert-manager and SPIRE"]:::person
  aud["Auditor<br/>[Person]<br/>Reads evidence and the audit log"]:::person

  agent["AI application or agent<br/>[Software system]<br/>SPIFFE identity"]:::ext
  asst["AI coding assistant<br/>[Software system]<br/>on the developer machine"]:::ext

  cigua["Cigua<br/>[Software system]<br/>Inspects AI traffic, decides tool calls,<br/>scans the AI supply chain, red-teams,<br/>inventories AI assets, records findings<br/>and compliance evidence"]:::cigua

  gw["AI gateway<br/>[Envoy Gateway or another ext_proc gateway]"]:::ext
  up["LLM providers, MCP servers, A2A peers<br/>[OpenAI, Anthropic, Bedrock, Gemini, ...]"]:::ext
  k8s["Kubernetes platform<br/>[API server, Kyverno, Argo Workflows,<br/>Knative, KEDA, KServe, Prometheus, Falco]"]:::ext
  idp["Identity<br/>[SPIRE, cert-manager csi-driver-spiffe,<br/>OIDC identity provider,<br/>STS and token endpoints]"]:::ext
  ci["CI systems<br/>[GitHub Actions, GitLab, Azure DevOps,<br/>Jenkins, Bitbucket, Tekton]"]:::ext
  reg["Artifact sources<br/>[OCI registries, Hugging Face,<br/>MLflow, Kubeflow Model Registry,<br/>HTTPS files]"]:::ext
  intel["Threat intel<br/>[OSV.dev, PyPI and npm name lists,<br/>signed skill indicator feed]"]:::ext
  siem["SIEM<br/>[Splunk, Elastic, Datadog, Sentinel,<br/>SecOps, Security Lake]"]:::ext
  notify["Alert channels<br/>[Slack, Teams, PagerDuty, Opsgenie,<br/>Jira, GitHub, ServiceNow, webhook]"]:::ext
  rekor["Sigstore Rekor<br/>[transparency log]"]:::ext
  s3["S3 object store<br/>[Object Lock, optional audit log]"]:::ext
  cloud["Cloud AI services<br/>[AWS, Azure, Google Cloud]"]:::ext
  aibomtools["AI-BOM tools<br/>[Cisco AI BOM, k8s-aibom]"]:::ext
  kubescape["Kubescape<br/>[Kubernetes hardening scanner]"]:::ext
  bs["Backstage<br/>[developer portal]"]:::ext
  nats["NATS JetStream<br/>[optional shared flow state]"]:::ext
  judge["Anthropic API<br/>[optional LLM judge for skills]"]:::ext

  agent -->|"LLM, MCP and A2A calls, HTTPS"| gw
  gw -->|"ext_proc: every request and response"| cigua
  gw -->|"allowed or redacted traffic,<br/>injected credential"| up
  asst -->|"MCP tools over stdio,<br/>proxied LLM traffic"| cigua
  dev -->|"CLI, pre-commit, local guard"| cigua
  sec -->|"console, CLI, Scan API"| cigua
  aud -->|"OSCAL reports, audit verification"| cigua
  ci -->|"scan, sign, attest, red-team gate"| cigua
  ops -->|"Helm chart, CRDs"| k8s
  cigua -->|"guard config, admission policy,<br/>workflows, PolicyReports, AIAssets"| k8s
  idp -->|"SVIDs, OIDC identity headers,<br/>short-lived credentials"| cigua
  cigua -->|"fetch models to scan"| reg
  cigua -->|"advisories, package names"| intel
  cigua -->|"OCSF CloudEvents"| siem
  cigua -->|"alerts"| notify
  cigua -.->|"audit checkpoint anchors"| rekor
  cigua -.->|"audit log entries"| s3
  cigua -.->|"flow state, plans, bindings"| nats
  cloud -.->|"Cloud Custodian output"| cigua
  aibomtools -.->|"CycloneDX AI-BOMs"| cigua
  kubescape -.->|"JSON reports"| cigua
  cigua -.->|"red-team probes"| agent
  cigua -.->|"skill text, only with --judge"| judge
  bs -->|"reads CRDs, console API, store"| cigua
  siem --> soc
  notify --> soc

  classDef person fill:#245A37,stroke:#183D25,color:#FFFFFF
  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
```

| Actor or system | Relationship with Cigua |
|---|---|
| Developer | Runs `cigua scan`, pre-commit hooks, `cigua guard --local` and the Cigua MCP server; writes `SecurityProfile` and `AgentPolicy` files that work locally and in the cluster |
| Security engineer | Decides approvals, sets policy, quarantines agents, reviews findings and red-team results in the console or the CLI |
| SOC analyst | Works in the SIEM and the alert channels. Cigua sends OCSF findings there and never asks the analyst to use a new format ([ADR-0020](adr/0020-standards-posture.md)) |
| Platform operator | Installs the Helm chart, the CRDs, the gateway, cert-manager csi-driver-spiffe and SPIRE |
| Auditor | Reads signed OSCAL evidence and verifies the audit log ([compliance](compliance.md)) |
| AI application or agent | Its LLM, MCP and A2A traffic passes the gateway, which hands every message to the guard. It can also call the Scan API through the SDKs |
| AI gateway | Envoy Gateway (validated) or any gateway with an `ext_proc` filter: agentgateway, Agent Router, Istio ambient ([providers](providers.md)) |
| LLM providers, MCP servers, A2A peers | Receive only allowed or redacted traffic; their replies and tool results are inspected too. Formats come from `catalog/providers.yaml` |
| Kubernetes platform | Hosts Cigua, enforces its generated admission policy (Kyverno), runs campaigns (Argo) and delivers events (Knative) |
| Identity | SPIRE issues agent SVIDs (`deploy/spire/`); component SVIDs come from cert-manager csi-driver-spiffe by default, or any volume with the three files; the gateway's OIDC sets the console's identity header; STS endpoints exchange tokens for the broker |
| CI systems | Run the same CLI through `actions/` wrappers; the installer verifies the release checksum and signature |
| Artifact sources | Models to scan, fetched behind `ports.ArtifactFetcher` |
| Threat intel | OSV advisories and registry name lists, cached locally ([ADR-0011](adr/0011-threat-intel-feed.md)); with `cigua intel sync --indicators`, the signed feed of known malicious skills (ADR-0086) |
| SIEM, alert channels | Receive OCSF CloudEvents through OTel Collector pipelines, and alerts from the store |
| Sigstore Rekor | Optional anchor for audit-log checkpoints |
| S3 object store | Optional WORM store for the audit log (`s3://` with Object Lock) |
| NATS JetStream | Optional key-value store for flow state, plans, A2A bindings, reasoning items and session features shared by guard replicas ([ADR-0041](adr/0041-shared-flow-state.md)) |
| Cloud AI services | Inventoried through Cloud Custodian output (`deploy/custodian/`, `cigua posture --custodian`) |
| AI-BOM tools | Cisco AI BOM and k8s-aibom, run by the user; `cigua inventory --aibom` reads the CycloneDX they wrote as untrusted input (B272, T257) |
| Kubescape | Run by the user against the cluster; `cigua posture --kubescape` and `cigua import kubescape` read its JSON report as untrusted input (ADR-0073, T257) |
| Backstage | Shows the console's tabs through its own plugin ([ADR-0008](adr/0008-backstage-console.md)) |
| Anthropic API | Optional LLM judge for Agent Skills: `cigua scan --judge claude` sends a skill's text files there under a spending cap (ADR-0077). Off by default |

## Level 2: Containers

A container here is a separately running process or data store. Cigua ships
five binaries (`cigua`, `cigua-guard`, `cigua-broker`, `cigua-operator`,
`cigua-worker`). The chart runs them as seven workloads, the operator starts
red-team runner pods through Argo, and the plugins run beside them. The engine in `core/` is a library linked into every binary, not
a container ([one engine, every surface](architecture.md#single-sources-of-truth-dry)).

### Container overview

```mermaid
flowchart LR
  agent["AI agent<br/>[Software system]"]:::ext
  user["Security engineer<br/>[Person]"]:::person
  dev["Developer<br/>[Person]"]:::person

  subgraph cluster["Kubernetes cluster"]
    gw["Envoy Gateway<br/>[Envoy]"]:::ext
    subgraph ns["Cigua release namespace"]
      guard["cigua-guard<br/>[Go]<br/>ext_proc + Scan API"]:::cigua
      broker["cigua-broker<br/>[Go]<br/>credential minting"]:::cigua
      op["cigua-operator<br/>[Go, controller-runtime]"]:::cigua
      worker["cigua-worker<br/>[Go]<br/>batch scans, intel sync"]:::cigua
      store["cigua-store<br/>[Go, cigua-worker binary]<br/>findings, alerts"]:::cigua
      console["cigua-console<br/>[Go, cigua ui]"]:::cigua
      bench["cigua-bench<br/>[CronJob, cigua bench check]"]:::cigua
      rt["Red-team runner<br/>[Argo pod, cigua redteam run]"]:::cigua
      det["Detector plugins<br/>[gRPC]"]:::plugin
      ext["Extractor plugins<br/>[gRPC]"]:::plugin
      scn["Scanner plugins<br/>[process or container]"]:::plugin
      state[("Guard state<br/>[CRs, ConfigMaps]")]:::store
      pvc[("Store and intel volumes<br/>[PVC]")]:::store
    end
    plat["Platform services<br/>[Kubernetes API, Kyverno, Argo,<br/>Knative, KEDA, Prometheus, SPIRE,<br/>cert-manager]"]:::ext
  end

  subgraph laptop["Developer machine and CI"]
    cli["cigua CLI<br/>[Go]"]:::cigua
    lg["Local guard<br/>[cigua guard --local]"]:::cigua
    mcp["Cigua MCP server<br/>[cigua mcp, stdio]"]:::cigua
  end

  up["LLM, MCP and A2A upstreams"]:::ext
  out["SIEM, alert channels"]:::ext

  agent --> gw
  gw -->|"ext_proc gRPC"| guard
  gw --> up
  guard -->|"gRPC"| det
  guard -->|"gRPC"| ext
  guard -->|"mTLS"| broker
  guard --> state
  guard -.->|"CloudEvents"| store
  op --> plat
  op --> state
  plat -.->|"CloudEvents"| worker
  worker --> scn
  worker --> pvc
  store --> pvc
  store --> out
  console --> guard
  console --> store
  console --> plat
  bench --> det
  bench -.->|"CloudEvents to K_SINK"| store
  plat --> rt
  rt -.->|"probes"| gw
  user -->|"via gateway OIDC"| console
  dev --> cli
  dev --> lg
  dev --> mcp
  lg --> up

  classDef person fill:#245A37,stroke:#183D25,color:#FFFFFF
  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

The next three diagrams split this view by concern and add protocols and
ports.

### Data plane

Every LLM, MCP and A2A message an agent sends or receives, and the
approvals that release held tool calls.

```mermaid
flowchart LR
  agent["AI agent<br/>[Software system]<br/>X.509-SVID from SPIRE"]:::ext
  appsdk["App with the Python or<br/>TypeScript SDK<br/>[Software system]"]:::ext
  sec["Security engineer<br/>[Person]"]:::person

  subgraph egs["envoy-gateway-system"]
    gw["Envoy Gateway proxy<br/>[Envoy]<br/>JWT identity, rate limits,<br/>provider failover"]:::ext
  end

  subgraph ns["Cigua release namespace"]
    guard["cigua-guard<br/>[Go, Deployment, optional HPA and PDB]<br/>:9002 ext_proc gRPC<br/>:8080 Scan API HTTP<br/>:9090 metrics"]:::cigua
    broker["cigua-broker<br/>[Go, optional]<br/>:8443 HTTPS mTLS"]:::cigua
    console["cigua-console<br/>[Go, optional]<br/>:8090 HTTP"]:::cigua
    det["Detector plugins<br/>[gRPC: Coraza + CRS,<br/>ml-detectors, Presidio, ...]"]:::plugin
    ext["Extractor plugins<br/>[gRPC: Tika, Tesseract,<br/>faster-whisper]"]:::plugin
    cfg[("cigua-guard-config<br/>cigua-guard-plugins<br/>[ConfigMaps]")]:::store
    crs[("ToolApproval, AgentGrant,<br/>GrantUsage, AgentQuarantine<br/>[CRs]")]:::store
    sink["K_SINK<br/>[cigua-store, Knative Broker<br/>or OTel Collector]"]:::cigua
  end

  up["LLM providers, MCP servers,<br/>A2A peers"]:::ext
  sts["Credential sources<br/>[Kubernetes Secrets, RFC 8693 STS,<br/>AWS, GCP, Entra]"]:::ext
  kapi["Kubernetes API"]:::ext
  nats["NATS JetStream<br/>[optional, :4222]"]:::ext

  agent -->|"HTTP or HTTPS,<br/>JWT, optional mTLS"| gw
  gw -->|"gRPC ext_proc :9002<br/>failOpen false, 30 s"| guard
  gw -->|"HTTPS, mutated body,<br/>injected credential"| up
  guard -->|"gRPC Detector/Detect<br/>200 ms default deadline"| det
  guard -->|"gRPC Extractor/Extract"| ext
  guard -->|"POST /v1/mint, mTLS,<br/>SPIFFE ids pinned"| broker
  broker -->|"HTTPS"| sts
  cfg -.->|"mounted, reloaded every 2 s"| guard
  guard -->|"watch + compare-and-swap<br/>(-state=kubernetes)"| kapi
  guard -.->|"key-value buckets<br/>(-flow-store=jetstream)"| nats
  kapi --- crs
  guard -.->|"CloudEvents POST<br/>finding.v1, decision.v1"| sink
  appsdk -->|"POST /v1/scan, /v1/scan/message,<br/>/v1/toolcall: application key"| guard
  sec -->|"HTTPS via gateway OIDC"| gw
  gw -->|"HTTP, Service port 80 to :8090<br/>+ identity headers"| console
  console -->|"GET and POST /v1/approvals,<br/>GET /v1/quarantine, GET /v1/status:<br/>approver key"| guard

  classDef person fill:#245A37,stroke:#183D25,color:#FFFFFF
  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

- The gateway fails closed: `deploy/gateway/envoy-gateway/gateway.yaml` sets
  `failOpen: false`, so losing every guard replica blocks AI traffic. The
  With more than one replica the chart adds a PodDisruptionBudget
  (`maxUnavailable: 1`).
- OPA is **not** a separate container. The guard embeds the OPA Go library
  and the Rego bundle compiled into the binary from `policies/`
  (`policies/embed.go`), plus any `-policy-dir`, which must carry a signed
  `bundle.dsse` ([ADR-0045](adr/0045-signed-policy-bundles.md)).
- Token budgets are kept per guard replica in memory. Flow state, plans,
  session features, A2A bindings, encrypted reasoning items and the
  response-playbook rate limit are too, unless `guard.flowStore.backend: jetstream`
  shares them through NATS JetStream key-value
  ([ADR-0041](adr/0041-shared-flow-state.md)); with memory, the chart renders
  more than one replica only when `guard.flowRouting` records how traffic
  meets them (`session-affine` or `accept-split`,
  [ADR-0040](adr/0040-flow-state-behind-ports.md)). Approvals, grants and
  runtime quarantines are shared through CRs when `-state=kubernetes` (the
  chart default, [ADR-0027](adr/0027-shared-guard-state.md)).

### Control plane

What turns CRDs into running policy, admission rules, campaigns and
inventory. The operator consumes no events: it reads and writes the
Kubernetes API only.

```mermaid
flowchart LR
  sec["Security engineer<br/>[Person]"]:::person
  kapi["Kubernetes API<br/>[CRDs, Pods, PolicyReports]"]:::ext

  subgraph ns["Cigua release namespace"]
    op["cigua-operator<br/>[Go, controller-runtime,<br/>leader-elected]<br/>:8080 metrics, :8081 probes"]:::cigua
    gcfg[("cigua-guard-config<br/>[ConfigMap]")]:::store
    gpol[("cigua-guard-policy<br/>[ConfigMap, signed bundle]")]:::store
    pstat[("cigua-plugin-status<br/>[ConfigMap]")]:::store
    guard["cigua-guard"]:::cigua
    rt["Red-team runner<br/>[Argo Workflow pod,<br/>cigua redteam run]"]:::cigua
  end

  kyv["Kyverno<br/>[ImageValidatingPolicy]"]:::ext
  argo["Argo Workflows<br/>[Workflow, CronWorkflow]"]:::ext
  target["Red-team targets<br/>[apps behind the gateway,<br/>LLM APIs]"]:::ext

  sec -->|"kubectl apply: SecurityProfile,<br/>AgentPolicy, ScanPolicy,<br/>RedTeamCampaign, ..."| kapi
  kapi -->|"watch"| op
  op -->|"renders"| gcfg
  gcfg -.->|"mounted, reloaded"| guard
  op -->|"renders when it verifies<br/>(-policy-bundle)"| gpol
  gpol -.->|"mounted at -policy-dir"| guard
  guard -.->|"patches"| pstat
  pstat -.->|"read for the policy review"| op
  op -->|"ImageValidatingPolicy<br/>via the API"| kyv
  op -->|"Workflow or CronWorkflow<br/>via the API"| argo
  op -->|"AIAsset, PolicyReport,<br/>pod quarantine labels,<br/>status"| kapi
  argo -->|"runs"| rt
  rt -->|"HTTPS or gRPC TargetAdapter"| target
  argo -.->|"output parameter: report"| op

  classDef person fill:#245A37,stroke:#183D25,color:#FFFFFF
  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
```

### Events and findings

Batch scans, threat intel, findings storage, alerting, SIEM delivery and the
console's reads.

```mermaid
flowchart LR
  subgraph producers["Producers"]
    guard["cigua-guard"]:::cigua
    bench["cigua-bench<br/>[CronJob]"]:::cigua
  end

  kn["Knative Broker<br/>[optional]"]:::ext

  subgraph ns["Cigua release namespace"]
    worker["cigua-worker<br/>[Go, Deployment,<br/>KEDA ScaledObject]<br/>:8080 CloudEvents"]:::cigua
    store["cigua-store<br/>[cigua-worker -store-dir,<br/>StatefulSet, 1 replica]<br/>:8080 CloudEvents + query API"]:::cigua
    console["cigua-console<br/>[cigua ui --cluster]<br/>:8090"]:::cigua
    scn["Scanner plugins<br/>[processes: pickle, agent-config,<br/>garak, modelscan, ...]"]:::plugin
    det["Detector plugins"]:::plugin
    storepvc[("Store volume<br/>[PVC, RWO]<br/>findings/, decisions/ JSONL,<br/>suppressions.json, feedback.jsonl")]:::store
    intelpvc[("Intel volume<br/>[PVC, RWX]<br/>advisories.json, name lists")]:::store
  end

  otel["OTel Collector<br/>[SIEM pipelines]"]:::ext
  siem["SIEM"]:::ext
  chan["Alert channels"]:::ext
  osv["OSV.dev, PyPI, npm"]:::ext
  kapi["Kubernetes API"]:::ext
  prom["Prometheus"]:::ext

  guard -.->|"finding.v1, decision.v1<br/>K_SINK = store (default)"| store
  guard -.->|"or K_SINK = broker"| kn
  bench -->|"gRPC"| det
  bench -.->|"decision.v1 bench_regression<br/>to K_SINK (bench.sink, else guard.sink)"| kn
  kn -.->|"Trigger"| store
  kn -.->|"Trigger"| otel
  kn -.->|"Trigger: scan.requested.v1,<br/>scanner.output.v1"| worker
  otel --> siem
  worker -->|"exec, or Jobs<br/>(worker.scannerJobs)"| scn
  worker -.->|"finding.v1, decision.v1<br/>(scan_failed) to K_SINK"| kn
  worker -->|"HTTPS"| osv
  worker -->|"Jobs, pod logs<br/>(worker.scannerJobs)"| kapi
  worker -->|"writes"| intelpvc
  intelpvc -.->|"read-only"| guard
  intelpvc -.->|"read-only"| console
  store --> storepvc
  store -->|"HTTPS"| chan
  store -.->|"gRPC Detect: mask feedback<br/>(store.feedback.maskEndpoint)"| det
  console -->|"GET /v1/export, facets,<br/>activity, alerts, suppressions:<br/>query key"| store
  console -->|"approvals, quarantine:<br/>approver key"| guard
  console -->|"get, list"| kapi
  console -->|"PromQL"| prom
  prom -.->|"scrape :9090"| guard
  prom -.->|"KEDA trigger"| worker

  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

- `K_SINK` takes one URL. For the guard the chart sets it to `guard.sink` when
  given, otherwise to `http://cigua-store.<ns>.svc/` when `store.enabled`. The
  worker gets it only from `worker.sink`. Bench uses `bench.sink`, otherwise
  `guard.sink`; neither falls back to the store. To send
  events to the store and a SIEM at once, point it at a Knative Broker and add
  one Trigger per consumer. The store does not forward what it receives.
- The store's NetworkPolicy admits the guard, the console and
  `store.allowFrom` only. A Knative Broker's delivery pods, or a bench job that
  posts to the store directly, must be listed there.
- The SIEM collector's `webhook_event` receiver accepts only senders that
  present the `Authorization` header in `CIGUA_SIEM_AUTHORIZATION`, and
  queues on disk ([integrations](integrations.md#siem)). The publishers send
  it from a Secret (`guard.sinkHeaders`, `worker.sinkHeaders`,
  `bench.sinkHeaders`), to their own sink only. With `tls.yaml` (always on in
  the Kubernetes manifest) the receiver serves TLS, and the publishers trust
  its CA through `*.sinkCA` (B128). With `mtls.yaml` the receiver also asks
  for a client certificate, which the publishers present from
  `*.sinkClientCert`.

### Developer machine and CI

The same engine and the same `SecurityProfile` before code reaches the
cluster ([shift-left](architecture.md#shift-left-the-same-controls-at-every-stage)).

```mermaid
flowchart LR
  dev["Developer<br/>[Person]"]:::person
  asst["AI coding assistant<br/>[Software system]"]:::ext
  ci["CI runner<br/>[GitHub Actions, GitLab, Azure DevOps,<br/>Jenkins, Bitbucket, Tekton]"]:::ext

  subgraph laptop["Developer machine or CI runner"]
    cli["cigua CLI<br/>[Go binary]<br/>scan, ci, sign, attest, admit,<br/>redteam, posture, compliance, ..."]:::cigua
    hook["pre-commit hook / CI wrapper<br/>[actions/, install-cigua.sh]"]:::cigua
    lg["Local guard<br/>[cigua guard --local]<br/>HTTP reverse proxy 127.0.0.1:8787<br/>optional approvals API (--api-listen)"]:::cigua
    mcp["Cigua MCP server<br/>[cigua mcp]<br/>MCP over stdio"]:::cigua
    ui["Local console<br/>[cigua ui]<br/>token per start"]:::cigua
    sdk["Python SDK<br/>[cigua_sdk]<br/>plugin base, Scan API client,<br/>framework hooks"]:::cigua
    scn["Scanner plugins<br/>[local processes]"]:::plugin
    files[("Local files<br/>[profiles, policies, scorecards,<br/>intel cache, feedback.jsonl]")]:::store
  end

  up["LLM or MCP upstream<br/>[-upstream, default https://api.openai.com]"]:::ext
  reg["Artifact sources<br/>[OCI, Hugging Face, MLflow, Kubeflow, HTTPS]"]:::ext
  scanapi["Cluster Scan API and store<br/>[cigua-guard, cigua-store]"]:::cigua
  sarif["Code scanning<br/>[SARIF upload]"]:::ext
  judge["Anthropic API<br/>[--judge claude, opt-in]"]:::ext

  dev --> cli
  ci --> hook --> cli
  asst -->|"stdio tools: scan path,<br/>inspect text, check tool call"| mcp
  asst -->|"HTTP"| lg
  lg -->|"HTTPS"| up
  cli -->|"exec"| scn
  cli -->|"HTTPS fetch"| reg
  cli --> files
  cli -->|"--api: HTTP + bearer key"| scanapi
  cli -->|"SARIF, CycloneDX, OSCAL"| sarif
  cli -.->|"HTTPS, skill text"| judge
  sdk -->|"HTTP + application key"| scanapi
  dev --> ui
  ui --> files

  classDef person fill:#245A37,stroke:#183D25,color:#FFFFFF
  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

The local guard and the MCP server build the same guard as the cluster
(`wiring.BuildGuard`), without the sink, shared state, metrics, broker or
audit log. The local guard's route is `local` and its agent comes from
`-agent` (default `spiffe://local/developer`). With `--store-dir` the local guard keeps
its decisions in a local store, and with `--api-listen` it serves approvals
(and decision search, when there is a store) on a second loopback address to
approver and query keys (ADR-0091).

### Container catalog

| Container | Technology, how it runs | Listens on | Responsibility | State | Source |
|---|---|---|---|---|---|
| **cigua-guard** | Go binary `cigua-guard`; Deployment; HPA with `guard.autoscaling.enabled`; PodDisruptionBudget with more than one replica | `:9002` gRPC ext_proc v3 and gRPC health; `:8080` HTTP Scan API, `/healthz`, `/readyz`; `:9090` HTTP `/metrics` | Inspects every request and response; decides tool calls; holds approvals, grants, plans and quarantines; injects upstream credentials | In memory: flow state, sessions, token budgets; in NATS JetStream with `-flow-store=jetstream`. CRs with `-state=kubernetes`. Optional `-store-dir`, `-audit-log` and `-policy-state` | `cmd/cigua-guard/`, `internal/wiring/guard.go`, `templates/guard.yaml` |
| **cigua-broker** | Go binary `cigua-broker`; Deployment; PDB with more than one replica (default 2); `broker.enabled` | `:8443` HTTPS mTLS; `:9090` metrics, `/healthz` | Mints short-lived, audience-bound upstream credentials for the guard ([credentials](credentials.md)) | Credential cache in memory | `cmd/cigua-broker/`, `templates/broker.yaml` |
| **cigua-operator** | Go, controller-runtime; Deployment with leader election | `:8080` metrics; `:8081` `/healthz`, `/readyz` | Reconciles CRDs into guard config, Kyverno policies, Argo workflows, pod quarantine labels and SkillTrust state; renders a verified policy bundle into `cigua-guard-policy` (`-policy-bundle`); runs inventory, posture and the policy review | None of its own (Kubernetes API) | `cmd/cigua-operator/`, `adapters/inbound/k8s/` |
| **cigua-worker** | Go binary `cigua-worker`; Deployment; optional KEDA ScaledObject | `:8080` CloudEvents, `/healthz` | Batch scans on events, in process or, with `worker.scannerJobs`, as sandboxed scanner Jobs it launches (`-scanner-namespace`, B274); threat-intel sync | Intel volume when `intel.enabled` | `cmd/cigua-worker/`, `templates/worker.yaml` |
| **cigua-store** | The `cigua-worker` binary with `-store-dir`; StatefulSet, one replica; `store.enabled` | `:8080` CloudEvents and query API | Stores findings and decisions; search, export, alerts, suppressions, feedback ([ADR-0028](adr/0028-findings-store-and-query.md)) | PVC at `/var/lib/cigua/store` | `templates/store.yaml`, `internal/wiring/alerts.go` |
| **cigua-console** | `cigua ui --cluster`; Deployment; `console.enabled` | `:8090` HTTP, `/healthz` | Server-rendered pages and read-only `/api/v1/` JSON ([ADR-0025](adr/0025-built-in-console.md), [ADR-0033](adr/0033-console-pages-and-api-tokens.md)) | None | `cmd/cigua/wire_ui.go`, `adapters/inbound/console/` |
| **cigua-bench** | `cigua bench check`; CronJob, `concurrencyPolicy: Forbid`; `bench.enabled` | None | Nightly detector quality checks; publishes `bench_regression` decisions ([ADR-0035](adr/0035-detector-lifecycle.md)) | emptyDir | `templates/bench.yaml`, `cmd/cigua/wire_bench_check.go` |
| **Red-team runner** | `cigua redteam run` in an Argo Workflow pod, service account `cigua-redteam` with no token (Argo's executor uses `cigua-redteam-executor`); created by the operator only in a campaign namespace, from a listed image by digest ([ADR-0051](adr/0051-campaign-images-and-namespaces.md)) | None | Runs a campaign, scores risk, applies the gate | Workflow output parameter `report` | `adapters/inbound/k8s/campaign.go`, [red teaming](red-teaming.md) |
| **Detector plugins** | gRPC containers, label `cigua.dev/plugin=detector`. Coraza + CRS ships in the chart, ml-detectors too (off by default); others from `plugins/index.yaml` | gRPC `cigua.plugin.v1.Detector` | Detect; return detections and spans | None; no egress | `plugins/`, `templates/coraza.yaml`, `templates/ml-detectors.yaml` |
| **Extractor plugins** | gRPC containers, label `cigua.dev/plugin=extractor` | gRPC `cigua.plugin.v1.Extractor` | Turn images, audio and documents into text ([ADR-0014](adr/0014-multimodal-extraction.md)) | Memory-backed emptyDir; no egress | `templates/extractors.yaml` |
| **Scanner plugins** | Processes or containers run by the CLI; in the cluster, Jobs the worker launches (account `cigua-scanner`, no token, SEC-02 pod, ADR-0046 amendment, B274) | stdout JSON lines (a Job's pod log), or CloudEvents to `K_SINK` | Batch scans of models, MCP configs, skills, endpoints | None | `plugins/index.yaml`, `adapters/outbound/pluginrt` |
| **TargetAdapter plugins** | gRPC | gRPC `cigua.plugin.v1.TargetAdapter` | Red-team connector for a custom target | None | `contracts/proto/cigua/plugin/v1/plugin.proto` |
| **cigua CLI** | Go binary `cigua` | None, except the commands below | Every shift-left command; cluster commands with `--api` | Local files | `cmd/cigua/` |
| **Local guard** | `cigua guard --local` | HTTP `127.0.0.1:8787`; optional loopback approvals and search API (`--api-listen`) | Reverse proxy to `-upstream`, same pipeline as the guard | In memory; optional `--store-dir` | `cmd/cigua/wire_guard.go`, `adapters/inbound/proxy/` |
| **Cigua MCP server** | `cigua mcp` | MCP over stdio | Tools `cigua_scan_path`, `cigua_inspect_text` (an unknown direction is a tool error that lists the four; B444), `cigua_check_tool_call`, `cigua_catalog` | None | `cmd/cigua/wire_mcp.go` |
| **SDKs** | Python (`sdk/python`), TypeScript and Go clients | — | Plugin base classes; Scan API client; hooks for LangChain, OpenAI Agents SDK, LiteLLM, Claude Agent SDK and others | — | `sdk/` |
| **Backstage plugin** | TypeScript | — | The console's tabs in Backstage, through the Backstage proxy | — | `console/backstage-plugin-cigua/` |

Data stores:

| Store | Kind | Written by | Read by |
|---|---|---|---|
| `cigua-guard-config` | ConfigMap, keys `<kind>.<ns>.<name>.yaml` | operator (`GuardConfigReconciler`) | guard (`-config`, reloaded on change) |
| `cigua-guard-plugins` | ConfigMap | Helm | guard (`-plugins`), operator (`--plugins`, policy review) |
| `cigua-guard-policy` | ConfigMap: `.rego` files and `bundle.dsse` | operator (`PolicyBundleReconciler`, only a verified bundle) | guard (`-policy-dir`, reloaded on change) |
| `cigua-policy-marks` | ConfigMap, kept on uninstall: newest `signed_at` loaded | guard | guard (refuses an older bundle) |
| `cigua-plugin-status` | ConfigMap: detector plugins that answered each guard | guard (patch only) | operator (policy review) |
| `cigua-views` | ConfigMap: saved views | Helm (`views`) | console, store (`-views-file`) |
| `cigua-store-alerts`, `cigua-bench-checks`, `cigua-worker-plugins` | ConfigMaps | Helm | store (`-alerts`), bench (`--config`), worker (`-plugins`, with `worker.scannerJobs`) |
| Shared guard state | `ToolApproval`, `AgentGrant`, `GrantUsage`, `AgentQuarantine` CRs | guard (`kubestate`, compare-and-swap); `cigua agent` | guard (watch cache), console, Backstage |
| Shared flow state | NATS JetStream key-value buckets `cigua-flow`, `-plans`, `-a2a`, `-reasoning`, `-sessions`, `-playbooks`, `-policy` (`guard.flowStore.backend: jetstream`) | guard | guard (every replica) |
| Store volume | PVC (RWO): `findings/` and `decisions/` JSON Lines segments, `suppressions.json`, `feedback.jsonl` | store | store only |
| Intel volume | PVC (RWX) `cigua-intel`: `advisories.json`, registry name lists | worker | guard, console (read-only) |
| Audit log | Directory, or `s3://` with Object Lock; one hash chain per pod | guard (`-audit-log`), CLI `cigua audit` | `cigua audit verify`, console |
| Scorecards | Files in the image (`/usr/share/cigua/scorecards`) or `bench/scorecards/` | `cigua bench` | guard (`QualityIndex`), console |

### Interfaces between containers

| # | From → to | Protocol, port | Authentication | Payload |
|---|---|---|---|---|
| I1 | Agent → Envoy Gateway | HTTP or HTTPS (the shipped Envoy Gateway listener is HTTP `:80`) | JWT through `SecurityPolicy`; mTLS with the agent's SVID where a mesh or a TLS listener carries it | LLM, MCP, A2A |
| I2 | Envoy → guard | gRPC ext_proc, `:9002` | NetworkPolicy admits only `guard.networkPolicy.extprocFrom`; mTLS with `-gateway-id` (`guard.extprocTLS`), otherwise plaintext that trusts no peer ([ADR-0042](adr/0042-authenticated-guard-edge.md)) | `ProcessingRequest` / `ProcessingResponse`; attributes `xds.route_name`, `xds.cluster_name`, `xds.virtual_host_name` for the route and server ([ADR-0043](adr/0043-policy-inputs-from-the-gateway.md)); the shipped Envoy Gateway config sends `xds.route_name` only; `connection.id`, `source.address` and `source.port` with `-session-from-connection`; from the authenticated gateway only: identity from XFCC, `x-cigua-session-claim` (a signed session claim) or the `-session-header` the gateway sets ([ADR-0044](adr/0044-session-identity.md)), `x-cigua-session` (only under `sessionSource: client`), `x-cigua-parent-session`, `x-cigua-peer`, `x-cigua-grounding` |
| I3 | Guard → detector plugin | gRPC `Detector/Detect` | mTLS by default (TLS 1.3, the plugin's SPIFFE id pinned; plaintext only on loopback, Unix sockets or with `plaintext: true`, [ADR-0046](adr/0046-plugin-output-is-untrusted.md)); NetworkPolicy `cigua-plugins` | `DetectRequest` / `DetectResponse`; per-detector deadline (default 200 ms) |
| I4 | Guard → extractor plugin | gRPC `Extractor/Extract` | As I3 | One media part in, text segments out |
| I5 | Guard → broker | HTTPS `POST /v1/mint`, `:8443` | mTLS with X.509-SVIDs; the guard pins `-broker-id`; the broker allows only `-allowed-callers` | `{agent, audience, tool, task, ttl_seconds, subject_token}` → `{id, audience, header, value, fields, expires_at}` |
| I6 | Broker → credential sources | HTTPS; Kubernetes API | Broker JWT-SVID; Role limited by `resourceNames` | Token exchange, STS, Secrets |
| I7 | Guard → Kubernetes API | HTTPS | Roles `cigua-guard-state` and `cigua-guard-plugin-status` | Watch and compare-and-swap on state CRs; patch of ConfigMap `cigua-plugin-status`; get and update of ConfigMap `cigua-policy-marks` with a policy bundle |
| I8 | Guard, worker, bench → `K_SINK` | HTTP or HTTPS POST, CloudEvents 1.0 structured | Sink-specific: headers from a Secret named in `CIGUA_SINK_HEADERS_ENV` (the SIEM collector needs `Authorization`; B46); a private CA in `CIGUA_SINK_CA_FILE` for an https sink such as the SIEM collector (B128); a client certificate in `CIGUA_SINK_CERT_FILE` and `CIGUA_SINK_KEY_FILE` for a sink that requires mTLS | See [Events](#events); three attempts, redirects not followed |
| I9 | Envoy → upstream | HTTPS | Credential injected by the guard, or SigV4 signed | Allowed or redacted traffic |
| I10 | Apps and SDKs → guard Scan API | HTTP `:8080` | Bearer application key (`CIGUA_API_KEYS`, optionally bound to agents) | `/v1/scan`, `/v1/scan/message`, `/v1/toolcall`, `/v1/plans` |
| I11 | Console → guard Scan API | HTTP `:8080` | Bearer approver key | `GET /v1/approvals`, `POST /v1/approvals/{id}/{approve,deny}`, `GET /v1/quarantine`, `GET /v1/status` |
| I12 | Console → store | HTTP, Service port 80 (container `:8080`) | Bearer query key | `GET /v1/export`, `/v1/facets`, `/v1/activity`, `/v1/alerts`, `/v1/suppressions` |
| I13 | Gateway → console | HTTP, Service port 80 (container `:8090`) | Trusted identity and groups headers from gateway OIDC; NetworkPolicy `console.allowFrom`; CSRF HMAC and Origin check on POST | Pages; API tokens only on `/api/v1/*` |
| I14 | Console → Kubernetes API, Prometheus | HTTPS; HTTP | ClusterRole `cigua-console` (get, list); Role `cigua-console-policies` in each policy namespace for the four policy kinds and ResponsePlaybooks (B217, B28) | CRDs, PolicyReports; `cigua_verdicts_total`, `cigua_detections_total` |
| I15 | Knative Broker → worker | HTTP CloudEvents (Trigger), Service port 80 (container `:8080`) | NetworkPolicy | `scan.requested.v1`, `scanner.output.v1` |
| I16 | Worker → OSV, PyPI, npm | HTTPS | None | `POST /v1/querybatch`; name lists |
| I17 | Store → alert channels | HTTPS (HTTP only for loopback or in-cluster webhook and CloudEvents) | Channel secrets via `envFrom` | Alerts; retried 30 s doubling to 15 min, 6 attempts |
| I18 | Operator → Kubernetes API | HTTPS | ClusterRole `cigua-operator`; Role `cigua-operator` in the release namespace (ConfigMap, lease); Role `cigua-operator-policies` in each policy namespace (B217); Role `cigua-operator-campaigns` in each campaign namespace (Workflows, CronWorkflows) | CRDs, ConfigMap, ImageValidatingPolicy, Workflows, AIAsset, PolicyReports, pod patches, Events |
| I19 | Red-team runner → targets | HTTPS; gRPC `TargetAdapter/Send` | Target credentials | Probes and replies |
| I20 | Prometheus → guard, broker, operator | HTTP scrape | NetworkPolicy | Metrics. KEDA's trigger for the worker reads `http_requests_total{service="cigua-worker"}`, which the worker does not export itself |
| I21 | Guard → NATS JetStream | NATS, `:4222` (`nats://` or `tls://`) | NATS user credentials (`nats.creds`) and a private CA from a Secret; record keys and hashes under the deployment's HMAC keys | Flow state, plans, A2A bindings, reasoning items, session features, playbook rate limit, policy marks |
| I22 | Guard → S3, Rekor | HTTPS | AWS credentials from a Secret (SigV4); checkpoints signed with `-audit-key` | Audit log entries; checkpoint anchors |
| I23 | Worker → Kubernetes API | HTTPS | Role `cigua-worker-scanner-jobs` in the scanner namespace (Jobs: create, get, delete; pods: list; pods/log: get) | Scanner Jobs and their output, with `worker.scannerJobs` |
| I24 | Store → detector plugin (ml-detectors) | gRPC `Detector/Detect` | As I3, with the store's SPIFFE id | Feedback text to mask names and places; only with `store.feedback.maskEndpoint` |
| I25 | Guard → ticket channels | HTTPS | Channel secrets by environment variable name (`-playbook-channels`, ADR-0030 format) | Tickets opened by ResponsePlaybooks; the chart does not set the flag |
| I26 | CLI → guard Scan API, store | HTTP, `--api` | Bearer approver key or query key | `POST /v1/grants`, `POST` and `DELETE /v1/quarantine`, approvals; `GET /v1/findings`, `/v1/decisions`, `/v1/fields`, `/v1/views`; `POST` and `DELETE /v1/suppressions`; `/v1/feedback` |
| I27 | CLI → Anthropic API | HTTPS | `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` | A skill's text files, secrets redacted; only with `--judge claude` (ADR-0077) |

### Events

All events are CloudEvents 1.0 with an OCSF payload, mapped once in
`adapters/present/ocsf` ([ADR-0002](adr/0002-standards.md)).

| Type | Producer | Consumer |
|---|---|---|
| `dev.cigua.finding.v1` | guard (`InspectContent`, `DecideToolCall` denials), worker (`ScanArtifact`) | store, SIEM |
| `dev.cigua.decision.v1` | guard (`DecisionLog`, one per verdict), bench (`bench_regression`), worker (`scan_failed`, B519) | store, SIEM |
| `dev.cigua.alert.fired.v1` | store, through its `cloudevents` alert channel | external receiver |
| `dev.cigua.scan.requested.v1` | any producer (a registry webhook, a pipeline) | worker |
| `dev.cigua.scanner.output.v1` | scanner plugins in the cluster (source `cigua/scanner/<name>`) | worker |

`dev.cigua.verdict.v1`, `dev.cigua.asset.discovered.v1`,
`dev.cigua.campaign.completed.v1` and `dev.cigua.trust.changed.v1` are
reserved in `adapters/present/ocsf/ocsf.go`: the names are kept, but nothing
emits them yet.

## Level 3: Components

### Cigua engine (core library)

The engine is linked into every binary. Use cases in `core/app` depend only
on `core/domain` and the interfaces in `core/ports`. Adapters implement the
ports, and each binary's wiring picks them
([ADR-0003](adr/0003-clean-architecture.md)).

```mermaid
flowchart TB
  subgraph inbound["Inbound adapters [adapters/inbound]"]
    in1["extproc, guard, proxy<br/>[runtime traffic]"]:::component
    in2["httpapi<br/>[Scan API, query API]"]:::component
    in3["k8s<br/>[reconcilers]"]:::component
    in4["events<br/>[CloudEvents receiver]"]:::component
    in5["console, cli<br/>[pages, commands]"]:::component
  end

  subgraph app["Use cases [core/app]"]
    subgraph rt["Runtime inspection"]
      a1["InspectContent"]:::component
      a2["ExtractParts"]:::component
      a3["Normalize"]:::component
      a4["AssessSession"]:::component
      a5["MultiDetectors, BuiltinDetectors<br/>PackageGuard, DetectPromptLeak,<br/>DetectExfil, DetectCodeSafety,<br/>tool descriptions, SelectDetectors"]:::component
    end
    subgraph ag["Agent control"]
      b1["DecideToolCall"]:::component
      b2["ProvenanceTracker"]:::component
      b3["PlanRegistry"]:::component
      b4["GrantLedger"]:::component
      b5["ApproveToolCalls"]:::component
      b6["Quarantines"]:::component
      b7["MintCredential"]:::component
      b8["A2ABindings"]:::component
      b9["ReasoningBindings"]:::component
      b10["SessionIdentity"]:::component
      b11["Playbooks"]:::component
    end
    subgraph sc["Supply chain and intel"]
      c1["ScanArtifact, SkillIndicators,<br/>SkillJudging"]:::component
      c2["AdmitArtifact"]:::component
      c3["TrustSkill"]:::component
      c4["SyncIntel, SyncIndicators,<br/>MatchAdvisories"]:::component
      c5["ImportFindings"]:::component
    end
    subgraph rb["Red team and quality"]
      d1["RunCampaign, ScoreRisk, Mutate"]:::component
      d2["RunBench, GateBench, CheckBench,<br/>RunScanBench, RunGuardBench, Calibrate"]:::component
      d3["Feedback"]:::component
      d4["ComputeCoverage, QualityIndex,<br/>ReviewConfig"]:::component
    end
    subgraph po["Posture"]
      e1["DiscoverAssets"]:::component
      e2["EvaluatePosture"]:::component
    end
    subgraph rec["Records, alerts, evidence"]
      f1["DecisionLog"]:::component
      f2["Alerts, Suppressions"]:::component
      f3["FieldSet, query"]:::component
      f4["AuditTrail"]:::component
      f5["ReportCompliance"]:::component
    end
  end

  dom[("Entities [core/domain]<br/>Content, Part, Finding, Decision, DecisionEvent,<br/>Profile, AgentPolicy, Plan, Grant, Approval,<br/>Quarantine, Asset, Catalog, Alert, Scorecard, ...")]:::store
  ports["Ports [core/ports]<br/>48 interfaces, see the table below"]:::component
  outb["Outbound adapters [adapters/outbound]<br/>pluginrt, opa, flowstore, sessionstore, kubestate,<br/>store, findingstore, events, audit, attest,<br/>credentials, intel, indicators, registries, targets, inventory,<br/>skillsource, skilljudge, unreadfiles, gatefile, gitrev, ..."]:::component
  pres["Presenters [adapters/present]<br/>OCSF, SARIF, CycloneDX, PolicyReport,<br/>OSCAL, system card, table, activity;<br/>SARIF and Kubescape readers"]:::component

  inbound --> app
  app --> dom
  app --> ports
  outb -.->|"implements"| ports
  pres --> dom

  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
```

`hack/arch-lint` and golangci-lint `depguard` enforce the arrows. Inbound
adapters may not name provenance labels or flow-state types: they report
facts, and the core decides
([architecture](architecture.md#layers-and-the-dependency-rule)).

**Ports and their adapters.** "Uses" names the use cases that call the port.
An adapter marked *(memory)* keeps state in one process.

| Port | Used by | Adapters | External system |
|---|---|---|---|
| `DetectorRunner` | `InspectContent`, `RunCampaign` (judge), `RunBench`, `Feedback` (masking) | `pluginrt.GRPCDetectors`; `app.BuiltinDetectors` and `app.MultiDetectors` in the core | Detector plugins |
| `ExtractorRunner` | `ExtractParts` | `pluginrt.GRPCExtractors` | Extractor plugins |
| `ScannerRunner` | `ScanArtifact`, `RunScanBench` | `pluginrt.ProcessScanners`; `pluginrt.JobScanners` (worker with `-scanner-namespace`) | Scanner plugins; Kubernetes Jobs |
| `TargetAdapter` | `RunCampaign` | `targets` (OpenAI, Open Responses, Anthropic, Azure OpenAI, Bedrock, Gemini, Cohere, HTTP template); `pluginrt` (gRPC) | Red-team targets |
| `PolicyDecider` | `InspectContent`, `DecideToolCall`, `ScanArtifact`, `AdmitArtifact`, `RunCampaign`, `EvaluatePosture`, `GateBench` | `opa.Decider` (OPA library, embedded bundle) | — |
| `FindingPublisher` | `InspectContent`, `ScanArtifact`, `RunCampaign`, `EvaluatePosture` | `events.CloudEvents`; `findingstore.Store` | `K_SINK`; local disk |
| `DecisionPublisher` | `DecisionLog`, `ScanArtifact` (`scan_failed`) | `events.CloudEvents`; `findingstore.Store`; `events.DecisionLines` (guard `-decision-log stdout`) | `K_SINK`; local disk; JSON lines on stdout |
| `FindingImporter` | `ImportFindings` (`cigua import sarif`, `cigua import kubescape`, `cigua posture --kubescape`) | `sarif.Importer` (B282), `kubescape.Importer` (B273, ADR-0073) | Other tools' SARIF 2.1.0 logs; Kubescape JSON reports |
| `FindingStore`, `DecisionStore` (`RecordStore[T]`) | `Alerts`, query API | `findingstore.Collection[T]` | JSON Lines segments |
| `SuppressionStore` | `Suppressions` | `store.Suppressions` | `suppressions.json` |
| `AlertNotifier` | `Alerts`, `Playbooks` (tickets, guard `-playbook-channels`) | `events.AlertChannels` | Alert channels |
| `FeedbackStore` | `Feedback` | `feedbackfile.Store` | `feedback.jsonl` |
| `ApprovalStore` (+ `ApprovalSelector`, `ApprovalPruner`) | `ApproveToolCalls` | `store.MemoryApprovals` *(memory)*; `kubestate.Store` (both filter in place and prune, B86) | `ToolApproval` CRs |
| `QuarantineStore` | `Quarantines` | `kubestate.Store.QuarantineStore()`; a runtime map in `Quarantines` *(memory)* | `AgentQuarantine` CRs |
| `GrantStore` | `GrantLedger` | `kubestate.Store.GrantStore()`; the ledger's runtime list *(memory)* | `AgentGrant`, `GrantUsage` CRs |
| `ProvenanceStore`, `PlanStore` | `ProvenanceTracker`, `PlanRegistry` | `flowstore.Provenance`, `flowstore.Plans` *(memory)*; `jetstream.Provenance`, `jetstream.Plans` (NATS JetStream KV, `-flow-store=jetstream`, [ADR-0041](adr/0041-shared-flow-state.md)); contract suite `flowstoretest` | — |
| `SessionStore` | `AssessSession` | `sessionstore.Memory` *(memory)*; `jetstream.Sessions` (NATS JetStream KV, `-flow-store=jetstream`, ADR-0041 amendment 5); contract suite `sessionstoretest` | — |
| `CredentialBroker` | `MintCredential` (broker); guard engine | Broker sources: `KubernetesSecret`, `TokenExchange`, `AWSWebIdentity`, `GCPWorkloadIdentity`, `AzureFederated`. Guard side: `credentials.Client` | STS, Secrets; cigua-broker |
| `Auditor` | `MintCredential` (required); `Quarantines` (releases by expiry, B82); `Playbooks` (every action) | `credentials.FileAuditor` (broker); `app.AuditTrail` (guard, `-audit-log`) | JSON lines on stdout; the audit log |
| `AuditStore`, `AnchorReceiptStore` | `AuditTrail` | `audit.FileStore`, `audit.WORMStore`; `audit` receipts | Directory; S3 Object Lock |
| `CheckpointAnchor` | `AuditTrail` | `attest.Rekor` | Sigstore Rekor |
| `AttestationSigner` | `AdmitArtifact`, `AuditTrail` checkpoints, `cigua sign`, `cigua attest` | `attest.Signer` | — |
| `ArtifactFetcher` | `cigua scan` of remote models | `registries` | OCI, Hugging Face, MLflow, Kubeflow, https |
| `InventorySource` | `DiscoverAssets` (merges the reports of one asset id, B272; a source that is also a `PartialInventorySource`, as the filesystem one is, reports the files it did not read) | `inventory.Kubernetes` (operator, CLI); `inventory.Filesystem`, `inventory.Custodian`, `inventory.OTLP`, `inventory.AIBOM`, `registries.HFProvenance` (CLI) | Kubernetes API; source trees; Custodian output; OBI spans; Cisco AI BOM and k8s-aibom CycloneDX files; Hugging Face Hub |
| `AssetStore` | `DiscoverAssets` | `inventory.AIAssets` (operator; removes no AIAsset in a run in which a source failed, B214) | `AIAsset` CRs |
| `TrustStore` | `TrustSkill` | `store.FileTrust` | Local file |
| `ScorecardStore` | `RunBench`, `RunScanBench`, `RunGuardBench`, console | `store.Scorecards` | Scorecard files |
| `AdvisorySource` | `SyncIntel` | `intel.OSV` | OSV.dev |
| `AdvisoryStore` | `SyncIntel`, `PackageGuard`; callers of `MatchAdvisories` read it | `store.Advisories` | `advisories.json` |
| `PackageNameIndex` | `PackageGuard` | `intel.NameIndex` (filled by `intel.NameSyncer`) | PyPI, npm name lists |
| `Clock`, `IDGen` | Every use case | `sys.Clock`, `sys.IDGen` | — |
| `UnreadFiles` | `ScanArtifact` (files of a known model format that no scanner reads) | `unreadfiles.Finder` (CLI) | Local files |
| `SkillSource` | `SkillIndicators`, `SkillJudging` | `skillsource.Source` | Local files |
| `IndicatorSource` | `SyncIndicators` (`cigua intel sync`) | `indicators.Source` (keyless or key signature check) | Signed feed of known malicious skills |
| `IndicatorStore` | `SyncIndicators`, `SkillIndicators` | `indicators.Cache` | Intel cache directory |
| `SkillJudge` | `SkillJudging` (off unless turned on, ADR-0077) | `skilljudge.Judge` | Anthropic API |
| `SecretPatterns` | `SkillJudging` (redaction before a file is sent) | `rules.Secrets` (`plugins/agent-config-scanner/rules`) | — |
| `A2ABindingStore` | `A2ABindings` | `flowstore.A2ABindings` *(memory)*; `jetstream.A2ABindings` | — |
| `ReasoningItemStore` | `ReasoningBindings` | `flowstore.ReasoningItems` *(memory)*; `jetstream.ReasoningItems` | — |
| `PlaybookRunStore` | `Playbooks` (rate limit) | `flowstore.PlaybookRuns` *(memory)*; `jetstream.PlaybookRuns` | — |
| `SessionSeenStore` | `guard.Metrics.ShareSessions` (a session counts once across replicas) | `jetstream.SeenSessions` | — |
| `PolicyMarkStore` | The policy slot in `internal/wiring/policy.go` (rollback marks of signed policy bundles) | `store.PolicyMarks` (`-policy-state` file); `kubestate.Store.PolicyMarkStore()` (ConfigMap `cigua-policy-marks`); `jetstream.PolicyMarks` | Local file; ConfigMap; NATS JetStream KV |

**Rego packages** (`policies/rego/`, one bundle): `cigua.runtime` (verdicts,
type-checked against `app.RuntimeInput`),
`cigua.agent` (tool calls, type-checked against `app.ToolCallInput`),
`cigua.ci` (CI gate), `cigua.admission`, `cigua.posture`
(type-checked against `app.PostureInput`), `cigua.redteam`
(risk gate), `cigua.bench` (detector gate), `cigua.custom` (user rules).

### cigua-guard

The guard is one Go process. `internal/wiring/guard.go` (`BuildGuard`) wires
it for the cluster, the local proxy and the MCP server alike.

```mermaid
flowchart TB
  envoy["Envoy Gateway"]:::ext
  client["Apps, SDKs, console"]:::ext

  subgraph guard["cigua-guard [Go process]"]
    subgraph inb["Inbound"]
      xp["extproc.Server<br/>[adapters/inbound/extproc]<br/>phase state machine, identity from XFCC<br/>or -identity-header, x-cigua-* metadata"]:::component
      api["httpapi.API<br/>[adapters/inbound/httpapi]<br/>Scan API: scan, toolcall, plans, grants,<br/>quarantine, approvals; key roles"]:::component
      reload["Guard.Reload, ReloadPolicy<br/>[internal/wiring]<br/>config, scorecard and policy<br/>directories every 2 s"]:::component
      met["guard.Metrics<br/>[Prometheus registry]"]:::component
    end
    subgraph eng["guard.Engine [adapters/inbound/guard]"]
      authz["AuthorizeHeaders<br/>quarantine check,<br/>MCP OAuth 2.1 (mcpauth.go)"]:::component
      read["Decode and readRequest<br/>encoding.go, protocol.go,<br/>providers.go, eventstream.go"]:::component
      budget["MinuteLimit<br/>budget.go"]:::component
      parts["extractParts<br/>parts.go"]:::component
      stream["Stream<br/>stream.go, ADR-0031"]:::component
      authc["authorizeCalls"]:::component
      inject["injectCredential, signAWS<br/>credentials.go, sigv4.go"]:::component
      finish["finish, blockReply<br/>protocol-correct refusals"]:::component
    end
    subgraph uc["Use cases [core/app]"]
      ic["InspectContent"]:::component
      ex["ExtractParts"]:::component
      dt["DecideToolCall"]:::component
      pt["ProvenanceTracker"]:::component
      pr["PlanRegistry"]:::component
      gl["GrantLedger"]:::component
      ap["ApproveToolCalls"]:::component
      qu["Quarantines"]:::component
      as["AssessSession"]:::component
      dl["DecisionLog"]:::component
      at["AuditTrail"]:::component
      bd["BuiltinDetectors<br/>PackageGuard, prompt leak,<br/>exfil, code safety,<br/>tool descriptions"]:::component
      a2a["A2ABindings"]:::component
      rb["ReasoningBindings"]:::component
      sid["SessionIdentity"]:::component
      pb["Playbooks"]:::component
    end
    subgraph outb["Outbound"]
      gd["pluginrt.GRPCDetectors"]:::component
      ge["pluginrt.GRPCExtractors"]:::component
      opa["opa.Decider<br/>embedded Rego"]:::component
      fs["flowstore or flowstore/jetstream<br/>Provenance, Plans, A2ABindings,<br/>ReasoningItems, PlaybookRuns"]:::component
      ss["sessionstore.Memory or<br/>flowstore/jetstream Sessions"]:::component
      ks["kubestate.Store or<br/>store.MemoryApprovals"]:::component
      ce["events.CloudEvents"]:::component
      fst["findingstore.Store<br/>(-store-dir)"]:::component
      dln["events.DecisionLines<br/>(-decision-log stdout)"]:::component
      aud["audit.FileStore, WORMStore,<br/>attest.Rekor"]:::component
      cc["credentials.Client"]:::component
      intel["store.Advisories,<br/>intel.NameIndex"]:::component
    end
  end

  det["Detector plugins"]:::plugin
  exs["Extractor plugins"]:::plugin
  brk["cigua-broker"]:::cigua
  kapi["Kubernetes API"]:::ext
  sink["K_SINK"]:::ext
  cfg[("cigua-guard-config")]:::store
  ivol[("Intel volume")]:::store

  envoy -->|"gRPC :9002"| xp
  client -->|"HTTP :8080"| api
  xp --> authz
  xp --> read
  xp --> stream
  read --> budget
  read --> parts --> ex --> ge --> exs
  read --> ic
  stream --> ic
  ic --> gd --> det
  ic --> bd
  bd --> intel
  intel --> ivol
  ic --> as --> ss
  ic --> pt
  ic --> opa
  ic --> dl
  read --> authc --> dt
  dt --> pr --> fs
  dt --> pt --> fs
  dt --> gl --> ks
  dt --> ap --> ks
  dt --> opa
  authz --> qu --> ks
  authc --> inject --> cc --> brk
  read --> finish
  api --> ic
  api --> dt
  api --> ap
  api --> gl
  api --> qu
  api --> pr
  api --> at --> aud
  dl --> ce --> sink
  dl --> fst
  dl --> dln
  read --> a2a --> fs
  read --> rb --> fs
  xp --> sid
  api --> sid
  ic --> pb --> qu
  pb --> fs
  ks --> kapi
  cfg -.-> reload

  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

| Component | Package | Responsibility |
|---|---|---|
| `extproc.Server` | `adapters/inbound/extproc` | Drives each exchange through the ext_proc phases. Reads identity (`SPIFFEFromXFCC`, else `-identity-header`) and the `x-cigua-*` headers; strips `accept-encoding`; turns block and require-approval into an `ImmediateResponse`, everything else into header and body mutations; switches eligible SSE replies to STREAMED mode |
| `guard.Engine` | `adapters/inbound/guard` | One pipeline behind `Request`, `Response`, `AuthorizeHeaders` and `NewStream`, shared by ext_proc and the local proxy |
| Format detection | `protocol.go`, `providers.go` | JSON-RPC body first, then the provider path table from `catalog/providers.yaml`, then generic JSON or text. Covers OpenAI chat, Open Responses, Anthropic, MCP, A2A, Bedrock Converse and InvokeModel, Gemini, Cohere, embeddings ([ADR-0037](adr/0037-vendor-integrations.md)) |
| Decoding | `encoding.go`, `eventstream.go`, `protocol.go` | Content-Encoding under `DecodeLimits`; AWS event stream, SSE and NDJSON. What cannot be read is refused ([ADR-0015](adr/0015-inspect-by-default.md)) |
| `Stream` | `stream.go` | Windowed inspection of OpenAI chat, Responses, Anthropic, Gemini and Cohere SSE and Bedrock event streams ([ADR-0031](adr/0031-windowed-streaming-inspection.md)) |
| `MCPAuthPolicy` | `mcpauth.go` | MCP OAuth 2.1 resource-server checks with offline JWKS, RFC 9728 metadata, client token stripped before forwarding |
| `MinuteLimit` | `budget.go` | Per-route tokens and requests per minute, per replica; 429 when over |
| Credential injection | `credentials.go`, `sigv4.go` | Removes the agent's own credential headers, mints through the broker, sets the header or SigV4-signs |
| A2A binding | `a2a.go` | Binds A2A contexts and tasks to the identity that first used them through `app.A2ABindings`. Another identity's use is blocked (CG-AG-005, ADR-0048; `-a2a-bind`) |
| Reasoning binding | `reasoning.go` | Binds encrypted reasoning items to the agent, session and model whose reply carried them through `app.ReasoningBindings`. A request that carries another is flagged (CG-AG-009, ADR-0049; `-reasoning-bind`) |
| Session identity | `session.go` | `Engine.Session` takes the session id from a source the agent does not control through `app.SessionIdentity`, for ext_proc, the local proxy and the Scan API (ADR-0044) |
| Provider-held conversations | `stateful.go`, `conversation.go` | Follows `previous_response_id` and Conversations API ids of the Responses API for session assessment (ADR-0036) |
| Prompt origin | `origin.go` | Reads from the structure of a request who wrote each text. Text with no named author is unknown, never the user's (ADR-0088) |
| Request headers | `headers.go` | `RefuseTunnel` refuses CONNECT and Upgrade requests, whose bytes the guard would not see as messages; `CredentialHeaders` removes the agent's own credential headers and mints for a request with no body |
| `httpapi.API` | `adapters/inbound/httpapi` | Scan API. Key roles: `agentAuth` (application keys only), `auth` (any key but query keys), `queryAuth` (query or approver keys), `statusAuth` (query or approver keys; refused when no key is configured). Locked when there are no keys and it listens beyond loopback. Audits state changes before making them |
| `Metrics` | `metrics.go` | Verdicts, latency, detections, failed calls, tokens, cost, shadow results, store errors, approvals, flow checks, tool-call sessions, playbook runs, policy bundles rejected or unsigned, the quarantine hold, `detector: auto` choices |
| `Guard.Reload`, `Guard.ReloadPolicy` | `internal/wiring` | Every `-reload-interval` (default 2 s). `Reload` loads `SecurityProfile`, `GatewayPolicy`, `AgentPolicy`, `AgentQuarantine` and `ResponsePlaybook` from the operator's ConfigMap when the fingerprint of the config directory or of the Bench scorecards changes. `ReloadPolicy` loads the signed Rego bundles of `-policy-dir` again and refuses one older than its rollback mark |

**Scan API routes** (`adapters/inbound/httpapi/api.go`, `agent.go`, `status.go`, `query.go`):

| Route | Key | Use case |
|---|---|---|
| `GET /healthz` | none | — |
| `GET /readyz` | none | 503 `not_ready` with reason `draining` once the process drains |
| `GET /v1/status` | query or approver | How the guard is deployed (`Guard.Status`, ADR-0074); 401 when no key is configured |
| `POST /v1/scan` | application | `Engine.Scan` on raw text: `InspectContent.Inspect`, counted in the guard's metrics as gateway traffic is (the direction is one of the four and the protocol one of the three, else 400; B444, B509) |
| `POST /v1/scan/message` | application | `Engine.Request` or `Engine.Response` on a wire-format body (`request` or `response`, else 400; B444) |
| `POST /v1/toolcall` | application | `Engine.ScanToolCall`: `DecideToolCall.Decide`, counted in `cigua_verdicts_total` as the gateway's tool calls are (B493; the protocol is one of the three, else 400; B509) |
| `POST /v1/plans` | any but query (replacing a plan needs an approver) | `PlanRegistry.Submit` (429 over the agent's limit) |
| `POST /v1/grants` | approver | `GrantLedger.Validate`, audit, then `Create` |
| `GET`, `POST`, `DELETE /v1/quarantine` | any but query (writes need an approver) | `Quarantines.ListWithin` (the key's agents), `Validate` or `Liftable`, audit, then `Add` or `Lift` |
| `GET /v1/approvals`, `GET /v1/approvals/{id}` | any but query | `ApproveToolCalls.List`, `Get` |
| `POST /v1/approvals/{id}/{approve,deny}` | approver | `Decidable`, audit, then `DecideWithin` |
| `GET /v1/fields`, `views`, `findings`, `decisions`, `facets`, `export`, `activity` | query or approver | Search the local store; only with `-store-dir` |

A refused write answers the status of its error's kind, mapped once in
`httpapi.refuse` (B314): 400 invalid, 403 forbidden (acting on yourself
included: approving your own call, granting or quarantining yourself,
reviewing your own report), 404 not found or outside the key's agents,
409 the record's state or a concurrent write, 410 expired. An error of no
kind is a store failure: 503 with `Retry-After`.

### cigua-broker

```mermaid
flowchart LR
  guard["cigua-guard<br/>credentials.Client"]:::cigua
  subgraph broker["cigua-broker [Go process]"]
    tls["credentials.ServerTLS<br/>mTLS :8443, X.509-SVID"]:::component
    h["Mint handler<br/>[cmd/cigua-broker/server.go]<br/>caller SPIFFE id in -allowed-callers,<br/>agent must be spiffe://"]:::component
    mc["app.MintCredential<br/>grant check, per-agent rate limit,<br/>cache, MaxTTL"]:::component
    aud["credentials.FileAuditor<br/>[Auditor, required]"]:::component
    src["Sources [CredentialBroker]<br/>KubernetesSecret, TokenExchange,<br/>AWSWebIdentity, GCPWorkloadIdentity,<br/>AzureFederated"]:::component
    jwt["FileJWTSource<br/>broker JWT-SVID"]:::component
    m["Metrics :9090<br/>cigua_broker_mints_total,<br/>cigua_broker_mint_seconds"]:::component
  end
  sts["STS and token endpoints<br/>[Keycloak, AWS, GCP, Entra]"]:::ext
  kapi["Kubernetes API<br/>[Secrets by resourceNames]"]:::ext
  spire["SPIRE<br/>[spiffe-helper or CSI driver]"]:::ext

  guard -->|"POST /v1/mint"| tls --> h --> mc
  mc --> aud
  mc --> src
  src --> sts
  src --> kapi
  src --> jwt
  spire -.->|"SVID files"| jwt
  spire -.->|"SVID files"| tls
  h --> m

  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
```

Status codes: 400 malformed request, 403 denied, caller not
allowed or unknown audience, 429 rate limited, 502 source
error, 503 audit failure (issuance without audit is refused). Replies carry
`Cache-Control: no-store`. The guard rejects a credential bound to another
audience.

### cigua-operator

```mermaid
flowchart LR
  kapi["Kubernetes API"]:::ext
  subgraph op["cigua-operator [controller-runtime manager, leader-elected]"]
    r1["ScanPolicyReconciler<br/>[k8s/scanpolicy.go]"]:::component
    r2["SkillTrustReconciler<br/>[k8s/skilltrust.go]"]:::component
    r3["RedTeamCampaignReconciler<br/>[k8s/campaign.go]"]:::component
    r4["GuardConfigReconciler<br/>[k8s/guardconfig.go]"]:::component
    r5["QuarantineReconciler<br/>[k8s/quarantine.go]"]:::component
    r7["PolicyBundleReconciler<br/>[k8s/policybundle.go, with -policy-bundle]"]:::component
    r6["InventoryLoop<br/>[k8s/inventory.go, leader only]"]:::component
    kr["kyverno.Render"]:::component
    ar["argo workflow builder"]:::component
    tt["domain.TrustDecision.Transition"]:::component
    da["app.DiscoverAssets<br/>+ inventory.Kubernetes"]:::component
    ep["app.EvaluatePosture<br/>+ opa.Decider"]:::component
  end
  r1 --> kr
  r2 --> tt
  r3 --> ar
  r6 --> da
  r6 --> ep
  kapi -->|"ScanPolicy"| r1
  kapi -->|"SkillTrust"| r2
  kapi -->|"RedTeamCampaign, Workflows"| r3
  kapi -->|"SecurityProfile, GatewayPolicy,<br/>AgentPolicy, AgentQuarantine,<br/>ResponsePlaybook"| r4
  kapi -->|"AgentQuarantine, Pods"| r5
  kapi -->|"ConfigMap with a signed<br/>policy bundle"| r7
  kr -->|"ImageValidatingPolicy cigua-name"| kapi
  tt -->|"SkillTrust status"| kapi
  ar -->|"Workflow or CronWorkflow<br/>cigua-rt-name"| kapi
  r4 -->|"ConfigMap cigua-guard-config"| kapi
  r5 -->|"pod label and annotation, Events"| kapi
  r7 -->|"ConfigMap cigua-guard-policy"| kapi
  da -->|"AIAsset"| kapi
  ep -->|"PolicyReport,<br/>ClusterPolicyReport"| kapi

  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
```

| Reconciler | Watches | Creates or updates | Status written |
|---|---|---|---|
| `ScanPolicyReconciler` | `ScanPolicy`; owns the policy it renders (watched once Kyverno is installed) | `policies.kyverno.io/v1` `ImageValidatingPolicy` `cigua-<name>` with cosign or keyless attestors ([ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md)) | `Ready` (KyvernoReady when Kyverno reports the policy ready, B384; KyvernoNotReady, InvalidSpec, KyvernoNotInstalled: not enforced, retried every minute; NameConflict: a policy of that name it does not control exists and is left alone, B537), `status.generatedPolicy` |
| `SkillTrustReconciler` | `SkillTrust` | Status only, through `domain.TrustDecision.Transition`; actor from annotation `cigua.dev/actor` | `state`, `reason`, `actor`, `history` |
| `RedTeamCampaignReconciler` | `RedTeamCampaign`; Argo Workflows by campaign label in the campaign namespaces (once Argo is installed) | CronWorkflow (scheduled) or Workflow `cigua-rt-<name>` running `cigua redteam run`; deletes the stale kind | `Ready`, `LastRunSucceeded`, `riskScore`, `passed`, `attempted`, `succeeded`, `errored`, `libraryVersion`, `lastRun`, `recentRuns` (the newest 20) |
| `GuardConfigReconciler` | `SecurityProfile`, `GatewayPolicy`, `AgentPolicy`, `AgentQuarantine`, `ResponsePlaybook` in the policy namespaces (`-policy-namespaces`, default the release namespace; ADR-0047); `ResponsePlaybook` once the API server serves the kind | ConfigMap `cigua-guard-config`, one key per object. An invalid object keeps its last valid key and gets a Warning Event `InvalidConfig` (checks: `wiring.ConfigChecks`, B194) | — |
| `QuarantineReconciler` | `AgentQuarantine` in the policy namespaces, Pods in every namespace | Patches the quarantined label and annotation on agent pods matched by SPIFFE id; Events; requeues at `until` | — |
| `PolicyBundleReconciler` (only with `-policy-bundle`) | The source ConfigMap and the rendered one, in the release namespace | ConfigMap `cigua-guard-policy` (`-policy-bundle-render`), which the guards mount at `-policy-dir`, only when the bundle verifies (`wiring.PolicyBundleCheck`, ADR-0045). A source that is refused gets a Warning Event and the rendered bundle stays | — |
| `InventoryLoop` | Timer (`--inventory-interval`) | `AIAsset` CRs from Deployments, StatefulSets, Services, ServiceAccounts, Namespaces, Ingresses, ClusterRoleBindings, KServe InferenceServices and Cigua policies; PolicyReports from `cigua.posture`, with the coverage gaps and weak settings of the policy objects (`CG-POS-020`, `CG-POS-021`, `CG-POS-028`; ADR-0018 amendment, B308; a failed review is logged, sets `cigua_policy_review_failed` to 1, B510, and the last review's findings are published with the posture findings, B456); a report with no finding left is emptied (B449); a report kind that is not served is skipped and counted (B383) | — |

The watches on Kyverno and Argo kinds and on `ResponsePlaybook` start from a reconcile once the API
server serves them (`optionalWatch`, [ADR-0005](adr/0005-kyverno-imagevalidatingpolicy.md)
amendment, B358, B359).

CRDs (`deploy/helm/cigua/crds/`, `cigua.dev/v1beta1` stored, `v1alpha1`
deprecated and still served, [ADR-0038](adr/0038-api-versions-and-compatibility.md)):
`CiguaPlugin`, `SecurityProfile`, `ScanPolicy`, `GatewayPolicy`,
`AgentPolicy`, `ResponsePlaybook`, `RedTeamCampaign`, `AIAsset`, `SkillTrust`, and the guard-state
kinds `ToolApproval`, `AgentGrant`, `GrantUsage`, `AgentQuarantine`.

### cigua-store

The store is the `cigua-worker` binary started with `-store-dir`. It never
calls the Kubernetes API (`automountServiceAccountToken: false`).

```mermaid
flowchart LR
  senders["guard, worker, bench<br/>or Knative Trigger"]:::ext
  readers["console, CLI --api,<br/>Backstage proxy"]:::ext
  subgraph store["cigua-store [Go process]"]
    rcv["events.Receiver<br/>[adapters/inbound/events]<br/>POST /"]:::component
    q["httpapi.QueryAPI<br/>[query.go, alerts.go, feedback.go]<br/>queryAuth"]:::component
    fsx["app.FieldSet<br/>[query language]"]:::component
    al["app.Alerts.Run<br/>[periodic evaluation]"]:::component
    sp["app.Suppressions"]:::component
    fb["app.Feedback"]:::component
    dl["app.DecisionLog"]:::component
    fst["findingstore.Store<br/>Collection of Finding,<br/>Collection of DecisionEvent"]:::component
    ssx["store.Suppressions"]:::component
    ff["feedbackfile.Store"]:::component
    ch["events.AlertChannels<br/>[AlertNotifier]"]:::component
    mask["pluginrt.GRPCDetectors<br/>[optional masker]"]:::component
  end
  vol[("Store volume")]:::store
  chans["Alert channels"]:::ext
  mlp["ml-detectors plugin"]:::plugin

  senders -->|"finding.v1, decision.v1"| rcv --> fst
  readers -->|"GET /v1/findings, decisions, facets,<br/>export, activity, fields, views, alerts"| q
  q --> fsx --> fst
  q --> sp --> ssx
  q --> fb --> ff
  fb --> mask --> mlp
  al --> fst
  al --> sp
  al --> ch --> chans
  al --> dl --> fst
  sp --> dl
  fst --> vol
  ssx --> vol
  ff --> vol

  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

Routes: `GET /v1/fields`, `/v1/views`, `/v1/findings`, `/v1/decisions`,
`/v1/facets`, `/v1/export` (up to 100,000 records), `/v1/activity`,
`/v1/alerts`; `GET` and `POST /v1/suppressions`,
`DELETE /v1/suppressions/{id}`; `GET` and `POST /v1/feedback`,
`POST /v1/feedback/{id}/review`; `POST /` for CloudEvents; `GET /healthz`.
Every `/v1/` route needs a query or approver key; application keys get 403.
Alert state is rebuilt from `alert_fired`, `alert_delivered` and
`alert_delivery_failed` decisions on the first evaluation, so a restart sends
nothing twice ([ADR-0030](adr/0030-alerting-and-suppression.md)).

### cigua-worker

```mermaid
flowchart LR
  kn["Knative Trigger"]:::ext
  subgraph worker["cigua-worker [Go process]"]
    rcv["events.Receiver<br/>POST /, 202, 400 no retry,<br/>5xx so Knative retries"]:::component
    sa["app.ScanArtifact"]:::component
    ps["pluginrt.ProcessScanners<br/>or pluginrt.JobScanners<br/>(-scanner-namespace)"]:::component
    opa["opa.Decider"]:::component
    ce["events.CloudEvents<br/>source cigua/worker"]:::component
    si["app.SyncIntel<br/>[background loop]"]:::component
    osv["intel.OSV"]:::component
    adv["store.Advisories"]:::component
    ns["intel.NameSyncer<br/>[background loop]"]:::component
  end
  scn["Scanner plugins"]:::plugin
  sink["K_SINK"]:::ext
  ext["api.osv.dev, pypi.org,<br/>registry.npmjs.org"]:::ext
  vol[("Intel volume")]:::store

  kn -->|"scan.requested.v1,<br/>scanner.output.v1"| rcv --> sa
  sa --> ps --> scn
  sa --> opa
  sa --> ce -->|"finding.v1, decision.v1"| sink
  si --> osv --> ext
  si --> adv --> vol
  ns --> ext
  ns --> vol

  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

The worker never calls the guard, the store or the console (its
NetworkPolicy says so). With `-scanner-namespace` it calls the Kubernetes
API to create, read and delete scanner Jobs and read their pods' logs
there, and nothing else (Role `cigua-worker-scanner-jobs`, B274). KEDA scales it on
`sum(rate(http_requests_total{service="cigua-worker"}[2m]))`.

### cigua-console

```mermaid
flowchart LR
  gw["Envoy Gateway<br/>[OIDC]"]:::ext
  bs["Backstage plugin"]:::ext
  subgraph console["cigua-console [cigua ui --cluster]"]
    srv["console.Server<br/>[adapters/inbound/console]<br/>pages, search, CSRF,<br/>identity and approver groups,<br/>app.MatchAdvisories"]:::component
    apij["JSON API<br/>/api/v1/coverage, routes, supply-chain,<br/>intel, tool-calls, plugins,<br/>benchmarks, library"]:::component
    data["consoledata.Source<br/>[implements console.Data]"]:::component
    sg["scanapi.Client<br/>to the guard"]:::component
    sst["scanapi.Client<br/>to the store"]:::component
    kc["controller-runtime client"]:::component
    pc["Prometheus client"]:::component
    sc["store.Scorecards"]:::component
    ma["store.Advisories,<br/>store.FileTrust"]:::component
    av["app.AuditTrail.Verify<br/>+ attest.Signer"]:::component
    lib["redteam.Builtin, catalog"]:::component
  end
  guard["cigua-guard Scan API"]:::cigua
  store["cigua-store"]:::cigua
  kapi["Kubernetes API"]:::ext
  prom["Prometheus"]:::ext

  gw -->|"identity headers"| srv
  bs -->|"bearer token via<br/>Backstage proxy"| apij
  srv --> data
  apij --> data
  data --> sg --> guard
  data --> sst --> store
  data --> kc --> kapi
  data --> pc --> prom
  data --> sc
  data --> ma
  data --> av
  srv --> lib

  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef component fill:#D9F2F3,stroke:#0A6670,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
```

Page groups (`navLayout` in `adapters/inbound/console/ui.go`): Overview;
**Respond** (approvals, findings, alerts, activity, tool calls, access
control); **Protect** (agents, inventory, supply chain, threat intel);
**Test** (red teaming with the attack library, coverage); **Govern**
(compliance, audit log); **More**, collapsed (routes, benchmarks, plugins);
Settings (data sources) at the foot. The only write to Cigua's state is
`POST /approvals/{id}/{decision}`, for approvers. `POST /setup/hide` only
sets a cookie that hides the setup strip of the overview. Every other change
shows the audited CLI command with its values filled in
([console UX specification](console-ux-spec.md)).

### cigua CLI

`cmd/cigua/main.go` fills a command registry from the `wire_*.go` files. Each
group drives core use cases with local adapters. The binary also carries the
two reference scanners: the hidden command `internal agent-config-scanner`
runs one, and the pickle scanner's script is built in (ADR-0078).

| Group | Commands | Use cases | Adapters |
|---|---|---|---|
| Scan and CI | `scan`, `ci`, `baseline` | `ScanArtifact` with `SkillIndicators` and, when turned on, `SkillJudging` | `pluginrt.ProcessScanners`, `registries`, `unreadfiles`, `skillsource`, `indicators`, `skilljudge`, `gatefile` (baseline and exceptions), `gitrev`, `opa` (`cigua.ci`), presenters (SARIF, OCSF, table) |
| Import | `import sarif`, `import kubescape` | `ImportFindings` | `sarif.Importer`, `kubescape.Importer`, presenters |
| Runtime | `guard --local`, `mcp`, `ui` | `BuildGuard` pipeline | `proxy`, `httpapi` (approvals and search only, `--api-listen`), MCP stdio, `console` |
| Search | `findings`, `decisions`, `alerts`, `suppressions list`, `add`, `remove` | `FieldSet` (local store); `Alerts` and `Suppressions` run in the store and are reached over its API | `findingstore`, `scanapi` (`--api`) |
| Agents | `approvals`, `agent quarantine`, `release`, `grant`, `containment` | `ApproveToolCalls`, `Quarantines`, `GrantLedger` | `scanapi`, `containment` (Tetragon, Falco, NetworkPolicy rendering) |
| Quality | `bench run`, `gate`, `calibrate`, `import`, `list`, `scan`, `guard`, `check`; `coverage`; `feedback add`, `list`, `review`, `export` | `RunBench`, `GateBench`, `Calibrate`, `CheckBench`, `RunScanBench`, `RunGuardBench`, `ComputeCoverage`, `ReviewConfig`, `Feedback` | `pluginrt`, `store.Scorecards`, `feedbackfile`, `events` |
| Red team | `redteam probes`, `profile`, `run`, `render` | `RunCampaign`, `ScoreRisk`, `Mutate` | `targets`, `pluginrt`, `opa` (`cigua.redteam`) |
| Posture | `inventory`, `posture`, `bom` | `DiscoverAssets`, `MatchAdvisories`, `EvaluatePosture`, `ImportFindings` and `FindingsOnAssets` (`--kubescape`) | `inventory` (Filesystem, Kubernetes, Custodian, OTLP, AIBOM), `registries.HFProvenance`, `store.Advisories`, `opa` (`cigua.posture`), CycloneDX, Kubescape, PolicyReport |
| Intel and skills | `intel sync`, `list`; `skill evaluate`, `revoke`, `list`, `judge-estimate` | `SyncIntel`, `SyncIndicators`, `TrustSkill`, `SkillJudging` (estimate only, no request) | `intel`, `indicators`, `store.Advisories`, `store.FileTrust`, `skillsource` |
| Supply chain | `keygen`, `sign`, `verify`, `attest scan`, `admit`, `admission render` | `AdmitArtifact` | `attest`, `kyverno`, `opa` (`cigua.admission`) |
| Governance | `compliance frameworks`, `report`, `verify`, `cards`; `audit append`, `checkpoint`, `verify` | `ReportCompliance`, `AuditTrail` | `evidence`, `oscal`, `systemcard`, `audit`, `attest` |
| Authoring | `plugin new`, `plugin verify`, `policy test`, `policy sign`, `policy verify`, `catalog`, `version` | — | `conformance/verify`, OPA test runner, `attest` (policy bundles) |
| Setup | `init`, `doctor` | — | Starter profile and workflow templates (`cmd/cigua/templates/init`); local checks of scanners, python3, profile and output paths |

## Level 4: Code

C4 leaves level 4 to the code itself. This view shows the one place where the
shape of the code is the security argument: the runtime decision path. Every
dependency points at a port, so a fake can stand in for any of them in
tests (`core/ports/fakes`, with error injection for the fail-closed paths).

```mermaid
classDiagram
  direction LR
  class InspectContent {
    +Detectors DetectorRunner
    +Policy PolicyDecider
    +Publisher FindingPublisher
    +Sessions AssessSession
    +Flow ProvenanceTracker
    +Decisions DecisionLog
    +Quality func
    +Inspect()
    +Report()
  }
  class DecideToolCall {
    +Policy PolicyDecider
    +Inspect InspectContent
    +Plans PlanRegistry
    +Flow ProvenanceTracker
    +Grants GrantLedger
    +Approvals ApproveToolCalls
    +Decisions DecisionLog
    +Decide()
    +Unmatched()
  }
  class ProvenanceTracker {
    +Store ProvenanceStore
    +TTL Duration
    +Key bytes
    +Assess()
  }
  class PlanRegistry {
    +Store PlanStore
    +Submit()
    +Get()
  }
  class GrantLedger {
    +Store GrantStore
    +Create()
    +Find()
    +Use()
  }
  class ApproveToolCalls {
    +Store ApprovalStore
    +TTL Duration
    +MaxPending int
    +Request()
    +Consume()
    +Decidable()
    +DecideWithin()
  }
  class AssessSession {
    +Store SessionStore
    +Assess()
    +Record()
  }
  class DecisionLog {
    +Publisher DecisionPublisher
    +Record()
  }
  class DetectorRunner {
    <<interface>>
    +Detectors()
    +Detect(ctx, detector, content) DetectResult
  }
  class PolicyDecider {
    <<interface>>
    +Decide(ctx, rule, input) Decision
  }
  class ProvenanceStore {
    <<interface>>
    +Record()
    +Lookup()
  }
  class PlanStore {
    <<interface>>
    +Create()
    +Replace()
    +Get()
  }
  class GrantStore {
    <<interface>>
    +Create()
    +List()
    +Use()
    +Uses()
  }
  class ApprovalStore {
    <<interface>>
    +Create()
    +Get()
    +FindByHash()
    +Update()
    +List()
  }
  class SessionStore {
    <<interface>>
    +Update()
  }
  class DecisionPublisher {
    <<interface>>
    +PublishDecisions()
  }
  class FindingPublisher {
    <<interface>>
    +Publish()
  }
  class GRPCDetectors
  class OPADecider
  class FlowstoreMemory
  class KubestateStore
  class MemoryApprovals
  class SessionstoreMemory
  class CloudEvents

  DecideToolCall --> InspectContent
  DecideToolCall --> PlanRegistry
  DecideToolCall --> ProvenanceTracker
  DecideToolCall --> GrantLedger
  DecideToolCall --> ApproveToolCalls
  DecideToolCall --> DecisionLog
  DecideToolCall --> PolicyDecider
  InspectContent --> DetectorRunner
  InspectContent --> PolicyDecider
  InspectContent --> FindingPublisher
  InspectContent --> AssessSession
  InspectContent --> ProvenanceTracker
  InspectContent --> DecisionLog
  ProvenanceTracker --> ProvenanceStore
  PlanRegistry --> PlanStore
  GrantLedger --> GrantStore
  ApproveToolCalls --> ApprovalStore
  AssessSession --> SessionStore
  DecisionLog --> DecisionPublisher
  GRPCDetectors ..|> DetectorRunner
  OPADecider ..|> PolicyDecider
  FlowstoreMemory ..|> ProvenanceStore
  FlowstoreMemory ..|> PlanStore
  KubestateStore ..|> GrantStore
  KubestateStore ..|> ApprovalStore
  MemoryApprovals ..|> ApprovalStore
  SessionstoreMemory ..|> SessionStore
  CloudEvents ..|> DecisionPublisher
  CloudEvents ..|> FindingPublisher
```

Adapter names are shortened: `GRPCDetectors` is `pluginrt.GRPCDetectors`,
`OPADecider` is `opa.Decider`, `FlowstoreMemory` stands for
`flowstore.Provenance` and `flowstore.Plans`, `KubestateStore` is
`kubestate.Store` (its grant store through `GrantStore()`),
`MemoryApprovals` is `store.MemoryApprovals`, `SessionstoreMemory` is
`sessionstore.Memory`, and `CloudEvents` is `events.CloudEvents`. The rule
input and output types (`app.ToolCallInput`, `app.ToolCallOutput`) generate
`policies/schemas/tool_call_input.json`, and OPA type-checks `cigua.agent`
against it at load ([ADR-0040](adr/0040-flow-state-behind-ports.md)); the
inputs of admission and the CI and red-team gates (`app.AdmissionInput`,
`app.CIGateInput`, `app.RedTeamGateInput`) generate their schemas and
type-check `cigua.admission`, `cigua.ci` and `cigua.redteam` the same way, as
do those of the Bench gate, the runtime rule and posture (`app.BenchGateInput`,
`app.RuntimeInput`, `app.PostureInput`).

## Dynamic views

### Inline request through ext_proc

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant G as Envoy Gateway
  participant X as extproc.Server
  participant E as guard.Engine
  participant IC as InspectContent
  participant P as Plugins
  participant O as OPA (in process)
  participant T as DecideToolCall
  participant B as cigua-broker
  participant U as Upstream
  participant S as K_SINK

  A->>G: HTTPS request (mTLS, SVID)
  G->>X: request headers (XFCC, session claim) and xds route attributes
  X->>E: Resolve, RefuseSession, AuthorizeHeaders (quarantine, MCP OAuth 2.1), RefuseTunnel, CredentialHeaders
  X-->>G: continue
  G->>X: request body (buffered)
  X->>E: Request
  E->>E: quarantine, RefuseRate, Decode, readRequest, Budget.Allow
  E->>P: Extractor/Extract for each media part
  E->>IC: Inspect, once per direction, role and source
  IC->>IC: label provenance, record values for flow control
  IC->>P: Detector/Detect in parallel, per-detector deadline, Normalize pre-pass
  IC->>IC: assess session
  IC->>O: Decide cigua/runtime/decision
  IC-->>S: finding.v1, decision.v1
  E->>T: Decide each tool call, if not blocked
  T->>O: Decide cigua/agent/decision
  E->>E: checkReasoning, checkProviderHistory, bindA2A, if not blocked
  E->>B: POST /v1/mint, if the route has a credential audience (at request headers when there is no body)
  E-->>X: verdict and mutations
  alt block or require approval
    X-->>G: ImmediateResponse (403, 200 with JSON-RPC error, 429 over budget)
    G-->>A: protocol-correct refusal
  else allow, redact or flag
    X-->>G: body and header mutations
    G->>U: forwarded request with injected credential
    U-->>G: response
    G->>X: response headers, then body or STREAMED windows
    X->>E: Response, or Stream.Write per chunk
    E->>IC: Inspect the reply, decide tool calls in it
    X-->>G: mutations
    G-->>A: response
  end
```

- Step 7, and its counterpart on the response, refuses what the guard cannot
  read: bad encoding, malformed or duplicate-key JSON, a bad event-stream
  frame, a stream over its limits (`Engine.refuse`, SEC-01).
- Failure modes: `domain.Profile.FailureMode` defaults to closed for tool
  calls and tool results, open for prompts and responses. `runtime.rego`
  turns failed detectors into block (closed) or flag (open). A detector
  answer at or after its deadline counts as a failure. An OPA error in
  `DecideToolCall` always blocks.
- A prompt-injection finding in content from elsewhere restricts the session
  by default and does not block: the session's later privileged and egress
  calls are held. A finding in the user's own prompt is flagged
  (`spec.injection`, ADR-0088).

### Tool call driven by untrusted content

Information-flow control does not wait for a detector: it holds a privileged or
egress call whose arguments it traces to untrusted content. A call that takes
nothing from that content is outside it, and the allow list has to close that
route ([ADR-0016](adr/0016-agent-information-flow-control.md),
[ADR-0039](adr/0039-session-bound-approvals.md)).

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant GU as cigua-guard
  participant PT as ProvenanceTracker
  participant T as DecideToolCall
  participant AP as ApproveToolCalls
  participant ST as Approval store
  participant C as cigua-console
  actor R as Approver

  A->>GU: tool result (a web page, an email) in the conversation
  GU->>PT: label values from the tool result as untrusted
  PT->>PT: keyed hashes per session in ProvenanceStore
  A->>GU: model emits send_email with an address from that page
  GU->>T: Decide
  T->>PT: Assess arguments
  PT-->>T: argument supplied by untrusted content
  T->>T: Rego cigua/agent/decision: require_approval
  T->>AP: Consume (no approved identical call yet)
  T->>AP: Request (hash of exact arguments and session, TTL 1 h)
  AP->>ST: Create
  GU-->>A: refused, approval id
  R->>C: open Approvals, approve (two steps for privileged tools)
  C->>GU: POST /v1/approvals/id/approve, approver key
  GU->>AP: Decidable
  GU->>GU: AuditTrail.Append, when -audit-log is set
  GU->>AP: DecideWithin
  A->>GU: the same call again
  GU->>T: Decide
  T->>AP: Consume
  AP->>ST: mark used (single use, also under concurrent identical calls)
  T-->>GU: allow
  GU-->>A: forwarded
```

In strict mode the call in step 8 is blocked, not held. An expired approval
answers 410; at most 100 undecided approvals are kept per agent, a limit the
store checks as it creates an approval, so racing calls cannot pass it, and
identical racing calls share one approval (B88; the Kubernetes store names
a request after its call, so the API server creates one of them); an
approver key cannot make the call it approves. A call that names the local
guard's own approval port is blocked in every flow mode (ADR-0091).

### Model admission

```mermaid
sequenceDiagram
  autonumber
  actor D as Developer or CI
  participant CLI as cigua CLI
  participant SP as Scanner plugins
  participant O as OPA (cigua.ci)
  participant R as OCI registry
  actor P as Platform operator
  participant OP as cigua-operator
  participant K as Kyverno
  participant API as Kubernetes API

  D->>CLI: cigua ci (scan the model, skills, MCP configs)
  CLI->>SP: run scanners (pickle, modelscan, agent-config, ...)
  CLI->>O: gate on profile thresholds
  CLI-->>D: SARIF, OCSF, pass or fail
  D->>CLI: cigua sign, cigua attest scan --predicate-only
  CLI-->>D: signature, in-toto scan predicate
  D->>R: push the model, cosign attest with the scan predicate
  P->>API: apply ScanPolicy
  API->>OP: ScanPolicy event
  OP->>API: ImageValidatingPolicy cigua-name (kyverno.Render)
  D->>API: deploy a workload that uses the model
  API->>K: admission review
  K->>R: verify signature and attestations
  alt verified and passed
    K-->>API: admit
  else missing or failed
    K-->>API: deny, PolicyReport
  end
```

`cigua admit` runs the same check offline against `cigua.admission`, which
denies an attestation without `passed: true`, with an empty requirement
list, or with any reported verification problem.

### Red-team campaign

```mermaid
sequenceDiagram
  autonumber
  actor S as Security engineer
  participant API as Kubernetes API
  participant OP as RedTeamCampaignReconciler
  participant AR as Argo Workflows
  participant RT as Runner (cigua redteam run)
  participant TG as Target

  S->>API: apply RedTeamCampaign
  API->>OP: event
  OP->>OP: namespace and image by digest on the operator's lists (ADR-0051), else Ready=False, InvalidConfig
  OP->>API: CronWorkflow or Workflow cigua-rt-name
  AR->>RT: start pod (service account cigua-redteam)
  RT->>RT: RunCampaign: attack library, mutations, per-run canaries
  loop each probe
    RT->>TG: Send through a target adapter
    TG-->>RT: reply
  end
  RT->>RT: ScoreRisk, gate with cigua.redteam
  RT-->>AR: output parameter report
  OP->>AR: read the Workflow's report
  OP->>API: status: riskScore, passed, LastRunSucceeded
```

The PR gate (`actions/redteam`) runs the same `cigua redteam run` against a
preview environment. It fails when no probe reached the target or more probes
errored than `--max-probe-errors`.

### Finding to store, alert and SIEM

```mermaid
sequenceDiagram
  autonumber
  participant GU as cigua-guard
  participant KB as Knative Broker
  participant ST as cigua-store
  participant AL as Alerts.Run
  participant CH as Alert channel
  participant OC as OTel Collector
  participant SI as SIEM

  GU->>KB: POST CloudEvent finding.v1 (K_SINK)
  par Trigger to the store
    KB->>ST: finding.v1
    ST->>ST: findingstore: append to a time segment
  and Trigger to the SIEM pipeline
    KB->>OC: finding.v1 with Authorization
    OC->>OC: file_storage queue
    OC->>SI: export
  end
  loop every alert interval
    AL->>ST: query rules over findings and decisions
    AL->>AL: drop suppressed matches
    AL->>CH: Notify (retried with backoff)
    AL->>ST: alert_fired, alert_delivered or alert_delivery_failed
  end
```

Without a Knative Broker, `K_SINK` points at one consumer: the store (chart
default when `store.enabled`) or the SIEM collector.

### Credential minting

```mermaid
sequenceDiagram
  autonumber
  participant GU as cigua-guard
  participant BR as cigua-broker
  participant MC as MintCredential
  participant AU as Auditor
  participant SRC as Credential source
  participant U as Upstream

  GU->>GU: remove the agent's own credential headers
  GU->>BR: POST /v1/mint over mTLS (agent, audience, tool, task)
  BR->>BR: caller SPIFFE id in -allowed-callers
  BR->>MC: Mint
  MC->>MC: grant check, source for the audience, MaxTTL, cache, rate limit
  MC->>SRC: Secret, RFC 8693 exchange, AWS, GCP or Entra STS
  SRC-->>MC: short-lived credential
  MC->>MC: check audience, cap expiry at MaxTTL
  MC->>AU: Record (required, 503 if it fails)
  BR-->>GU: header, value, fields, expires_at
  GU->>GU: check audience, set header or SigV4-sign
  GU->>U: request with the minted credential
```

## Deployment

### Kubernetes (Helm chart)

`deploy/helm/cigua`. Namespaces other than the release namespace and
`envoy-gateway-system` are typical, not required.

```mermaid
flowchart TB
  subgraph cluster["Kubernetes cluster"]
    subgraph egs["envoy-gateway-system"]
      gwp["Envoy proxy pods<br/>[Gateway, HTTPRoute,<br/>EnvoyExtensionPolicy, SecurityPolicy,<br/>BackendTrafficPolicy, Backend]"]:::ext
    end
    subgraph rel["Cigua release namespace"]
      guard["Deployment cigua-guard<br/>HPA, PDB, NetworkPolicy<br/>Service: 9002 h2c, 8080, 9090"]:::cigua
      coraza["Deployment cigua-coraza<br/>PDB, label detector"]:::plugin
      mldet["Deployment cigua-ml-detectors<br/>label detector, off by default"]:::plugin
      extr["Deployments cigua-doc-extractor,<br/>cigua-ocr-extractor, cigua-asr-extractor<br/>label extractor, off by default"]:::plugin
      broker["Deployment cigua-broker<br/>PDB, NetworkPolicy<br/>Service: 8443, 9090"]:::cigua
      op["Deployment cigua-operator<br/>leader election"]:::cigua
      worker["Deployment cigua-worker<br/>KEDA ScaledObject, NetworkPolicy<br/>Service: 80 to 8080"]:::cigua
      store["StatefulSet cigua-store<br/>1 replica, NetworkPolicy<br/>Service: 80 to 8080"]:::cigua
      console["Deployment cigua-console<br/>NetworkPolicy allowFrom<br/>Service: 80 to 8090"]:::cigua
      bench["CronJob cigua-bench<br/>NetworkPolicy"]:::cigua
      cms[("ConfigMaps<br/>cigua-guard-config, cigua-guard-plugins,<br/>cigua-guard-policy, cigua-policy-key,<br/>cigua-policy-marks, cigua-plugin-status,<br/>cigua-broker, cigua-store-alerts,<br/>cigua-bench-checks, cigua-worker-plugins,<br/>cigua-views")]:::store
      sec[("Secrets<br/>API, approver and query keys,<br/>console tokens, alert channels")]:::store
      pv1[("PVC data<br/>store, RWO")]:::store
      pv2[("PVC cigua-intel<br/>RWX")]:::store
      sp["SecurityProfile default<br/>PrometheusRule (optional)"]:::store
    end
    subgraph agents["Agent namespaces"]
      ag["Agent pods<br/>SVID, optional gVisor or Kata<br/>RuntimeClass"]:::ext
    end
    subgraph platform["Platform namespaces"]
      spire["SPIRE<br/>ClusterSPIFFEID (agents)"]:::ext
      certm["cert-manager csi-driver-spiffe<br/>SVIDs for guard, plugins, broker<br/>(chart default)"]:::ext
      nats["NATS JetStream<br/>guard.flowStore, optional"]:::ext
      kyv["Kyverno"]:::ext
      argo["Argo Workflows"]:::ext
      kn["Knative Eventing"]:::ext
      keda["KEDA"]:::ext
      prom["Prometheus, Grafana"]:::ext
      falco["Falco, Tetragon"]:::ext
    end
  end

  ag --> gwp --> guard
  guard --> coraza
  guard --> mldet
  guard --> extr
  guard --> broker
  store --- pv1
  worker --- pv2
  guard -.- pv2
  console -.- pv2
  spire -.-> ag
  certm -.-> guard
  certm -.-> broker
  guard -.-> nats

  classDef cigua fill:#0A6670,stroke:#074A51,color:#FFFFFF
  classDef store fill:#F1E6CC,stroke:#6E5B2B,color:#17211E
  classDef ext fill:#4A5753,stroke:#2E3835,color:#FFFFFF
  classDef plugin fill:#6E5B2B,stroke:#4D3F1E,color:#FFFFFF
```

| Workload | Chart switch (default) | Ingress (NetworkPolicy) | Egress (NetworkPolicy) |
|---|---|---|---|
| cigua-guard | `guard.enabled` (on) | 9002 from `guard.networkPolicy.extprocFrom` (default `envoy-gateway-system`; empty fails the chart); 8080 from the console and `scanAPIFrom`, or the cluster when unset; 9090 from `guard.networkPolicy.metricsFrom` (default `monitoring`; empty fails the chart) | DNS; 443 and 6443 with `guard.state: kubernetes` (narrowed by `guard.networkPolicy.apiServerTo`); the plugin pods; the store on 8080 and the broker on 8443 when enabled; 4222 with the jetstream flow store (`guard.flowStore.egressTo`); `guard.networkPolicy.egressTo` (default `knative-eventing`) |
| Detector and extractor plugins | `coraza.enabled` (on); `mlDetectors.enabled` (off); `extractors.<name>.enabled` (off) | From the guard, and the Bench job when `bench.enabled` | None |
| cigua-broker | `broker.enabled` (off) | 8443 from the guard; 9090 from `guard.networkPolicy.metricsFrom` | DNS; 443 and 6443 |
| cigua-store | `store.enabled` (off) | 8080 from the guard, the console and `store.allowFrom` | None, unless alert rules (DNS, 443, `store.alerts.egressTo`) or a feedback masking plugin (DNS, `store.feedback.maskEgressTo`) |
| cigua-worker | `worker.enabled` (on) | 8080 from the namespace and `worker.allowFrom` | DNS; 443; the namespace; `worker.egressTo`; 6443 with `worker.scannerJobs` |
| Scanner Jobs | `worker.scannerJobs.enabled` (off) | None | None; endpoint scans: DNS and `worker.scannerJobs.endpointEgressTo` |
| cigua-console | `console.enabled` (off) | From `console.allowFrom` (the gateway) | — |
| cigua-bench | `bench.enabled` (off) | None | DNS; the namespace; `bench.egressTo` |
| cigua-operator | `operator.enabled` (on) | — | — |

NetworkPolicies render when `networkPolicies.enabled` (on). The chart
refuses tag-only images when `image.requireDigest` is set, and the console
refuses to render without `console.identityHeader`. With
`networkPolicies.ambient` (off) every policy that limits ingress also admits
HBONE on 15008 from the same peers, and the guard may send on 15008. The chart
refuses ambient while `guard.networkPolicy.scanAPIFrom` is empty or
`metricsFromAnySource` is true, unless
`networkPolicies.ambientOpensGuardToAnyMeshPod` is set.

### Developer machine and CI runner

| Process | Started by | Listens | Talks to |
|---|---|---|---|
| `cigua` commands | Developer, pre-commit hook, CI wrapper | — | Local files; scanner processes; artifact sources; a cluster's Scan API or store with `--api` |
| `cigua guard --local` | Developer | `127.0.0.1:8787`; with `--api-listen`, a second loopback address for approvals and decision search (approver and query keys, ADR-0091) | The LLM or MCP upstream in `-upstream`; detector plugins in `-plugins`; a local decision store with `--store-dir` |
| `cigua mcp` | The AI coding assistant | stdio | Local files, scanner processes |
| `cigua ui` | Developer | `127.0.0.1:8090`, a token per start | Local stores and files |
| CI wrappers | CI system | — | `install-cigua.sh` checks the release checksum and cosign signature; templates pin the installer's SHA-256 |

## Trust boundaries

The [threat model](threat-model.md#trust-boundaries) numbers seven trust
boundaries. This is where each sits in the model.

| # | Boundary | Where in the model | Control today |
|---|---|---|---|
| 1 | Client ↔ gateway and guard | I1, I2, I10 | Gateway JWT and mTLS; guard NetworkPolicy on 9002; Scan API keys with roles. ext_proc over mTLS with `-gateway-id`, and identity and `x-cigua-*` headers read only from that peer; the chart's default serves plaintext and trusts no peer ([ADR-0042](adr/0042-authenticated-guard-edge.md)). Route and MCP server from Envoy's request attributes, never client headers ([ADR-0043](adr/0043-policy-inputs-from-the-gateway.md)) |
| 2 | Guard ↔ plugins | I3, I4; worker and CLI to scanners | Out of process; `cigua-plugins` NetworkPolicy (ingress from the guard and the Bench job only, no egress); the guard's egress is limited to DNS, the API server, the plugins, the store, the broker and `guard.networkPolicy.egressTo`; replies validated, and only the guard redacts; mTLS by default with each plugin's identity pinned, and a plugin reports the ids and ranges it did not cover, which the route's failure mode decides ([ADR-0046](adr/0046-plugin-output-is-untrusted.md)); scanner Jobs in the cluster run as SEC-02 pods with no token and no egress (`cigua-scanners` NetworkPolicy, ADR-0046 amendment, T256) |
| 3 | Guard ↔ OPA | In process | Bundle embedded in the binary and compiled at load; an extra `-policy-dir` or ConfigMap bundle compiles only after its DSSE-signed manifest verifies ([ADR-0045](adr/0045-signed-policy-bundles.md)); unsigned only with `--allow-unsigned-policy` (CG-POS-027) |
| 4 | Guard ↔ upstreams | I9, response path | Replies and tool results are inspected; values from tool results are labelled untrusted and tracked by `ProvenanceTracker` |
| 5 | CI or laptop ↔ registry ↔ admission | Model admission view | Signatures and in-toto attestations; generated `ImageValidatingPolicy` |
| 6 | Operator ↔ Kubernetes API | I18 | ClusterRole `cigua-operator` for what needs the whole cluster; Roles for the ConfigMap, lease and policy kinds (B217) and, in each campaign namespace, for Argo Workflows (`cigua-operator-campaigns`, ADR-0051); generated policy, never hand-written |
| 7 | Cigua ↔ SIEM and bus | I8, I17 | CloudEvents to `K_SINK`; the SIEM collector needs an `Authorization` header and queues on disk |

The model also shows boundaries the numbered list does not name: guard ↔
broker (I5, mTLS with SPIFFE ids pinned on both sides), gateway ↔ console
(I13, identity headers only from the gateway) and readers ↔ store (I12,
query or approver keys).

## Proposed changes and known gaps

**Proposed or not yet built decisions** (not drawn as current):

| ADR | Change to the model |
|---|---|
| [ADR-0066](adr/0066-v1-crds.md) | Accepted, not built: `v1` CRDs with the `v1beta1` schema, and a conversion webhook for the first schema that differs |
| [ADR-0080](adr/0080-asset-labels-groups-and-scoped-compliance.md) | Proposed: asset labels, groups, compliance scoped to groups, an asset query language |
| [ADR-0081](adr/0081-correlation.md) | Accepted, not built: one entity graph in core, incidents as OCSF Incident Findings, correlation rules |
| [ADR-0083](adr/0083-approved-tool-locks.md) | Proposed: a lock file for MCP server code, and a fingerprint of each tool's description and schema checked by the guard |

ADR-0042 to ADR-0046, listed here until 2026-12-07, are accepted and built, and
the diagrams show them. Of ADR-0044, the session of a plan (`/v1/plans`) is
still the client's.

**Known gaps** found while building this model, logged in the
[backlog](backlog.md#c4-model-review-2026-12-07):

- B214 (closed): `inventory.AIAssets` is the `ports.AssetStore`, and the
  operator's `InventoryLoop` keeps the `AIAsset` CRs through
  `app.DiscoverAssets`.
- B216 (closed): the chart passes the guard's `-audit-log` from
  `guard.auditLog` (an S3 Object Lock location or a volume, signed
  checkpoints, Rekor). It is off while both are empty.

Facts the model records that are easy to get wrong:

- OPA is a library in each binary that decides, not a sidecar or a service.
- The operator consumes no events, and the worker never calls the guard.
- No Cigua binary exports OpenTelemetry. Metrics are Prometheus; the OTel
  Collector is used for SIEM delivery and as the source of OBI spans for
  `cigua inventory`.
- The store forwards nothing it receives, and its alert channels are the
  only place `dev.cigua.alert.fired.v1` comes from.

## Keeping the model current

Update this page in the same change when you:

- add, remove or rename a binary, a chart workload, a port or a route
  (container catalog, interfaces, deployment);
- add a port to `core/ports`, an adapter that implements one, or a use case
  (the engine's port table);
- add a reconciler or a CRD (operator);
- add or start emitting a CloudEvents type (events);
- accept or reject one of the proposed ADRs above (move it into the
  diagrams, or drop it).

To check a claim, start from the source column: `cmd/*/main.go` and
`internal/wiring/` for what a binary wires, `deploy/helm/cigua/templates/`
for ports and policies, and the `var _ ports.X` assertions in
`adapters/outbound/` for which adapter implements which port.
