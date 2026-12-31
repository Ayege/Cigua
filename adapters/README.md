# adapters

Interface adapters (ADR-0003). They depend on `core/ports`, never the reverse.

- `inbound/`: grpc, http Scan API (a refusal answers the status of its
  error kind, mapped once in `httpapi.refuse`, B314), cli, ext_proc (peer trust, the XFCC parser, route and server from Envoy's request attributes; ADR-0042, ADR-0043) and the guard (wire formats
  chosen by `catalog/providers.yaml`, including Bedrock's binary event stream;
  ADR-0037; on a route whose GatewayPolicy lists MCP or A2A, every message
  that names a method must be JSON-RPC, and a route that lists one of them
  reads every message as that protocol, ADR-0015 amendment; each call
  reads the route's profile, protocols, MCP authorization and credential
  audience once, as one `guard.Route`, B366; A2A 0.3 (by
  method name) and 1.0.0 JSON-RPC, whose context and task ids it reads
  for `app.A2ABindings`, ADR-0048; encrypted reasoning items, OpenAI
  `encrypted_content`, Anthropic thinking signatures and redacted data,
  Gemini part `thoughtSignature` values and Bedrock Converse
  `reasoningContent` signatures and redacted content (B243), Gemini's
  OpenAI-compatible `extra_content.google.thought_signature` (B477),
  whole and streamed, which it reads for `app.ReasoningBindings`, ADR-0049),
  k8s reconcilers (the guard config holds SecurityProfiles, GatewayPolicies,
  AgentPolicies, AgentQuarantines and ResponsePlaybooks), and the
  web console (`console/`: server-rendered pages, no JavaScript, one embedded font (ADR-0092), filters and
  CSV/JSON downloads on every list; ADR-0025,
  ADR-0033; coverage rated with each profile's `spec.detectors.source`, as
  `cigua coverage` rates it, ADR-0079).
- `outbound/`: plugin runtime (gRPC plugins, local commands and
  containers, and `JobScanners`, which runs Scanner plugins as sandboxed
  Jobs in the cluster, B274; the plugin index's admission of each plugin,
  `pluginrt.NotAdmitted`, ADR-0079), opa, kyverno, argo, attest, registries,
  inventory (the inventory sources: Kubernetes, files, OTLP traffic, Cloud
  Custodian output, which includes AWS, Azure and Google Cloud identities
  with broad roles, and the CycloneDX AI-BOMs Cisco AI BOM and k8s-aibom
  write, `AIBOM`, B272; and `AIAssets`, the `ports.AssetStore` the operator's
  inventory loop keeps the AIAsset resources through, B214; it sets its
  own labels and keeps the ones others add),
  unreadfiles (the files of a scanned folder that are of a known model format
  and that no scanner reads, `ports.UnreadFiles`, B673),
  skillsource (the walk and the read of a skill folder's files for the LLM
  judge, no link followed, nothing outside the folder, each listed file
  with an identity that its other names share (device and inode on Unix,
  volume and file index on Windows) and with a stamp of its last change and
  the sum of its bytes, and a read that refuses a file that is not the one
  that was listed or that changed since, also to the same size; `ports.SkillSource`, ADR-0077),
  skilljudge (the opt-in LLM judge of skills: the Messages API without an SDK,
  the rubric, prices and the spending ledger; `ports.SkillJudge`, ADR-0077),
  intel (OSV threat-intel source and registry-name snapshots, ADR-0011),
  indicators (the feed of known malicious skills: its one byte form, the
  signature check with cosign or a key, and the cache; `ports.IndicatorSource`
  and `ports.IndicatorStore`, ADR-0086),
  registries (model fetch from Hugging Face, MLflow, Kubeflow Model Registry,
  OCI registries and https, behind `ports.ArtifactFetcher`, with OCI tar
  layers such as modelcars and KitOps ModelKits unpacked (gzip, and zstd
  decoded with the one package ADR-0084 allows here), docker credential
  helpers and `HTTPS_PROXY`; ADR-0037; and
  `HFProvenance`, the `ports.InventorySource` that lists Hub models with
  their author, gating, last change and pickle files over the same client,
  B268),
  store (file stores, including the advisory cache, alert suppressions and
  the guard's policy rollback marks, `-policy-state`, B232),
  kubestate (shared guard state in `cigua.dev` resources: approvals, grants
  and quarantines, written with compare-and-swap; one agent's approvals
  are listed by label, finished ones pruned, and the pending cap checked
  again after each create; ADR-0027),
  events (CloudEvents and alert channels: webhook, Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub, ServiceNow; the ticket channels look a ticket key up before each create: a Jira label, a GitHub issue body, a ServiceNow correlation_id; ADR-0030), targets (red-team targets: OpenAI, Open Responses, Anthropic, Azure OpenAI, Bedrock, Gemini, Cohere, HTTP template; ADR-0037), credentials (credential
  broker sources, Phase 17; `credentials/mtls`, a leaf package with the
  standard library and `core/domain` only, holds the X.509-SVID TLS helpers
  and plugin mTLS with pinned identities, ADR-0046; `credentials/credtest`
  holds test fixtures and `FIPSOnly`, which runs a test again under
  `GODEBUG=fips140=only`), containment (Tetragon, Falco and NetworkPolicy
  rendering), audit (hash-chained audit log), evidence (compliance evidence
  collectors; detection evidence credits only the detectors Cigua admits,
  `app.Uncredited`, ADR-0079), consoledata (the console's read model: Kubernetes, scorecards,
  Prometheus, Scan API, findings store with alert rules and suppressions,
  compliance reports, audit log, threat-intel cache, skill trust),
  scanapi (Scan API and store client: https or loopback only unless told otherwise, no redirects, capped answers), feedbackfile (reported misses and
  false positives awaiting review, JSON Lines, ADR-0035), sessionstore
  (per-session features for session assessment, in memory, with a
  contract suite in `sessionstoretest`; ADR-0036),
  flowstore (flow provenance, declared plans, A2A id bindings and the
  hashes of issued encrypted reasoning items in memory, behind
  `ports.ProvenanceStore`, `ports.PlanStore`, `ports.A2ABindingStore` and
  `ports.ReasoningItemStore`, with a contract suite in `flowstoretest`;
  ADR-0040, ADR-0048, ADR-0049), flowstore/jetstream (flow provenance,
  plans, A2A bindings, encrypted reasoning items and session features in
  NATS JetStream key-value shared by every guard replica, with
  compare-and-swap writes, deployment-keyed names and hashes, the
  binding's owner encrypted, a counted index for the reasoning items'
  store-wide bound, and fail closed on a lost or forged flow, plan,
  binding or reasoning record; a lost or forged session record is reported
  once and replaced, as session assessment fails open; ADR-0041, B227,
  B24). `opa` type-checks the Rego
  bundle against the JSON Schemas generated from the use cases' input
  types, and turns a rule output without a known `action` into a block that
  names the rule (B173). Its `Test` runs the Rego unit tests with coverage tracing and
  reports the policy lines they evaluate, test files left out (`cigua
  policy test --threshold`, B295).
- `present/`: OCSF, SARIF (render, and read other tools' logs as
  `ports.FindingImporter` for `cigua import sarif`, B282), CycloneDX
  (render, and `Parse` for the AI-BOMs `inventory.AIBOM` reads, B272),
  Kubescape (reads its JSON reports, `ports.FindingImporter` for
  `cigua import kubescape` and `cigua posture --kubescape`, B273,
  ADR-0073),
  PolicyReport, OSCAL (render and read), CLI table/JSON; `ocsf/incident.go`
  renders incidents as OCSF Incident Findings (class 2005), and `incident/`
  holds the words, table and JSON of incidents and the entity graph that the
  CLI and the console share (ADR-0081).

Starts in Phase 1 (presenters, plugin runtime).
