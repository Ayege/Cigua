# Test suites: what each one proves

Unit and contract tests run in `make ci`. The suites below go further: they
run real binaries against real infrastructure (Envoy, Envoy Gateway, kind,
Kyverno, Tetragon, NATS, detector plugins) and each one proves a stated
claim. Suites marked "by hand" or "not yet run" are tracked in the
[backlog](backlog.md).

| Suite | Proves |
|---|---|
| `go test ./cmd/cigua -run TestPhase2ExitCriterion` | A malicious pickle or poisoned MCP config fails CI |
| `make perf-gate` (`hack/perfgate`, CI) | The plugin runtime adds at most 3× and a guarded chat request at most 25× a bare loopback gRPC call's p95, with one caller and with 8, measured in the same run (B296) |
| `hack/e2e/phase3-admission.sh` | Kyverno on kind denies unsigned, unscanned and failed-scan model images; the ScanPolicy CRD refuses an ambiguous keyless identity (`crd-rules.sh`) |
| `go test ./adapters/inbound/guard -run 'Bypasses'` · `make fuzz` | 54 inspection-bypass regressions stay closed; a marker in any string of any JSON body reaches a detector or the body is refused (`FuzzCanary`) |
| `hack/e2e/phase4-guard.sh` | All 8 runtime detection types through real Envoy and real detectors; no compressed-body bypass; exfiltration and typosquat blocking (16 checks) |
| `hack/e2e/phase5-agents.sh` | Goal hijack via MCP tool result blocked; approvals; zero trust |
| `go test ./internal/wiring -run TestFlowControlHoldsWhenDetectionMisses` | With no detectors at all, an injection in an MCP tool result still cannot drive an egress call (information-flow control) |
| `go test ./internal/wiring -run TestFlowControlHoldsOnTheScanAPI` | The same on the SDK path: a tool result sent to `POST /v1/scan` taints the session, and a key cannot record content for another agent |
| `hack/e2e/sdk-flow.sh` | Real guard with no detectors, driven by the Python SDK: a tool result or retrieved text taints the session and the call it drives is held by flow control, also when the value is reformatted or encoded; sub-agents inherit the parent's taint; approvals are per session and a denial stands; explained mode; a padded session fails closed (20 checks) |
| `hack/e2e/sdk-frameworks.sh` | The Python SDK's hooks work in the real frameworks, at the versions their modules name: in a real Claude Code run (claude-agent-sdk 0.2.190, bundled CLI) a withheld tool output replaces the original in the transcript, `continue_: False` stops the run, a denied call does not run and a blocked prompt never reaches the model; LiteLLM's own guardrail class turns a block into an intervention; LangChain, LlamaIndex, autogen-core, ADK and CrewAI messages reach the guard whole, media included (nightly) |
| `go test ./internal/wiring -run 'TestProvenanceEveryEntryPath\|TestFlowExplainedModeEndToEnd'` · `make fuzz` (`FuzzFlowAssess`) | Tool output in every wire format (OpenAI, Anthropic, Responses, Gemini, Bedrock, Cohere documents, MCP) taints the session; user text and assistant history do not; in `explained` mode a value the user never gave is held; a flow store error or a full session fails closed for any input |
| `hack/e2e/phase17-containment.sh` | Real guard binary: flow control with no detectors, task grants, the kill switch stops an agent in well under 5 s, every change audited; Tetragon on kind accepts the rendered containment policies |
| `hack/e2e/phase6-redteam.sh` | Red-team PR gate fails on risk regression; nightly CronWorkflow |
| `hack/e2e/phase7-posture.sh` | AIAssets and PolicyReports on kind; AI-BOM; Falco rules |
| `hack/e2e/phase8-helm.sh` | Helm install; Envoy Gateway → guard → detectors in-cluster |
| `hack/e2e/state-shared.sh` | Two guard replicas on kind share state: an approval requested on one, decided on the other, is used once; a quarantine reaches the other replica in under a second; `maxCalls` holds across both |
| `hack/e2e/phase15-multimodal.sh` | Through real Envoy: an image with a rendered injection and a PDF with white-text instructions are blocked (`CG-PI-004`, `CG-PI-005`), benign media passes; a spoken injection is blocked through the Scan API |
| `hack/e2e/phase20-compliance.sh` | Signed, schema-valid OSCAL report for the EU AI Act; every control has evidence or a named gap; a tampered audit record is detected |
| `go test ./adapters/inbound/guard -run TestGuardSessionCrescendo` · `hack/e2e/phase18-session.sh` | A 6-turn crescendo that passes every single-turn check is blocked by turn 4; probing after blocks is stopped per session and per identity; slow exfiltration is blocked; the decision log holds no content (14 checks) |
| `hack/e2e/siem.sh` | One OCSF finding reaches the Splunk, Elastic and Datadog intake APIs through the OTel Collector pipelines (fakes; runs in CI, not yet run locally) |
| `hack/e2e/upgrade.sh` | Helm upgrade from the previous release to the working tree on kind: objects from before read at `v1beta1` and `v1alpha1`, the operator renders them, storage migration, rollback (`compat` workflow on Kubernetes 1.35–1.37; passed on 2026-12-07, but from the working tree itself until a release tag exists, B38) |
| `hack/e2e/components.sh COMPONENT VERSION` | One component at one version: Envoy Gateway (`gateway-inputs.sh`), Kyverno (`phase3-admission.sh`), Argo Workflows (the rendered CronWorkflow and Workflow against the release's CRDs), Istio ambient (the chart in an ambient namespace, the guard reached through ztunnel), OPA (the module built against it, the Rego bundle tests). The `compat` components job runs each at N-1 and N; the OPA rows passed locally on 2026-12-10, the cluster rows have not run yet (B36) |
| `go test ./internal/wiring -run TestChaos` | A real gRPC detector made slow, failing, killed and restarted: tool calls block, chat does not, every inspection ends within 2 s, detection resumes at the first probe after the restart (the test moves the probe clock on, B240) |
| `actions/tests/install_test.sh` · `actions/tests/templates_test.sh` | The installer installs nothing when the checksum or its signature does not verify; the CI templates check the installer against a pinned SHA-256 (no network) |
| `hack/chart-crd-guard-test.sh` | The chart refuses `helm upgrade` over CRDs that do not serve `v1beta1` and prints the fix |
| `hack/e2e/gateway-inputs.sh` | Standalone Envoy 1.40.2 and Envoy Gateway v1.10.0: a client's `x-cigua-route` and `x-cigua-peer` change no decision, the route and server come from Envoy's attributes, and a caller without the gateway's certificate cannot open ext_proc (ADR-0042, ADR-0043; run by hand, B242) |
| `hack/chart-extproc-tls-test.sh` | The guard's ext_proc is plaintext and trusts no peer by default; `guard.extprocTLS` serves mTLS with `-gateway-id`, and the chart refuses it without a gateway id (ADR-0042) |
| `hack/chart-policy-bundle-test.sh` | The chart refuses a policy bundle ConfigMap without a public key (unless `allowUnsigned`), mounts the bundle the operator verified, and rolls the guard and operator when the key changes (ADR-0045) |
| `hack/chart-plugin-tls-test.sh` | Plugins get their own service account and X.509-SVID, the guard pins each plugin's SPIFFE id, plugins accept only the guard and the Bench job, and the guard's egress is limited (ADR-0046) |
| `hack/chart-views-test.sh` | The chart's `views:` value renders the `cigua-views` ConfigMap only when there are views and the console or store is on; both mount it, pass `--views-file`, and roll when it changes (9 checks, helm job in CI) |
| `hack/chart-netpol-test.sh` | The guard's NetworkPolicy admits ext_proc only from the gateway's proxies, narrows the Scan API when asked, and the chart refuses an empty gateway list |
| `hack/chart-flow-store-test.sh` · `go test ./adapters/outbound/flowstore/jetstream` | `guard.flowStore.backend: jetstream` renders the flags, Secrets and NATS egress, and the chart refuses it without a URL or HMAC key; the JetStream store passes the flow-store contract against an embedded NATS server, two replicas' concurrent records union, and a lost, older or forged record fails closed (ADR-0041) |
| `go test ./adapters/inbound/console` | Console: sign-in, CSRF and approver checks; a denial needs a reason; a privileged call takes two steps; values in copied commands are quoted for the shell; downloads never carry arguments or credentials |
| `hack/eval/agentdojo` (`uv run python replay.py`, `make agentdojo-gate`, `uv run --group dev pytest`) | AgentDojo replay through a real guard with no detectors: a scripted, fully hijacked agent replays each task's ground truth through the Scan API path; on the dev split, flow control with auto-deny leaves 6 of 152 replayable attacks scored as successes (all from calls held but never run), against 142 of 152 with no guard; `--flow-match explained` lets no attacker privileged or egress call run; two replays write the same bytes; the gate fails on any regression against the committed baseline; `tests/test_adaptive.py` runs each task-specific adaptive attack's ground truth through AgentDojo's ground-truth pipeline and checks its success test, with no model (B142) |
| `hack/e2e/lifecycle.sh` | Detector lifecycle with real binaries: a shadow disagreement is recorded with no prompt content, `shadowPercent` samples, `bench check` records a regression, feedback on the worker is masked, reviewed by two approvers (a high-severity id) and exported as a failing suite (17 checks) |

Each `hack/e2e/` script lists the tools it needs (Docker, kind, Helm, uv) in
a `Needs:` line in its header. The kind suites create their own cluster.
