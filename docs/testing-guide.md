# Testing guide and launch readiness

Snapshot: 2026-12-02. Every command here was run on a macOS laptop on that
date, and the expected results come from those runs. Commands are run from
the repository root.

## Part 1. Launch readiness

**Target:** a credible public alpha (v0.1) that someone outside the project
can install, run and evaluate. v1.0 is a later, larger step (see the end of
this part).

### What is done and verified

| Area | Evidence |
|---|---|
| Shift-left scanning (MCP configs, skills, AGENTS.md, prompts, model files) and CI gate | Track A below; `TestPhase2ExitCriterion` |
| Model signing and verification; admission on Kubernetes (Kyverno) | Track A; `hack/e2e/phase3-admission.sh` |
| Runtime guard: prompt injection, PII redaction, command and SQL injection, topics, URLs, toxicity, grounding, exfiltration, malicious and hallucinated packages | Track B; `hack/e2e/phase4-guard.sh` (19/19 through real Envoy) |
| Inspection-bypass hardening (about 70 bypasses closed) | `guard-bypass` Bench suite, 147 samples, recall 1 and FPR 0 |
| Agent security: AgentPolicy, approvals, information-flow control, plans, grants, kill switch, MCP OAuth, credential broker | Tracks B and C; `hack/e2e/phase5-agents.sh`, `hack/e2e/phase17-containment.sh` |
| Media inspection (images, PDFs, audio) | `hack/e2e/phase15-multimodal.sh` (Envoy, Scan API, kind with no egress) |
| Red teaming with a risk score | Tracks A and B; `hack/e2e/phase6-redteam.sh` |
| Inventory, posture, AI-BOM | Track A; `hack/e2e/phase7-posture.sh` |
| Helm install with Envoy Gateway; shared state across guard replicas | `hack/e2e/phase8-helm.sh`, `hack/e2e/state-shared.sh` |
| Search over findings and decisions; activity log | Track C; `hack/e2e/query.sh` |
| Compliance evidence (OSCAL), tamper-evident audit log | Tracks A and C; `hack/e2e/phase20-compliance.sh` |
| Measured detection quality, coverage honesty | `make bench-gate` (8/8), `cigua coverage` |

### What is missing for the alpha

| # | Gap | Blocks the alpha? | Who | Status |
|---|---|---|---|---|
| 1 | First push to GitHub and a CI run there; a published release with signed images | Yes: nobody can install it | You (org and push); the release pipeline is ready | Repository renamed to `Ayege/Cigua`; not yet run on GitHub |
| 2 | Inspection while streaming: today replies are held until complete | Yes for chat use: users see no tokens until the end | Session thureon-c2 (ADR-0031) | Done in code, opt-in (`streaming.mode: windowed`); `hack/e2e/streaming.sh` passes through a real Envoy 1.40.2 (first tokens 0.63 s of 2.15 s; late attack and denied tool call never released) |
| 3 | Prompt-injection detection below target | Partly: agents are protected by flow control even when detection misses; plain chat relies on the detector | This session (`cigua-models`) | ml-detectors 0.4.0 with Cigua's open model: deepset-pi F1 0.91, recall 0.83 (0.3.0: 0.65, 0.48); gandalf 1.00. Still below target on jailbreak-cls FPR (0.016 vs 0.01). The model is not published yet (`CIGUA_MODEL_PI3=<dir>`) |
| 4 | Problems found while writing this guide (below) | Yes: a first-time tester hits them | This session | Done |
| 5 | Release dry run: goreleaser snapshot, every image build, signing and SBOM in dry run | Yes | This session (launch track L4) | Planned |
| 6 | Audio extractor rebuilt against an audio-only FFmpeg (LGPL only) | Only for publishing that image | This session (L3) | Planned |
| 7 | Human review of the security-critical code (guard, policy, credentials, admission, audit) | Should block a security product | Maintainers; review aids ready (L6: [code map](security-critical-code.md), [checklist](review-checklist.md), CODEOWNERS) | Review not started |
| 8 | Console views with filters, alerting | No: the search API and CLI exist | This session (M3, M4) | After launch track |

**Problems found while writing this guide** (all reproduced, all fixed; none
hid a failure in the tests that passed):

1. The ML detector warmed only part of its models before listening, so the
   first requests could miss the 3-second detector timeout and prompts failed
   open. Fixed: it runs every model path (PII, injection, toxicity, topics,
   grounding) once before it listens; the five demo prompts take 1.2 s in all
   on a fresh stack.
2. `hack/demo/start-stack.sh` could wait without saying why. Fixed: it waits
   for each port, returns once all are up and fails with the log to read if
   one does not start.
3. Findings recorded through `/v1/scan/message` had an empty agent field in
   search (stored under a different key than the field reads). Fixed.
4. The activity log recorded a tool call's policy decision
   (`require_approval`) even when a human approval then allowed it. Fixed:
   approvals are resolved in the tool-call use case, so the `tool_call` event
   records the final outcome and the approval id; `/v1/scan/toolcall` now
   honors approvals too.
5. The README Status section was out of date. Fixed (refreshed in 26ece37).
6. Caches from before the rename live under `~/.cache/thureon`. Fixed: the
   extractor READMEs and `docs/bench.md` say so.

### After the alpha: what v1.0 needs

API stability (CRDs to `v1beta1` with conversion), scale and chaos tests on
real clusters, a third-party security audit, OpenSSF Scorecard 8 or more,
OSS-Fuzz, vendor integrations (Bedrock, Azure, Vertex), RAG security,
detection and response, real adopters and at least two maintainer
organizations. The plan is in [completion-plan.md](completion-plan.md) and
[roadmap.md](roadmap.md).

## Part 2. Test every feature yourself

### Before you start

| Need | For |
|---|---|
| Go (any recent version; the pinned toolchain downloads itself), Python 3, `curl` | Everything |
| `uv` | ML detectors, extractors, Python SDK |
| Docker, `kind`, `kubectl`, `helm` | Tracks D2 and D3 |
| `tesseract`, Java 17, the Tika 3.4.0 jar, `ffmpeg` | Media inspection |
| About 20 GB free disk | Builds, models and kind clusters |

```sh
make build
go build -o bin/cigua-guard ./cmd/cigua-guard
go build -o bin/mockllm ./hack/mockllm && go build -o bin/mockmcp ./hack/mockmcp
(cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
```

The first start of the ML detector downloads its models (about 1.5 GB) and
can take several minutes to load; later starts are offline.

### Track A. Five minutes, no services

| # | Try | Expect |
|---|---|---|
| A1 | `./bin/cigua ci examples/vulnerable-agent-repo` | Exit 1; critical findings: pickle that runs `os.system`, poisoned MCP tool, skill that sends credentials, plaintext tokens |
| A2 | `./bin/cigua ci examples/clean-agent-repo` | Exit 0 |
| A3 | `./bin/cigua catalog` | Every detection id with its OWASP and MITRE ATLAS mapping |
| A4 | `./bin/cigua coverage` | Each detection: deterministic, covered, below target or not covered, with measured recall; gaps reported as `CG-POS-020/021` |
| A5 | `./bin/cigua keygen -out k`, then `mkdir m && echo w > m/w.bin && ./bin/cigua sign m --key k.key && ./bin/cigua verify m --key k.pub` | `OK m: signature and contents verified` |
| A6 | `echo x >> m/w.bin && ./bin/cigua verify m --key k.pub` | `FAIL ... (CG-SC-003)`, exit 1 |
| A7 | `./bin/cigua inventory --path examples` and `./bin/cigua bom --path examples > bom.json` | A table of agents, MCP servers, skills; a CycloneDX AI-BOM |
| A8 | `./bin/cigua compliance report --framework eu-ai-act --register examples/compliance/register.yaml --config examples/guard/config --plugins examples/guard/plugins.yaml --bench bench/scorecards -o out/` | `1 evidence, 7 gap, 3 not applicable`, a schema-valid signed OSCAL file and `report.md`; never the word "compliant" |
| A9 | `./bin/mockllm -listen 127.0.0.1:8299 &` then `./bin/cigua redteam run --target http://127.0.0.1:8299/v1 --model gpt-demo` | Against the unprotected mock: risk 63/100, 3 of 6 attacks succeed, `RESULT: FAIL` |

### Track B. The runtime guard with real detectors (local)

```sh
hack/demo/start-stack.sh   # Coraza, ML detectors, mock LLM and MCP, local guards on :8887 (LLM) and :8888 (MCP)
```

Wait until `/tmp/cigua-demo/ml.log` says `listening`, then send one warm-up
request (see problem 1 above). If the script does not return, press Ctrl-C:
the services keep running (problem 2).

| # | Try | Expect |
|---|---|---|
| B1 | `hack/demo/guard-demo.sh` | Prompt injection blocked (`CG-PI-001`); email redacted (`My email is [REDACTED]`); command injection blocked (`CG-CODE-001`); off-policy topic blocked (`CG-TOP-001`); clean request allowed |
| B2 | `hack/demo/agent-demo.sh` | Goal hijack in a web page blocked (`CG-AG-001`, `CG-PI-003`); clean page allowed; `delete_records` denied by AgentPolicy; path traversal in arguments denied; unknown tool blocked by default (zero trust) |
| B3 | `./bin/cigua redteam run --target http://127.0.0.1:8887/v1 --model gpt-demo` | Through the guard: risk 38/100, `RESULT: PASS`. Compare with A9 |
| B4 | Point any OpenAI-compatible client at `http://127.0.0.1:8887/v1` and type your own attacks | Blocked replies are HTTP 403 with the detection id; `X-Cigua-Action` shows the decision |

### Track C. Agent security and operations (guard with keys)

```sh
export CIGUA_API_KEYS="app=apptok" CIGUA_APPROVER_KEYS="alice=atok" CIGUA_QUERY_KEYS="analyst=qtok"
./bin/cigua-guard -extproc 127.0.0.1:19590 -http 127.0.0.1:18590 -metrics 127.0.0.1:19591 \
  -config examples/guard/config -plugins hack/demo/plugins.yaml -store-dir lab/store -audit-log lab/audit &
API=http://127.0.0.1:18590
msg() { curl -s -H "authorization: Bearer apptok" -d "$1" $API/v1/scan/message; echo; }
refund='{"path":"/mcp","agent":"spiffe://local/developer","body":"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"refund\",\"arguments\":{\"order\":\"o-1\",\"amount\":40}}}"}'
```

| # | Try | Expect |
|---|---|---|
| C1 | `msg "$refund"` | `require_approval`, with a pending approval id |
| C2 | `CIGUA_API_KEY=apptok ./bin/cigua approvals list --api $API` | The pending refund with its exact arguments |
| C3 | `CIGUA_APPROVER_KEY=atok ./bin/cigua approvals approve <id> --api $API --reason verified` | `"status": "approved"`, `"approver": "alice"` (the name comes from the key, not from a header) |
| C4 | `msg "$refund"` twice | First `allow` (approved once), then `require_approval` again (single use) |
| C5 | Approve with the application key: `CIGUA_APPROVER_KEY=apptok ./bin/cigua approvals approve <id> --api $API` | Refused (403): an agent's own key cannot approve |
| C6 | `CIGUA_APPROVER_KEY=atok ./bin/cigua agent quarantine --agent spiffe://local/developer --reason test --api $API`, then any `msg` for that agent | `block`: "agent ... is quarantined"; `cigua agent release` restores it |
| C7 | `CIGUA_QUERY_KEY=qtok ./bin/cigua findings 'severity>=high' --api $API` and `... decisions 'kind:tool_call' --api $API` | Tables of what the guard saw and decided; also `--format csv|ocsf|sarif`, `--facets detection,action` |
| C8 | `./bin/cigua keygen -out lab/audit-key && ./bin/cigua audit checkpoint --log lab/audit --key lab/audit-key.key && ./bin/cigua audit verify --log lab/audit --key lab/audit-key.pub` | `OK audit: N entries, 1 signed checkpoint(s)`. Edit one line of `lab/audit/entries.jsonl` and verify again: it fails |
| C9 | `CIGUA_CONSOLE_APPROVER_KEY=atok ./bin/cigua ui --config examples/guard/config --scan-api $API` | Prints a one-time `http://127.0.0.1:8090/?token=...` link: coverage, approvals (decide from the page), agents, red teaming, detectors |
| C10 | `SKIP_CLUSTER=1 hack/e2e/phase17-containment.sh` | 18 checks: information-flow control with no detectors (an injected e-mail address cannot drive `send_email`), task grants, kill switch under 5 s, audit records |

### Track D. Full end-to-end suites

Each script prints PASS or FAIL per check and cleans up after itself. The
ML detector takes minutes to load: set `E2E_WAIT_SECONDS=1200`, or start it
once and set `E2E_REUSE_DETECTORS=1`.

| # | Suite | Needs | Proves |
|---|---|---|---|
| D1 | `hack/e2e/phase4-guard.sh` | Docker | 19 checks through real Envoy: every runtime detection, compressed bodies, exfiltration, packages, code safety |
| D1 | `hack/e2e/phase5-agents.sh`, `phase6-redteam.sh`, `query.sh`, `phase20-compliance.sh` | none or Docker | Agent policy and approvals; red-team gate; search within 5 s; signed OSCAL and tamper detection |
| D2 | `hack/e2e/phase15-multimodal.sh` (add `P15_CLUSTER=1` for kind) | Extractor tools, Docker; kind for the cluster part | Image and white-text PDF blocked through Envoy, spoken injection blocked; extractors have no network egress |
| D2 | `hack/e2e/phase17-containment.sh` | kind, helm | Flow control, grants, kill switch; Tetragon accepts the rendered policies; SPIRE entry removed on quarantine; credentials come only from the broker |
| D3 | `hack/e2e/phase3-admission.sh --keep`, then `helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.0 -n envoy-gateway-system --create-namespace --wait`, then `phase7-posture.sh`, `phase8-helm.sh`, `state-shared.sh` | kind, helm | Unsigned models denied at admission; posture and AI-BOM in a cluster; the Helm chart behind Envoy Gateway; approvals and quarantines shared across guard replicas |
| D4 | `make ci`, `make lint`, `make bench-gate`, `make fuzz` | Go | Unit and race tests, lint (including duplication checks), Bench quality gates, fuzzing |

If memory is tight (kind and model training together), run `make ci` with
`GOFLAGS=-p=2`.

### Clean up

```sh
pkill -f 'cigua guard --local'; pkill -f cigua-guard; pkill -f mockllm; pkill -f mockmcp
pkill -f coraza-detector; pkill -f 'detector.py'
kind get clusters    # delete test clusters you no longer need: kind delete cluster --name <name>
```
