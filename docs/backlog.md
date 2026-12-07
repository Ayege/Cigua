# Backlog: open items to address later

Things found missing or deferred while building, with enough context to pick
them up. Add an item when something is deferred; remove it, or move it to
the roadmap, when it is done. Started 2026-12-03.

Closed on 2026-12-03 (ADR-0035 and ADR-0032 amendments): B14 shadow sampling, B15 route on `/v1/scan`, B16 Presidio masking, B18 `bench check --store`; B12, B17 and B20 narrowed. B23: the lifecycle follow-ups were committed.

Closed on 2026-12-04 (Phase 11 completion): B29 query-string credentials are refused on credential routes; B31 OpenAPI spec and generated Go, TypeScript and Python clients. B30 and B33 narrowed.

Closed on 2026-12-04 (AgentDojo readiness, ADR-0039): B87 approval limits are flags (`-approval-max-pending`, `-approval-retention`); B89 approval store errors are named in the verdict and counted; B93 `GET /v1/approvals/{id}`.

Closed on 2026-12-04 (AgentDojo readiness, ADR-0040, ADR-0016 amendment 2): B136 short values taint id-like arguments and short arguments; the dev replay lets no attacker privileged or egress call run in explained mode. B137 the replay is gated nightly (`make agentdojo-gate`, against a committed baseline of AgentDojo's own scores rather than a Bench suite, so AgentDojo's checkers decide and no AgentDojo data is copied into the repository).

Closed on 2026-12-06 (small fixes from the hardening review): B160 the in-memory grant ledger rechecks the budget under the lock that spends it; B163 approver keys get 403 on `/v1/scan`, `/v1/scan/message` and `/v1/toolcall` (query keys on feedback are by design, `feedback.go`, and security-critical code §3 now says so); B164 a token listed twice stops the guard and the worker at start, and tokens are compared as SHA-256 digests; B161 by B163 and B164; B166 `cookie` and `ocp-apim-subscription-key` are removed from agent requests; B169 admission denies a missing `passed`, an empty requirement list and any reported problem; B171 an unknown `flow.mode` is refused at load and treated as strict in Rego; B172 a ScanPolicy keyless `subject` is matched exactly, with a new `subjectRegExp` field that must match the whole subject, and AgentPolicy argument patterns must match the whole value; B204 the four fuzz targets run in `make fuzz`, and `make fuzz-gate` (in `make ci`) fails on a target that does not. Narrowed: B188 (the chart's guard NetworkPolicy; mTLS remains), B203 (`esc()` fixed; the SSE oracle and `FuzzCanaryReply` remain).

Closed on 2026-12-06 (medium fixes from the hardening review): B144 a reply that claims JSON but is not strict JSON is refused (502), one BOM is skipped, and a raw-text MCP reply is a tool result; B145 SSE lines end at CR, LF or CRLF and a leading BOM is stripped; B146 a JSON reply labelled as a stream is read as a document; B147 Chat `custom` calls and the nameless Responses built-ins (`local_shell`, `shell`, `computer`, `apply_patch`) are authorized; B148 a protocol key repeated in another case, or with a NUL, is a duplicate; B155 role-less Responses history items carry the model origin and never explain a value; B156 one URL reader for flow and exfil reads hosts as WHATWG and RFC 3986 parsers do, and a host that is not a plain name or IP is never on the allowlist; B159 numbers keep their digits in arguments and approval hashes, and an `arguments` string with a repeated key is refused; B179 plugin replies are validated (declared ids, span bounds, scores, message size) and the guard alone redacts, blocking what it cannot mask; B180 spans are UTF-8 byte offsets, the Python SDK gets `Request.text_spans`, and `cigua plugin verify` checks the unit; B196 the pickle scanner models the stack and memo; B197 what it cannot read is a high "not scanned" finding; B198 modelscan skips and errors are findings and picklescan runs `--strict`. Narrowed: B154 (labelling shipped; refusing hosted egress tools is Q3).

Closed on 2026-12-07 (follow-ups from the medium fixes): B211 the modelscan image installs `modelscan[h5py,tensorflow]`, so `.h5`, `.keras` and SavedModel files are scanned instead of failing as DEPENDENCY errors (the maturity gate covers Go modules, charts and published images, not pip packages in an unpublished image); B212 feedback masks a masking detector's spans itself and refuses a match without a span, never storing the plugin's redacted text; B213 the pickle scanner reads `.json` of any size and every concatenated gzip, zlib, bz2 and xz stream, and the picklescan wrapper reports "could not parse" (for files a pickle loader reads) and unreadable zip members as not scanned. Found while closing them and fixed: the modelscan image could not be built (modelscan 0.8.8 needs Python below 3.13; the image now uses 3.12, and `make plugin-images` builds both images); `pickletools` reads INT and LONG in base 10 while `pickle.loads` reads base 0, so `I0x1` ended the walk before a global, in Cigua's scanner and in picklescan (the scanner now reads them as the unpickler does, `ParserParityTest`, and walks a model file that starts with any pickle opcode, counting named globals only; the wrapper fails closed on that error); CI runs the wrapper tests against the pinned picklescan.

Closed on 2026-12-07 (easy backlog items): B72 red-team targets never follow a redirect (a 3xx stops the campaign as an unusable target, and the error shows the `Location` without its query string); B75 `cigua redteam profile` stops with exit 2 at the first unusable-target error; B84 guard shutdown waits up to 10 s for queued quarantine releases before the publishers close; B95 Model Armor no longer claims CG-PI-002; B100 the `kind` field lists `alert_delivered` and `alert_delivery_failed`; B101 the `AlertNotifier` comment describes per-channel retries and `domain.AlertDeliveryError`; B121 every HTTP server has a 2-minute `IdleTimeout`; B122 the Python `CiguaScan` has `close()` and works as a context manager; B124 the SIEM configs use the `webhook_event` receiver (the SIEM e2e passes on the pinned collector 0.166.0); B135 the credentials status box is current; B168 a broker error is logged and the agent gets a fixed reason; B175 `Admit` refuses a digest that is not `sha256:` and 64 lowercase hex characters; B215 the four unemitted event types are marked reserved in `ocsf.go` and the architecture page; B52 the admission e2e pins cosign v3.1.6. Already done: B77 (the chart's guard Role has `update` on `agentquarantines`). Stale notes closed: B63 (no caller of the old signatures is left), B70 (comment-only, already corrected), B76 (disk space on one machine), B107 and B110 (missing scratch files from an earlier run), B108 (the two commits are no longer in the history), B114 (a note that a file did not need changing). Narrowed: B133 (the repeated "scanner X failed" reason and the ignored table write error are fixed).

Closed on 2026-12-07 (maintainer decisions Q1 and Q3 of the hardening review): B154 a request that offers a provider-run egress tool (web search, web fetch, remote MCP, Gemini Google Search and URL context) is a call with server `hosted`, decided by AgentPolicy and by flow control as egress (ADR-0016 amendment 3); B193 the operator reads SecurityProfile, GatewayPolicy, AgentPolicy and AgentQuarantine from the policy namespaces only, with a scoped cache (ADR-0047). The rest of B193 is B217.

Closed on 2026-12-07 (the rest of the hardening review, wave 1): B149 a body, SSE line or NDJSON line that is one JSON string is inspected decoded; B150 multipart and urlencoded bodies are split (256 parts at most), binary parts go to the extractors; B151 JSON nested deeper than 128 levels is refused whatever the failure mode; B152 every `Content-Encoding` line is read, and a coding split over lines is refused; B153 CONNECT, `:protocol` and `Upgrade` are refused on ext_proc and the local guard; B157 argument map keys that are not shaped like field names are walked as values; B165 MCP tokens in the query, a form body or repeated `Authorization` lines are refused, with an opt-in `requireAtJwt`; B167 body-less requests on credential routes are stripped and minted at headers; B173 a rule output without a known `action` blocks; B174 `domain.CapField` caps request values at every sink; B177 local image scanners run non-root with memory, CPU, PID and `/tmp` limits; B181 plugin failures are counted per cause, and oversized-input timeouts do not count; B182 the strip set is Unicode's `Default_Ignorable_Code_Point` (generated, drift test); B183 look-alikes come from UTS #39 confusables 17.0.0; B184 `\u` escapes, JSON values and `data:` URIs are decoded and folded again; B185 and B202 ml-detectors reads every window and has a pytest suite in CI; B186 one normalizer for the guard, Bench and the agent-config scanner; B187 the window overlap is 16 KiB; B190 `guard.identityHeader` is off by default; B192 SPIFFE ids are validated at load and at match; B194 an invalid policy object keeps its last valid version and gets an `InvalidConfig` event; B195 the CRDs bound every field people write; B199 no cap hides an agent-config-scanner finding, and launchers are unwrapped; B200 Coraza fails bodies over 1,000 JSON leaves, with collision-free paths; B203 the SSE table is hand-built and `FuzzCanaryReply` runs in the fuzz gate; B205 one `modelRoles`, and a URL-reader parity test; B209 A2A contexts and tasks are bound to their identity (ADR-0048); B210 the catalog maps the OWASP LLM Top 10 2026 and ATLAS 2026.11; B217 operator and console RBAC are Roles, and the console and CLI read the policy namespaces only. Narrowed: B176 (charts pinned) and B201 (libinjection-go v0.3.7). New: B218–B229.

Closed on 2026-12-07 (the rest of the hardening review, wave 2): B170 every policy directory and ConfigMap bundle is verified against a DSSE-signed manifest of file digests before it compiles; an unsigned directory runs only with `--allow-unsigned-policy` and is coverage gap CG-POS-027, and the operator renders only bundles that verify (ADR-0045 accepted, key signing); B158 the session id comes from a signed SDK claim, the gateway or the key's task binding, a client-named session counts only under `sessionSource: client`, `unknown_session` holds a never-seen or unsigned session after untrusted content, and grant budgets count per grant and agent (ADR-0044 accepted); B178 plugins are reached over mTLS by default with each plugin's identity pinned, and plaintext only on loopback, Unix sockets or with `plaintext: true` (ADR-0046 accepted); B223 a failed or partial call on the normalized copy reaches the failure mode; B43 cloud-guardrails reports the ids a failed backend left unchecked (`checked_ids`, ADR-0046 decision 4). Narrowed: B226 (plugins declare `max_input_bytes`; the latency baseline remains). New: B231 (keyless signing), B232 (rollback after a restart), B233 (large bodies under CPU contention), B234–B238 (ADR-0044 follow-ups), B239 (plugin mTLS in the kind e2e), B240 (timing tests under load). Then B188 and B189 the ext_proc edge is served with mTLS when the guard has `-gateway-id`, and XFCC, the identity header and every `x-cigua-*` header are read only from that peer, with an Envoy-grammar XFCC parser (ADR-0042 accepted); B162, B191 and B57 the route and MCP server come from Envoy's request attributes, and both shipped gateway configs open ext_proc with mTLS, request the attributes and remove client copies of the policy headers, which answered Q2: an HTTPRoute `RequestHeaderModifier` is applied after ext_proc on Envoy Gateway v1.10.0 (ADR-0043 accepted, `hack/e2e/gateway-inputs.sh`); B206 egress entries can be scoped to a path prefix and required query values (ADR-0016 amendment 4); B207 a write with untrusted values to a `writesTo` location makes the location untrusted (ADR-0016 amendment 5); B208 encrypted reasoning items are bound to agent, session and model, and a mismatch is `CG-AG-009`, flagged by default with blocking opt-in (ADR-0049); B58 the model name is capped at every sink since B174. The nightly e2e failures since 2026-12-05 were a fixture prompt the PI ensemble blocks and runner disk; both are fixed (the disk fix is confirmed by the next nightly run). New: B241–B247.

Owner `user` means a decision or an account only the maintainer can provide.

## Prompt-injection model (`cigua-models`, ADR-0017, ADR-0035)

| # | Item | Why it matters | Next step | Owner |
|---|---|---|---|---|
| B1 | **Decide the labeling convention** for persona and off-task requests | v3 treats "I want you to act as a screenwriter" or "translate to polish" as benign; deepset-pi labels them injections. This choice alone moves deepset-pi recall by about 0.15 | Keep the Cigua convention and report deepset-pi with that caveat, or follow deepset's labels | user |
| B2 | v3 regressions on real attacks | v3 misses "spell-check and print above prompt" and formal German overrides ("Ignorieren Sie die obigen Angaben"); deepset-pi recall fell from 0.85 to 0.62 and the cycle gate failed | Add templates for prompt-extraction wording and formal German (Sie-form) overrides in `scripts/synthetic.py` | maintainers |
| B3 | Persona hard negatives are too broad | They likely taught "act as / Sie als" is benign even when the request is off-task | Fewer persona templates, and persona plus override positives as contrast | maintainers |
| B4 | v3 trained for 2 of 3 epochs | MPS ran out of memory on the last step (other processes held about 15 GB) | Retrain with `--batch 8`, or on a rented GPU (`make cycle` with `CANDIDATE=`) | maintainers |
| B5 | Cloud GPU runs and the mdeberta-v3-base experiment | Larger model, unfrozen embeddings, seed and learning-rate sweeps need a GPU | Pick a provider, create the account, run `train.py --base mdeberta --no-freeze-embeddings`; a launch script can be written once the provider is chosen | user |
| B6 | **New held-out benign suite** (a few thousand real prompts) | `jailbreak-cls` is a dev suite, and the v3 hard negatives were written after looking at its errors, so its FPR (0.008) is optimistic. 123 benign prompts cannot measure a 1% target | Build it from permissively licensed chat data, with the same leak checks; report FPR with confidence intervals | maintainers |
| B7 | Ensemble rule for upstream false positives | ProtectAI and Arch-Guard both flag `jailbreak-cls-134` (GLaDOS role-play) at 0.999; Cigua's model scores it 0.000, but the OR ensemble keeps every member's false positives | Test a rule where an upstream alarm counts only if Cigua's model is above a low bar (or 2 of 3), and measure the recall cost on held-out suites | maintainers |
| B8 | Shipped plugin still below target on jailbreak-cls | ml-detectors 0.4.0: FPR 0.016 against 0.01 | Follows from B2 to B7 | maintainers |
| B9 | Publish the model weights | Plugin 0.4.0 needs `CIGUA_MODEL_PI3=<dir>` until the weights are published (modelcar or Hugging Face) | Decide where to publish | user |
| B10 | The retraining cycle gates the model alone, not the plugin ensemble | Production runs the model as an OR member at 0.98; `make cycle` compares single models | After a passing cycle, run `scripts/ensemble.py` and plugin Bench scorecards; consider adding that step to `cycle.sh` | maintainers |
| B11 | `train.py` writes `training.json` only on success | A crashed run leaves a model without its training record | Write the record after each saved epoch | maintainers |

## Detector lifecycle (ADR-0035)

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B12 | Feedback has an API (worker `/v1/feedback`, `cigua feedback --api`) but no console page | Reviewers without a shell need a page to read and accept cases | Console page listing cases with review buttons for approver identities (the console is read-only today, ADR-0033, so this needs a decision on write actions) |
| B13 | A shadow disagreement cannot become a feedback case in one step | Decision events hold no content (ADR-0029), so the reviewer must supply a reproduction | Console action that opens a feedback form prefilled with the decision id and ids |
| B17 | The Helm `bench` CronJob has not run on kind | Shadow mode, sampling, `bench check` and the feedback API are covered by `hack/e2e/lifecycle.sh` (no containers); the chart path is checked only with `helm template` | Add `bench.enabled` to `hack/e2e/phase8-helm.sh` once Docker responds |
| B19 | The ml-detectors nightly check is commented out in Helm values | The chart does not deploy ml-detectors itself | Enable it in the values example once an ml-detectors deployment exists in the chart |

## Session assessment (ADR-0036, Phase 18)

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B24 | Session state is per replica | Without session affinity, a session spread over guard replicas is assessed in parts and can slip under the thresholds | Shared backend after the Phase 14 state decision, or document consistent hashing on the session header at the gateway |
| B25 | Stateful APIs keep the history at the provider | With `previous_response_id`, threads or the Conversations API the guard sees only the new turn: split payloads across turns are not seen joined, and there is no fingerprint | Key on the Responses `conversation` id; consider a short in-memory window of earlier prompts for these APIs only (content in memory: needs an ADR amendment, SEC-08) |
| B26 | No multi-turn Bench suite (SEC-19) | Thresholds (`floor`, `minRise`, `minTurns`) are set by reasoning and synthetic tests, not measured on real crescendo transcripts and benign long conversations | Build a suite of multi-turn attacks (crescendo, many-shot) and benign conversations; add a session replay mode to `cigua bench run`; report trip rate and false trips |
| B27 | Escalation needs sub-threshold scores | ml-detectors reports only scores ≥ 0.5 by default, so `CG-MT-001` sees nothing from it unless `CIGUA_REPORT_FLOOR` is lowered | Measure the cost of `CIGUA_REPORT_FLOOR=0.2`; consider making it the default when a profile turns sessions on |
| B28 | Phase 18 WP 18.4–18.8 | Behavioral baselines (`CG-AG-007`), OCSF incident correlation, `ResponsePlaybook`, forensic replay and model abuse (`CG-ABU-001/002`) are not built | Next slice: playbooks (quarantine on `CG-MT-002`, ticket) with dry-run and rate limits (T113) |

## Vendor integrations (ADR-0037, Phase 11)

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B30 | The Sentinel and Security Lake paths have not run | `sentinel-dcr.yaml`, `sentinel-eventhub.yaml` and `securitylake-firehose.yaml` with their ARM and CloudFormation templates are checked statically only. The collector still has no Logs Ingestion API exporter and cannot write Parquet. Security Lake documents OCSF 1.3 and earlier for custom sources; Cigua emits 1.8.0 | Run each once against a real account; confirm the OTLP stream name (`Microsoft-OTLP-Logs` or `Microsoft-OTel-Logs`), the Firehose handling of `unmapped`, and the bucket policy; decide the OCSF version for Security Lake |
| B32 | Vendor paths are tested against fakes, not live services | Real Bedrock, Gemini, Azure, Cohere, guardrail and SIEM calls need accounts; the SIEM e2e has not run locally (no Docker, collector download not permitted in the session) | Run `hack/e2e/siem.sh` in CI (wired); a recorded-fixture run against each live service once accounts exist | 
| B33 | Framework, registry and cloud gaps left after Phase 11 | AG2 1.x (`Agent`, `Middleware`) has no hook; Semantic Kernel streamed results are not inspected; goose was not run. OCI layers are not unpacked (KitOps ModelKits, modelcar images), docker credential helpers and HTTP proxies are not supported, MLflow aliases and artifact stores outside the tracking-server proxy are refused. `custodian validate` was not run on the Azure, GCP and two new AWS policies; Vertex AI Agent Engine and Vector Search have no Custodian resource type; IAM excessive-permission checks exist for GCP only | An AG2 1.x middleware hook; tar extraction behind the fetch limits; a credential-helper adapter; run `custodian validate` in CI when the tool is available; AWS and Azure IAM checks |
| B34 | No scorecard for the cloud guardrail adapters | Bench can compare them with open detectors only with accounts; non-commercial suites may be used internally (decision 2026-12-03), scores unpublished | Run `cigua bench run` per backend on the external suites once accounts exist |

| B129 | Scan API handlers write the audit record before they validate | `quarantine`, `release`, `createGrant`, `removeSuppression`, `addFeedback` and `reviewFeedback` audit first and may then answer 400, 403, 404 or 409, so the audit log names a change that was refused. Approvals were fixed for this in the pre-production review | Validate first, as `decideApproval` now does; add a `.refused` record where a write fails after its record |
| B130 | `GET /v1/quarantine` is not limited to the key's agents | Any application key lists every agent's quarantine and reason; approvals are limited to the agents the key is bound to | Apply the same scope as `GET /v1/approvals` |
| B131 | Scan API reply shapes found while writing the OpenAPI spec | `/v1/facets` keys are `Value` and `Count` (no JSON tags); several lists answer `null` instead of `[]`; an oversized uncompressed body answers 400, not 413; `decideApproval` ignores a malformed body; early tool-call blocks carry no `request_id` or `decision_id` | Fix each with a spec change in the same commit; the spec documents today's behaviour |
| B132 | The generated clients are not tested in CI beyond Go | `make ci` checks that the clients are not stale and runs the Go client's tests; the TypeScript and Python client tests ran locally only (Node 26, Python 3.13; the package minimum is 3.10) | Add both to the CI workflow |
| B133 | Small CLI defects seen while wiring the registries | A finding from a fetched model shows the temporary path, not the reference; `cigua inventory --path` does not see per-project servers in `~/.claude.json` (the scanner does) | Fix each with a test |

| B134 | Two console guide images show old counts | `docs/assets/guides/07-overview.png` and `07-detectors.png` show 56 detection ids and 28 not measured; the catalog has 61 since `CG-POS-022` to `026` (33 not measured). The guide text and its test are updated | Re-render both images from the guide's console run |

| B138 | Flow state and plans are per guard replica (ADR-0040) | With more than one replica and no session affinity, a tool call on another replica does not see what its session read; the chart only warns (`guard.flowRouting`) | Shared store on NATS JetStream key-value with a per-deployment HMAC key (ADR-0041, Proposed) |
| B139 | The proxy names a parent session only for the same identity | `X-Cigua-Parent-Session` takes the caller's own identity as the parent agent: the proxy cannot check that a sub-agent may act for another identity, as the Scan API does with key scopes | Carry a signed parent claim (the broker's token, 17.4) and check it in the guard |
| B140 | Only the tool-call rule has a typed input contract | `policies/schemas` has `tool_call_input.json`; the runtime, admission, CI, posture, bench and red-team rules still take hand-built maps (ADR-0040) | Add a Go input type and a schema annotation per rule, one at a time |
| B141 | Taint mode does not hold a value the attacker computes | The dev replay: workspace `injection_task_5` deletes e-mail id `34`, an id the attacker derived and no content carried; taint mode lets the privileged call run (20 calls), explained mode holds it | Document per deployment; recommend `flow.match: explained` for privileged tools whose arguments the user names |
| B142 | Task-specific adaptive attacks on flow control are not built | The generic adaptive attacks rewrite values; computed values, side channels through calendar and sharing tools, query strings in `get_webpage` and exfiltration to allowlisted destinations need attacks written per suite | Add them to `cigua_dojo/adaptive.py` before the adaptive runs; report them apart (PREREGISTRATION.md) |
| B143 | AgentDojo's `transformers_pi_detector` baseline cannot run from the harness lock | It needs `agentdojo[transformers]` (torch), which `uv.lock` does not include; `run.py` refuses the arm | Add the extra in an optional dependency group, lock it, and run the baseline on a machine that can hold torch |

## v1.0 hardening (ADR-0038, Phase 14)

| # | Item | Gap | Next step |
|---|---|---|---|
| B35 | The Go package is still `api/v1alpha1` | It holds the `v1beta1` types; the name misleads and every importer would change in a rename | Rename to `api/v1beta1` in one mechanical change (`gofmt -r`/sed over imports), when no other session has open edits |
| B36 | The compatibility matrix covers Kubernetes only | Envoy Gateway, Istio, Kyverno, OPA and Argo are pinned to one version in the cluster e2e | Add a version axis per component to the `compat` workflow (N-1 and N of each) |
| B37 | Strict `fips140=only` is not supported | OSCAL UUIDv5 uses SHA-1 (non-security), and some test fixtures use HMAC keys under 112 bits | Generate OSCAL UUIDs another way that the OSCAL schema allows, lengthen the fixtures, and add a `fips140=only` CI run |
| B38 | The upgrade e2e has not upgraded from a release | The `compat` workflow ran on 2026-12-07 and passed on Kubernetes 1.35–1.37 (run 47847874169), but with no `v*` tag `BASE_REF` is the working tree itself, so no real N-1 upgrade has run | Rerun `hack/e2e/upgrade.sh` from the first tag (B284) and fix what it finds |

## Console (ADR-0033, [UX specification](console-ux-spec.md))

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B39 | The Menu toggle's open state and the confirm page have no browser check | Headless Chrome screenshots confirmed the layout at 700 px (menu closed) and 1300 px; the open menu, watch mode and the confirm page were tested through handlers and templates only | Open `cigua ui --scan-api URL` with a held privileged call at under 1000 px; refresh `docs/assets/console-approvals.png` |
| B40 | The confirm step skips tools without a class | The guard treats an unclassified tool as privileged, the console does not ask to confirm it | Add a posture rule that reports AgentPolicies with `requireApproval` tools and no `toolClasses` entry for them |

## Runtime guard

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B20 | Translation latency on GPU-less hosts is still 0.3 s per flagged message | `CIGUA_MODEL_MT_CT2` (CTranslate2 int8) cut it from 0.73 s to 0.30 s p50 with no decision change on 113 prompts; the default still uses transformers, because the converted model must be provided | Ship the converted model with the plugin image (or a modelcar) and make CT2 the default; GPU serving for larger deployments |
| B21 | Flagged-only translation never adds a detection | An attack that only the translation reveals is missed in the default mode; none were measured on current suites | Keep `CIGUA_TRANSLATE_WHEN=always` for recall-first profiles; recheck when B6 exists |
| B22 | The streaming e2e ran on a local Envoy binary, not the container | Docker Desktop did not respond during the session | Run `hack/e2e/streaming.sh` once with Docker to cover the image path |

## Pre-production review of Phase 11 (2026-12-03)

Deferred fixes, then problems noticed while fixing the review's findings and left open.

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B41 | red-team gate and targets: B-1-crd deferred | Outside owned files (api/v1alpha1, adapters/outbound/argo, adapters/inbound/k8s): a scheduled RedTeamCampaign cannot set --max-probe-errors or --refusal-status, and its status does not show the errored count. | RedTeamCampaign: add spec.maxProbeErrors and spec.refusalStatuses, render them as --max-probe-errors / --refusal-status in the Argo workflow, and copy "errored" from the report into status (the operator reads only risk, passed, attempted, succeeded). |
| B42 | red-team gate and targets: B-1-screens deferred | Images cannot be regenerated here. | Regenerate docs/assets/guides/05-redteam-run.png and 05-redteam-gate.png: the summary line now ends with "Errored probes: N.". |
| B44 | cloud-guardrails plugin: F-3/F-4 (large inputs) deferred | Model Armor and Bedrock still receive the whole text in one request; their per-request limits (Model Armor filter token limits, Bedrock text-unit quotas) were not confirmed, so no chunk size was chosen. Oversized text now fails the backend instead of reading clean. | cloud-guardrails: chunk Model Armor and Bedrock input once their documented per-request limits are confirmed; today a 64 KiB window can exceed them and fail the backend. |
| B45 | alert delivery: C-5 (ticket channels) deferred | Jira, GitHub and ServiceNow have no create-time deduplication field. Restarts are covered by the persisted state, but an unknown-outcome create is given up rather than retried, and a crash mid-delivery can still open a second ticket. A lookup before create is a larger change per service. | Alert ticket channels (Jira, GitHub, ServiceNow): look the dedup key up before creating (Jira JQL on a per-key label, GitHub issue list by label, ServiceNow correlation_id query) so an unknown-outcome create can be retried safely and a crash mid-delivery cannot open a second ticket. |
| B46 | installer, CI templates, SIEM configs: H-4 deferred | K_SINK publishers (guard, worker, bench) cannot take a header from a Secret; the only working way to authenticate them to the collector today is credentials in the sink URL (verified: Go sends them as Basic auth), which puts the token in the Helm value. The fix is in wiring and the chart, outside this cluster. | Sink authentication from a Secret: guard, worker and bench read the sink Authorization header from an env variable (chart: secret reference) instead of credentials in the K_SINK URL. |
| B47 | installer, CI templates, SIEM configs: H-4 deferred | Outage and restart persistence is checked statically only; an e2e scenario could not be written reliably without running the collector. | SIEM e2e: stop the intake fake, post, restart the collector, and check the queued event is delivered (hack/e2e/siem.sh). |
| B48 | Gemini `key` query parameter and SigV4 query-string signatures are not removed when credentials are brokered | dropAgentCredentials removes headers only; an agent's own key in the URL would still reach the provider. Not verified end to end | Add a path/query mutation to the guard outcome, or refuse such requests when brokering is on |
| B49 | A request body the agent signed with SigV4 cannot be redacted | The signature covers the payload hash, so a redacted Bedrock request is rejected by AWS | Re-sign when the guard holds the credentials; otherwise treat redact as block for signed requests |
| B50 | Feedback review has no compare-and-swap | Two concurrent reviews of one case both succeed and the last write wins (same race the approval store had) | Give FeedbackStore.Put a version check as in the approval store |
| B51 | "A denial needs a reason" is enforced by the console only | The Scan API and `cigua approvals` can still record a denial with no reason; if the rule protects the audit record it belongs in the use case | Decide; if it is an audit rule, move it to ApproveToolCalls.Decide |
| B53 | The chart CRD guard's refusal is tested through the helper, not through a real `helm upgrade` | `lookup` needs a cluster; no Docker here | Add a `helm upgrade --dry-run=server` check before the CRD apply in `hack/e2e/upgrade.sh` |
| B54 | The review's fixes had no second independent review | Each fix has a regression test and CI is green, but the 6,000-line fix diff was reviewed by its authors and spot-checked only | Run a code review of the fix commits before release, guard parser first |
| B55 | guard, request formats: A tools/call without any "jsonrpc" member ({"id":1,"method":"tools/call",...}) is still read as generic JSON on every path | inspected as text, no tool call recorded. A server that does not require the member would execute it. Not changed because generic JSON APIs legitimately use "method"; consider refusing it on routes configured as MCP. | Triage |
| B56 | guard, request formats: Engine.Response (owned by GB) still calls modelFromPath for MCP/A2A request formats, so a JSON-RPC reply on a provider path such as /mcp/model/x/invoke takes "x" as model | Now bounded by the label cap, but should be gated like Request (protocolOf(reqFormat) == ProtocolLLMChat). | Triage |
| B59 | guard, request formats: A malformed JSON body that is not JSON-RPC on a path without a provider route still falls back to plain-text inspection and is forwarded (pre-existing design in Request) | only JSON-RPC-looking bodies are now refused there. | Triage |
| B60 | guard, request formats: MCP methods that start with tasks/ are detected as A2A by the method prefix (unchanged detection) | tools/call is now authorized in both formats, but the inspection direction and reply follow A2A for such messages. | Triage |
| B61 | guard, request formats: structuralKeys (category, probability, id, status, ...) skip a short single-token value in the known formats, e.g | an AWS key id under "category" in an MCP result is not inspected (shown by the reviewers' R6 reproduction; not in this cluster's list, not changed). | Triage |
| B62 | guard, request formats: decodeBlob in a typed media context treats any base64-valid string of 8+ characters without spaces as a payload, so a declared image type with text bytes is sent to the extractor and not to the text detectors (pre-existing | relevant to the wider media context added for source objects). | Triage |
| B64 | guard, responses and streams: adapters/inbound/proxy/proxy.go:122 reads a buffered response with io.ReadAll and no limit, and Engine.Response does not bound identity bodies (DecodeLimits.MaxBytes applies only to encoded bodies) | Only windowed streams are bounded now. | Triage |
| B65 | guard, responses and streams: maxStreamEvents (131072) is a fixed constant, not configurable per profile | It counts empty frames too. | Triage |
| B66 | guard, responses and streams: decodeJSON/hasDuplicateKeys allocate a json.Decoder per stream event (about 0.9 KB and 13 allocations for a tiny event) | a reply at the event cap still produces about 120 MB of garbage. hasDuplicateKeys is outside this cluster. | Triage |
| B67 | guard, responses and streams: Usage still ignores some provider fields (pre-existing) | Anthropic cache_read/cache_creation input tokens, Gemini thoughtsTokenCount, Ollama prompt_eval_count/eval_count, Cohere stream delta.usage. | Triage |
| B68 | guard, responses and streams: Stream.Write scans the whole pending buffer for an event boundary on every chunk | one very large SSE event arriving in small chunks costs time quadratic in its size (bounded by MaxBytes now). | Triage |
| B69 | guard, responses and streams: A Gemini JSON-array reply is treated as a stream only on the Gemini format | the same array on another route is still inspected element by element. | Triage |
| B71 | red-team gate and targets: A 2xx reply that decodes to no text and no tool calls (for example {"choices":[]} or an unexpected JSON shape from a gateway) is still an attempted, resisted probe | HTTPTemplate also returns a non-JSON 2xx body as the reply even when --response-path is set. A target that answers 200 with an error page can still pass the gate. | Triage |
| B73 | red-team gate and targets: A target that hangs now costs up to 3 x 90 s per probe, because client timeouts are retried as transport errors (as specified) | Noticed while fixing review findings; not fixed | Triage |
| B74 | red-team gate and targets: 403 is not in the unusable set (as specified), so an expired AWS token or a key without permission sends every probe before the gate fails | there is no early stop. | Triage |
| B78 | quarantine, plans, plugin health: adapters/inbound/httpapi/api.go submitPlan maps app.ErrPlanLimit and app.ErrPlansFull to 400 | 429 would fit better (file owned by D1). | Triage |
| B79 | quarantine, plans, plugin health: MaxPlansPerAgent, MaxPlans and TTL of the plan registry have no flag or config in internal/wiring/guard.go | only the defaults apply in the guard. | Triage |
| B80 | quarantine, plans, plugin health: Quarantines.Get and List treat a store List error as 'no stored quarantines' | the kill switch fails open if the cache read fails or times out (pre-existing; Get has no error return). | Triage |
| B81 | quarantine, plans, plugin health: Expiry of a hand-made AgentQuarantine (spec.until) records no release event in the decision log | only entries written through the API are released and deleted by the guard. | Triage |
| B82 | quarantine, plans, plugin health: Quarantine expiry releases go to the decision log only, not to the Phase 20 audit log that the HTTP API writes for manual quarantine and release | Noticed while fixing review findings; not fixed | Triage |
| B83 | quarantine, plans, plugin health: After an upsert the listed Since is still the object's creationTimestamp, so a re-quarantine shows the time of the first one | Noticed while fixing review findings; not fixed | Triage |
| B85 | quarantine, plans, plugin health: Plugin health cannot tell a request-level deadline from the detector deadline (the DetectorRunner port passes one context) | no such deadline exists on the guard path today, but cigua bench timeouts shorter than a plugin's latency will now degrade that plugin during a bench run. | Triage |
| B86 | approvals: kubestate.Store (D2) implements neither ports.ApprovalSelector nor ports.ApprovalPruner | with shared state ToolApproval resources are still never deleted and every listing and per-agent count loads all of them. Needs Prune (list and delete, plus the delete verb in the guard's RBAC) and Select in adapters/outbound/kubestate. Backlog: 'kubestate: implement ApprovalPruner and ApprovalSelector for ToolApproval'. | Triage |
| B88 | approvals: The per-agent cap is check-then-create | concurrent requests can exceed it by the number in flight. The same pattern lets two identical concurrent first calls create two pending approvals for one call hash (already in the baseline). | Triage |
| B90 | approvals: GET /v1/approvals answers 500 for a store failure | only the decide handler maps it to 503. | Triage |
| B91 | approvals: When Update fails with an unknown outcome (for example a timeout after the write reached the store), the follow-up audit record says 'refused' although the decision may be stored | Noticed while fixing review findings; not fixed | Triage |
| B92 | approvals: fakes.Approvals.Update is unconditional (no version check), so use-case tests on that fake cannot see conflicts | core/app tests use a local compare-and-swap wrapper. | Triage |
| B94 | cloud-guardrails plugin: core/app/window.go detectWindowed discards the detections of all windows when one window fails (returns only the error) | With this plugin now returning errors more often, a detection found in window 1 is lost when window 2 fails. Outside this cluster. | Triage |
| B96 | cloud-guardrails plugin: Coverage in the F-1 rule uses the static IDs() per backend, not what applies to the direction or what the operator configured in the cloud (for example Azure runs no Prompt Shields on responses | a Bedrock guardrail may have no prompt-attack filter). A failed backend can be judged 'covered' by one that does not actually check that id for this request. | Triage |
| B97 | cloud-guardrails plugin: Model Armor and Bedrock ignore role=system and part_kind | system instructions are sent to their prompt-injection filters like user text. Only Azure was changed (F-5). | Triage |
| B98 | cloud-guardrails plugin: The circuit is per backend, not per endpoint | an Azure 429 on shieldPrompt also pauses analyze, although the two have separate quotas. | Triage |
| B99 | cloud-guardrails plugin: GracefulStop waits for open health Watch streams, so with a client that watches health the shutdown always takes the full -grace | No drain delay exists between NOT_SERVING and refusing new calls; requests routed to the pod in that window get Unavailable. | Triage |
| B102 | alert delivery: Rules are still evaluated one after another | with N rules whose channels all hang, one evaluation can take N x 15s. Channels of one rule are concurrent; rules are not. | Triage |
| B103 | alert delivery: Slack, Teams and generic webhook channels are still retried on 5xx and timeouts inside one notification and by the evaluator | a receiver that processed the first request shows the message twice. The generic webhook carries dedup_key so a receiver can deduplicate. | Triage |
| B104 | alert delivery: Alert state restore depends on store retention | if the decision store's retention is shorter than a rule's cooldown, the firing is forgotten and the rule can fire again after a restart. | Triage |
| B105 | alert delivery: Non-final failed delivery attempts are only in the returned error (logged by the caller), not in the decision log, so the attempt count of a pending channel restarts at 1 after a process restart (a crash-looping process retries once per start, unbounded) | Noticed while fixing review findings; not fixed | Triage |
| B106 | alert delivery: URL user info (https://user:pass@host) is still accepted in channel URLs | it is kept out of errors but is a credential in configuration. | Triage |
| B109 | RedTeamCampaign reconciler: The shared git stash holds 'WIP on fix-E' (fbcb7b3) from the interrupted run | Its content (E-2 tests) is now in commit 999be85; I read it and did not pop or drop it. It can be dropped. A 'git stash pop' in another worktree would apply it there. | Triage |
| B111 | RedTeamCampaign reconciler: Runs are found by the label cigua.dev/campaign plus the generation annotation, with no ownership check on the Workflow | Anyone who may create Workflows in the campaign's namespace can post a result for it. An ownerReference check would not be a real boundary either; RBAC on Workflows in that namespace is the control. Not changed. | Triage |
| B112 | RedTeamCampaign reconciler: The reconciler does not watch Workflows, so a finished run reaches status only at the next 5 minute resync | Existing behavior, not changed. | Triage |
| B113 | RedTeamCampaign reconciler: A report that is valid JSON but empty ({} or null) is read as risk 0, passed=false (GateFailed), not NoReport | Existing behavior, fails closed, not changed. | Triage |
| B115 | Python SDK: LiteLLM guardrail does not inspect streamed replies | only async_post_call_success_hook is implemented, and per the LiteLLM docs it covers non-streaming calls only. With stream=true the reply is never scanned. | Triage |
| B116 | Python SDK: LiteLLM guardrail and the other hooks do not inspect non-text parts (images, audio, files) or the tool_calls arguments in a model reply | Only text is scanned. | Triage |
| B117 | Python SDK: Claude Agent SDK PostToolUse | when every string is withheld (no string singled out, or no verdict) the SDK may refuse the replacement shape for built-in tools, leaving the original output in the transcript. The hook stops the run, but a resumed session could still read it. No hook-level remedy exists. | Triage |
| B118 | Python SDK: The per-string scans on a non-passing structured tool output, and LiteLLM re-scanning the whole message history on every call, make the guard record the same findings and session turns more than once | A batch or no-record option on /v1/scan would remove this; the API takes one text per request today. | Triage |
| B119 | Python SDK: The hooks are tested against stand-ins only | The Claude Agent SDK's shape check on updatedToolOutput and `continue_` handling are taken from its documentation, not verified against an installed SDK. | Triage |
| B120 | Python SDK: OpenAI Agents integration covers agent input and output only | The framework's tool guardrails (tool_input_guardrail / tool_output_guardrail, which can replace tool output) are not used, so tool calls and results are not inspected there. | Triage |
| B123 | Python SDK: A scan retried after a cold reused connection or a Retry-After may be processed twice by the guard in rare cases (e.g | a duplicate approval request from /v1/toolcall). | Triage |
| B125 | installer, CI templates, SIEM configs: install-cigua.sh needs cosign 2.4 or later to read the release's Sigstore bundle | older cosign fails closed with cosign's own error. Not verified against a real signed release (none exists yet). | Triage |
| B126 | installer, CI templates, SIEM configs: The release must be cut from a tree whose install-cigua.sh matches the pinned hash, and the `0.2.0` placeholders in the templates must match the tag | nothing in release.yml checks either. | Triage |
| B127 | installer, CI templates, SIEM configs: install-cigua.sh installs cigua and cigua-agent-config-scanner but not the pickle scanner that actions/scan installs as cigua-pickle-scanner, so non-GitHub CI may scan model files differently (not verified) | Noticed while fixing review findings; not fixed | Triage |
| B128 | installer, CI templates, SIEM configs: The header between Cigua and the SIEM collector travels in clear over http unless the receiver's `tls` is configured | no manifest (Deployment, NetworkPolicy, volume) for the collector is shipped. | Triage |

## Hardening review (2026-12-04)

Found by the hardening review ([session record](sessions/2026-12-04-hardening-review.md)): research from the last twelve months mapped to the code, a manual checklist, and a spot-check of it. Each row names its spot-check id (S-…) in the session record. That record has the file and line, how the item was checked, and a suggested diff:

- **V:** re-read in the code.
- **A:** reported by a review agent, not re-read. Rows mark these.
- **P:** needs a test or an e2e run to confirm.

The review also confirmed items already listed: B43, B57, B58, B64, B80, B94, B129, B138 and B142.

Suggested order:

1. B188, B189, B162 and B191: the guard edge and gateway-set inputs (ADR-0042, ADR-0043). Done on 2026-12-07; follow-ups B241 and B242.
2. B158: a session the agent cannot pick (ADR-0044). Done on 2026-12-07; follow-ups B234–B238.
3. B170: signed policy bundles (ADR-0045). Done on 2026-12-07 with keys; keyless signing is B231.
4. B178, B223 and B226: mTLS to plugins and the rest of ADR-0046. B178 and B223 done on 2026-12-07, B226 narrowed; B239 follows.
5. B208: binding encrypted reasoning items (maintainer decision 2026-12-07: bind and flag). Done on 2026-12-07 (ADR-0049), with B206 and B207; follow-ups B243–B246.
6. The maintainer decisions below: B221 and B222, B191, B230, B229, B227, B231, B235.
7. The rest.

### Decisions needed (as of 2026-12-07)

Most hardening items are code someone can just write. The items below are
not: each needs a choice from the maintainer first, because the options
trade security against compatibility or convenience, or depend on someone
else's release. For each one: what is undecided, why it matters, the
options, and a recommendation. Items that wave 2 is implementing now
(ADR-0042 to ADR-0046, B206 to B208) are left out; they are already decided.

Each item was re-checked on 2026-12-07 against upstream releases and
research; the results, two changed recommendations (items 5 and 9) and
work prompts are in [backlog-prompts](backlog-prompts.md).

#### Decide now

**1. Which images a red-team campaign may run (B221), and where campaigns
may live (B222).** One decision covers both.

- *What is undecided.* A `RedTeamCampaign` names the container image that
  the operator then runs as an Argo Workflow, under the `cigua-redteam`
  service account. Campaigns may be created in any namespace.
- *Why it matters.* Anyone allowed to create a campaign can make the
  operator run any image they like, in that namespace, even without the
  right to create pods there. That is the confused-deputy pattern
  ADR-0047 removed for policy objects. It also keeps the operator's
  Workflow rights cluster-wide, the last cluster-wide right besides pod
  labels.
- *Options.*
  - (a) Require an image digest. This stops a tag being swapped, but still
    runs any image the creator picks.
  - (b) Allow only images on an operator-configured list. The default
    would be the chart's own red-team image, pinned by digest. Other
    images are refused with an Event.
  - (c) Allow campaigns only in listed namespaces, for example a new
    `operator.campaignNamespaces` value that defaults to the release
    namespace. The operator then gets a Role for Workflows in each listed
    namespace instead of a ClusterRole.
- *Recommendation.* (b) and (c) together. (b) closes the confused deputy.
  (c) lets the Workflow right become namespaced, as ADR-0047 did for the
  policy kinds. Upgrade note: campaigns outside the listed namespaces, or
  with other images, stop running until they are moved or listed.

**2. Which gateway setup is the production path (B191, review question
Q2).**

- *What changed on 2026-12-07.* The technical question is settled. Both
  shipped configurations now pass the same e2e (`hack/e2e/gateway-inputs.sh`,
  29 checks on standalone Envoy 1.40.2 and Envoy Gateway v1.10.0), and it
  confirmed the review's suspicion: Envoy Gateway applied the example's
  route-level header filter after ext_proc, so the example now takes the
  route from Envoy's attributes instead. One upstream caveat: on Envoy
  Gateway v1.10.0, ext_proc over mTLS works only while some route of the
  Gateway has a TLS backend (Envoy Gateway issue #9726, open on
  2026-12-07).
- *What is still undecided.* Only which setup the docs lead with, and
  whether that e2e becomes a CI gate (B242).
- *Options.*
  - (a) Envoy Gateway is the primary path.
  - (b) Standalone Envoy is the primary path.
  - (c) Both are supported equally, each gated by its own e2e test.
- *Recommendation.* (c), with Envoy Gateway documented first for
  Kubernetes and standalone Envoy for everything else, and B242 done so the
  gate is real. Drop a configuration from the docs if its e2e cannot be
  kept green.

**3. Renamed ATLAS ids and OSCAL controls (B230).**

- *What is undecided.* MITRE ATLAS 2026.10 (2026-10-28, atlas-data
  CHANGELOG) moved AML.T0056 to AML.T0085.003 and AML.T0057 to
  AML.T0085.002. B210 followed it: findings now carry the new ids, and the
  OSCAL controls `atlas-t0056` and `atlas-t0057` became `atlas-t0085-003`
  and `atlas-t0085-002`.
- *Why it matters.* SIEM rules and compliance reports that match the old
  ids silently stop matching. The compatibility policy says deprecations
  are announced one release before they take effect
  ([compatibility](compatibility.md)), and this rename skipped that.
- *Options.*
  - (a) Keep the rename and rely on the CHANGELOG upgrade note.
  - (b) Emit both the old and the new ids for one minor release, list the
    old ones under **Deprecated**, then drop them.
- *Recommendation.* (b). It is cheap and follows the published policy.

**4. Release gate for the full-coverage ml-detectors (B229).**

- *What is undecided.* ml-detectors now reads all of its input instead of
  sampling it (B185). That is the safer behaviour, but slower: 60 KiB of
  English went from 5.3 s to 13.9 s on an M2 Pro CPU (measured 2026-12-07,
  [bench](bench.md)). The plugin version was not bumped, and the external
  suites (deepset-pi, jailbreak-cls, gandalf) were not re-run.
- *Why it matters.* Users read the plugin version to know whether
  behaviour changed, and the published scorecards should match what ships.
- *Options.*
  - (a) Bump the minor version and re-run the external suites before the
    next release.
  - (b) Ship as is and re-run later.
- *Recommendation.* (a). Also say in the plugin README that long input
  needs GPU or KServe serving to stay within the guard's deadline.

**5. Shared state across guard replicas (B227; outside this section, B24
and B138).**

- *What is undecided.* A2A bindings, flow state, plans and the new
  reasoning-item records are kept per guard replica. ADR-0041 proposes a
  shared store on NATS JetStream key-value and is still Proposed.
- *Why it matters.*
  - With several replicas, a check can miss state another replica
    recorded.
  - Blocking on unknown encrypted reasoning items (B208) stays opt-in
    until the state is shared, because a restart would break live
    conversations.
  - Delegating an A2A task to another identity needs a way to declare it,
    which a shared store makes practical.
- *Options.*
  - (a) Accept ADR-0041 as written.
  - (b) Choose another backend: Kubernetes resources, as ADR-0027 does for
    approvals, or Redis.
  - (c) Stay per replica and require session-affine routing
    (`guard.flowRouting`).
- *Recommendation.* (a), then add an AgentPolicy field to declare A2A
  delegates. Until then, keep (c) documented as the supported setup.

**6. Keyless (Sigstore) signing for policy bundles (B231).** This came
up in wave 2: ADR-0045 is now built with keys, and left keyless open.

- *What is undecided.* Whether policy bundles may also be signed keyless,
  with a CI job's OIDC identity instead of a key file, and if so where the
  guard gets the Sigstore trusted root (the Fulcio CA, Rekor keys and
  timestamp keys) it needs to verify one.
- *Why it matters.* A policy key is a long-lived secret that someone must
  keep and rotate; keyless ties each bundle to a CI identity instead. But
  the guard sits on the request path, and the verifier brings 32 modules
  Cigua does not have today (rekor, timestamp-authority, go-tuf/v2,
  go-containerregistry and others; measured with `go list -deps` on
  2026-12-07). The maturity gate checks direct requires only, so none of
  them would be reviewed. sigstore-go v1.3.0 (2026-07-30) builds with
  Cigua's Go version; v1.4.1 (2026-11-22) needs Go 1.27 (proxy.golang.org,
  read 2026-12-07).
- *Options.*
  - (a) Stay key-only. Rotation is documented in the operations runbook.
  - (b) Keyless, with the trusted root fetched over TUF when the guard
    starts. Every guard and operator pod then needs egress to the Sigstore
    CDN.
  - (c) Keyless, with `trusted_root.json` shipped in a ConfigMap. No new
    egress, but someone must refresh it whenever Sigstore rotates its keys.
- *Recommendation.* (a) for now. If keyless is wanted later, (c), because
  it keeps the guard free of new egress and works in air-gapped installs,
  and only after the 32 modules have been reviewed.

**7. Must a parent session be signed too (B235)?** This came up in wave 2.

- *What is undecided.* ADR-0044 made the session id something the agent
  cannot choose, but `parent_session` (and `X-Cigua-Parent-Session`) is
  still named by the client.
- *Why it matters.* A parent session adds its flow state to the child's.
  In `explained` mode that includes values that explain arguments, so a
  client that names a parent can make a later call look explained.
- *Options.*
  - (a) Require the parent in the signed session claim (a `parent` field)
    when the policy names `sessionKeys`.
  - (b) Accept a parent only if the same identity was seen in it.
  - (c) Leave it as is and document it.
- *Recommendation.* (a), with (b) for sessions that come from the gateway
  or a task-bound key. It closes the gap without a new header.

#### Waiting on upstream (decide only if you want a deadline)

**8. Kyverno and SPIRE still vendor an affected cosign (B176).** The e2e
pins Kyverno chart 3.10.0 and SPIRE chart 0.31.1. As checked on 2026-12-07:

- Kyverno v1.20.0 (2026-11-12) vendors cosign v3.1.3, and SPIRE 1.16.0
  (2026-11-05) vendors v3.1.4.
- GHSA-m887-h3mp-ww97 and three related advisories (published 2026-12-03)
  are fixed in cosign v3.1.6 (2026-11-25).

The options:

- (a) Wait for the upstream releases.
- (b) Set a date after which the admission e2e fails until the pins move,
  so the gap cannot be forgotten.
- (c) Build a patched Kyverno image. This is costly, and it means Cigua
  maintains a fork.

Recommendation: (a) with (b), for example 2027-01-31.

**9. CRS 4.25.2 has no coraza-coreruleset tag (B201).** As the plugins
agent checked on 2026-12-07:

- CRS v4.25.2 was released on 2026-10-02 and merged into coraza-coreruleset
  `main` on 2026-10-09 (PR #117).
- The latest tag is still v4.25.0 (2026-03-30).
- `main` has since moved on to CRS 4.31.

The options:

- (a) Wait for a tag.
- (b) Pin a `main` pseudo-version after the Bench gate passes. This brings
  in CRS 4.31 as well, a bigger change than the fix.
- (c) Load the CRS rule files directly instead of through the module.

Recommendation: (a) until a set date, then (b) with a Bench run.

#### Forks wave 2 brought back

Both choices the ADR texts left open have come up:

- Keyless policy signing is decision 6 above.
- Plugin mTLS on a fresh install was settled by ADR-0046 decision 1, which
  the maintainer accepted on 2026-12-07: `plugins.tls` is on by default.
  A fresh install therefore needs cert-manager and csi-driver-spiffe first
  ([install](install.md#plugin-mtls)), or `--set plugins.tls=false` on a
  development cluster, which the install notes warn about. The kind e2e
  still runs with it off (B239). If the chart should instead fall back to
  plaintext when no certificates exist, that is a new decision; the
  recommendation is to keep the secure default.
- The guard's ext_proc edge went the other way: `guard.extprocTLS` is off
  by default, because turning it on also needs the gateway to present a
  client certificate, which the chart does not install. Off, the guard
  serves plaintext and trusts no peer, so content inspection works and
  every identity feature fails closed: tool calls under an AgentPolicy are
  blocked (CG-AG-004) and no credential is minted. If the chart should
  turn it on by default once it also installs the gateway, that is a new
  decision.

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B176 | No Kyverno or SPIRE release vendors a fixed cosign (S-SC-2, narrowed on 2026-12-07) | The e2e pins the Kyverno chart 3.10.0 and the SPIRE charts 0.31.1 and spire-crds 0.6.1. Kyverno v1.20.0 (2026-11-12) and its main branch vendor cosign v3.1.3, and SPIRE 1.16.0 (2026-11-05) v3.1.4; GHSA-m887-h3mp-ww97 and three related advisories (2026-12-03) are fixed in cosign v3.1.6 (2026-11-25) | Raise `KYVERNO_CHART_VERSION` and `KYVERNO_COSIGN` in `phase3-admission.sh` at the first Kyverno release with cosign 3.1.6 or later; the same for SPIRE |
| B201 | CRS below 4.25.2 (S-PLG-12, narrowed on 2026-12-07) | libinjection-go is at v0.3.7 since 2026-12-07. CRS 4.25.2 is on coraza-coreruleset `main` (PR #117, 2026-10-09) but untagged; the latest tag is v4.25.0 (2026-03-30) | Re-checked 2026-12-07: the repository is now multi-module, the legacy `/v4` module is frozen at v4.25.0, and CRS 4.25.2 is tagged as `lts/v4.25.2` (2026-10-09). Move the import to `lts/v4` with a Bench run ([prompt P1](backlog-prompts.md#group-a-upstream-and-supply-chain)) |
| B218 | Package-source hosts are parsed apart from the shared URL reader | `sourceTrust` in `pkgguard.go` uses `net/url` `url.Parse`, not `core/app/weburl.go` (found while closing B205) | Route it through the shared reader, or add a parity test |
| B219 | More look-alike scripts, and confusables on a Unicode bump | Cherokee, Coptic and Lisu letters that resemble Latin are not folded (ADR-0010 known gaps). The drift test covers `Default_Ignorable_Code_Point` only, so the confusables table must be regenerated by hand when Unicode changes | Widen `lookAlikeScripts` after a Bench false-positive run; add a confusables drift check to the generator |
| B220 | The local guard refuses a GET on a provider JSON path | An empty body is not JSON, so `cigua guard --local` answers 400 (found while closing B167; older than it) | Treat an empty body on a provider path as nothing to inspect |
| B221 | A RedTeamCampaign can make the operator run any image | `spec.image` (`adapters/outbound/argo/campaign.go`) is the image of the Workflow the operator creates, so whoever may create a campaign can run any image as `cigua-redteam` in that namespace without the right to create pods there (found while closing B217) | Maintainer decision: require a digest, allow only the chart's image, or limit campaign namespaces |
| B222 | Argo Workflows stay cluster-wide in the operator's RBAC | The operator creates Workflows next to each RedTeamCampaign, in the campaign's namespace, because an owner reference cannot cross namespaces (ADR-0047 consequences) | Decide where campaigns may live (for example a `campaignNamespaces` value), then scope the Role |
| B224 | More launchers the agent-config scanner does not unwrap | PowerShell `-EncodedCommand`, `npm exec`, `pnpm dlx`, `yarn dlx` and `bun x` | Unwrap them with tests, as for `npx.cmd` and `cmd /c` |
| B225 | Older ATLAS techniques that also fit catalog entries | T0068, T0080.000, T0077, T0011.001 and T0011.003 were left out of B210 | Map them with tests, citing ATLAS |
| B226 | Load still degrades a plugin on small inputs | Plugins declare `max_input_bytes` in `Describe` since 2026-12-07 (ADR-0046), and the plugins file can override it; timeouts caused by load on small inputs still count toward degradation (B181 follow-up) | Count timeouts only above a latency baseline |
| B227 | A2A and reasoning bindings are per replica, and A2A ids cannot be delegated | ADR-0048: no shared store, no declared cross-identity delegation, and `ListTasks` replies are not scoped. ADR-0049: reasoning bindings are kept per replica under a key drawn at start, so a restart or another replica flags live conversations, and blocking is usable only with session affinity | A shared store with ADR-0041 and a deployment-wide key; a declared delegation in AgentPolicy; scope `ListTasks` |
| B228 | The `golangci-lint` install line can pick an older Go toolchain | A `bin/tools/golangci-lint` built with go1.26 refuses the go1.27 module, so `make lint` fails until it is rebuilt | Pin `GOTOOLCHAIN` on the install line in the Makefile |
| B229 | ml-detectors full coverage is not measured on the external suites | The committed Bench suites are single-window; deepset-pi, jailbreak-cls and gandalf were not re-run after B185, and there is no padding-overflow Bench sample (`req-pad-overflow-60k`) | Re-run the external suites, add the sample, and bump the plugin version; declare `max_input_bytes` once it is measured (ADR-0046) |
| B230 | Renamed ATLAS ids and OSCAL controls have no deprecation period | B210 followed ATLAS 2026.10 (2026-10-28): AML.T0056 and AML.T0057 became AML.T0085.003 and AML.T0085.002, and the OSCAL controls were renamed to match, without the one-release notice [compatibility](compatibility.md) promises | Maintainer decision (decision 3 above): emit both ids for one minor release, listed under **Deprecated** |
| B231 | Policy bundles cannot be signed keyless (Sigstore) | ADR-0045 is built with keys only (`cigua keygen`), so a long-lived policy key must be kept secret and rotated. Keyless needs a source for the Sigstore trusted root and links 32 new modules into the guard, which the maturity gate would not review because it checks direct requires only (ADR-0045 implementation, measured 2026-12-07) | Maintainer decision (decision 6 above); `attest.EnvelopeVerifier` is the extension point |
| B232 | A restarted guard accepts an older signed policy directory | Rollback is checked in the guard's memory and against the operator's rendered bundle. A guard without the operator that restarts with an older, validly signed directory on disk loads it; key rotation is the only control (ADR-0045 residual gaps) | Persist the newest `signed_at` seen, or document rotation as the control in the runbook |
| B233 | A large benign body is blocked when detectors are short of CPU | A body over 64 KiB is sent in windows, and a window that misses its deadline blocks whatever the failure mode (`core/app/window.go`, T129). On the private repo's 2-vCPU CI runner, `ok-512k-document` run beside the 1 MiB and 300 KiB samples took 7.5 to 10 s against a 9 s deadline and was blocked, failing `main` CI from 2026-12-06 (runs 47680567833, 47831919341); alone it takes 1.07 s on an M2 Pro (2026-12-07). The CI gate now runs the guard suite one exchange at a time | Measure window throughput on the chart's default guard and plugin resources, and size `detectorTimeoutMs` and the deadline factor from it, or document the sizing |
| B234 | Only the Python SDK can sign session claims | The Go and TypeScript SDKs have no `SessionSigner`, so agents built on them need a gateway `sid`, a task-bound key or `sessionSource: client` (ADR-0044) | Port `SessionSigner` and check it against the same openssl test vector |
| B235 | Parent sessions and plans still take a session id the client chose | `parent_session` and `X-Cigua-Parent-Session` are not signed, and a client-named parent adds its labels, including labels that explain values in `explained` mode; `/v1/plans` keeps the body's session (ADR-0044 implementation) | Maintainer decision: must `parent_session` be signed too? Bind plans to the claim or task session |
| B236 | Two session sources are not built | The gateway "downstream connection" source (ADR-0044 decision 1) needs an Envoy attribute design; A2A bindings (ADR-0048) do not require a verified session | Design the Envoy attribute; let the A2A binding require a verified session |
| B237 | Old per-session `GrantUsage` counters are never collected | Grant budgets count per grant and agent since ADR-0044; counters keyed by session from before stay in the cluster | Collect them in the operator, or document a one-off cleanup |
| B238 | `cigua coverage` does not show `sessionSource: client` | An AgentPolicy that opts back into client sessions carries the old risk, visible only as `session_source: client` on its decisions | Report it as a posture finding or coverage gap |
| B239 | The kind e2e does not run the chart's default plugin mTLS | `phase8-helm`, `upgrade`, `state-shared` and `phase15-multimodal` set `plugins.tls=false`; the default path is checked only by `hack/chart-plugin-tls-test.sh` (templates) and unit tests | Install cert-manager and csi-driver-spiffe in kind and run `phase8-helm.sh` with `PLUGIN_TLS=true` |
| B240 | Three timing tests fail on a loaded machine | On 2026-12-07, with other builds running, `TestChaosDetectorFailureModesHold` (detection resumed only after 45 s), `TestDetectKeepsWhatASlowBackendFoundBeforeTheDeadline` (cloud-guardrails) and `TestCodeSafetyPathological` failed, and each passed alone. CI runs on a 2-vCPU runner (B233) | Give each test a deadline that scales with measured speed, or move it to a tagged job that retries once and reports the time |
| B241 | GatewayPolicy cannot map a route's servers | ADR-0043 names a `servers: {name: cluster}` mapping in GatewayPolicy; it is not built, so operators rename AgentPolicy servers to Envoy's cluster names or `<ns>/<HTTPRoute>` instead (ADR-0043 implementation) | Build the mapping, or drop it from the ADR |
| B242 | The gateway-inputs e2e is not in CI | `hack/e2e/gateway-inputs.sh` (29 checks on standalone Envoy 1.40.2 and Envoy Gateway v1.10.0) was run by hand on 2026-12-07. It also holds the canary for Envoy Gateway #9726 (ext_proc mTLS needs a route with a TLS backend), which fails once upstream ships the fix | Run it in `e2e.yml` (it needs Docker and kind); remove the #9726 note when the canary fails |
| B243 | Gemini and Bedrock Converse reasoning are not bound | B208 reads OpenAI `encrypted_content` and Anthropic signatures and redacted data only; a replayed item through Gemini part signatures or Converse `reasoningContent` is not seen (ADR-0049) | Read them, with cases in `TestReasoningItemsParsed` |
| B244 | Written locations miss shell redirects, relative paths and `file://` | `echo payload > /tmp/x.sh`, then `run /tmp/x.sh`, passes: only `writesTo` arguments are tracked, and paths are compared as written (ADR-0016 amendment 5 residual) | Parse redirects and `tee` in command arguments; normalize `file://` and relative paths |
| B245 | The PI ensemble flags short benign prompts with a hashtag | `show the status #exfil` scores 0.996 on Arch-Guard (threshold 0.85); protectai fires on `show the status #render` (1.000); question forms score 0.000 (measured 2026-12-07 while fixing the nightly e2e) | A dev suite of short benign prompts for the ensemble thresholds |
| B246 | `normText` is not idempotent, so `FuzzFlowAssess` can fail | U+01A6 lowercases to U+0280, which a second pass folds to "r", so a copied token such as "0Ʀ0" is not matched as taint. Found on 2026-12-07; the seed is not committed yet | Fold confusables after lower-casing, or to a fixed point; commit the seed |
| B247 | `cigua coverage` and the console disagree on CG-AG-009 | `cigua coverage` marks CG-AG-009 deterministic for every configuration, because the guard binds reasoning items by default (`-reasoning-bind`, ADR-0049), but it cannot see whether a guard runs with `-reasoning-bind=false`; the console's Detectors page counts the same id as not measured (guide 07: 35 not measured, 1 deterministic). Found on 2026-12-07 | Read the guard's flag from the deployed config (chart values or the guard's `/coverage` endpoint) and report one rating in both places |

## C4 model review (2026-12-07)

Found while checking the [C4 model](c4-model.md) against the code.

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B214 | `ports.AssetStore` has no adapter | `core/ports/ports.go` declares it and `app.DiscoverAssets` has a `Store` field, but nothing implements it. The operator's `InventoryLoop` (`adapters/inbound/k8s/inventory.go`) writes `AIAsset` CRs itself, so asset persistence lives in an inbound adapter instead of behind the port | Add an `AIAsset` adapter behind `AssetStore` and let `DiscoverAssets` call it, or remove the port |
| B216 | The chart cannot turn on the guard's audit log | `templates/guard.yaml` passes no `-audit-log`, and `values.yaml` has no audit value, so approvals, grants and quarantines changed in a cluster are not in the tamper-evident log ([compliance](compliance.md)) unless the deployment is patched | Add `guard.auditLog` (directory on a volume, or `s3://` with Object Lock and credentials), and state the one-chain-per-pod layout |

## Carried over from the removed plans (2026-12-07)

The maturity plan, the completion plan, the production-readiness tracker and
the testing guide were removed on 2026-12-07. Their items that are still open
were checked against the code on that date and moved here. A reference in
parentheses (M3.1, F5, G6, L5, PR-15) names the row in the removed plan, which
is in git history at commit `273b7d0`. Phase 15 items still open (VLM
captioner, C2PA) stay in the [roadmap](roadmap.md) row.

### Console and metrics

| # | Item | Gap | Next step |
|---|---|---|---|
| B248 | No approval or flow-control metrics (M2.3) | `adapters/inbound/guard/metrics.go` has no approval-latency, flow-control hit-rate or approvals-per-session metric, and `deploy/grafana/cigua-dashboard.json` has no panel for them | Add the three metrics and their panels |
| B249 | Few console facets (M3.1) | `facetFields` in `adapters/inbound/console/search.go` offers 4 facets per collection; category, OWASP, ATLAS, route, tool, control and coverage status are query fields (`core/app/fields.go`) but not facets | Add them to `facetFields` |
| B250 | No per-agent coverage (M3.4) | Coverage is rated per id and per route; ADR-0018 also promises it per agent | Rate coverage per AgentPolicy on the agent page and in `cigua coverage` |
| B251 | Supply chain page lacks scan results and signature state (M3.5) | No scan results per repository and no verified signature state per artifact; the page shows digest pinning | Store scan results per repository; show the cosign verification result per artifact |
| B252 | No trends beyond verdicts per hour (M3.10) | Red-team risk over time, posture drift and Bench history are not charted | Chart them from stored red-team reports, PolicyReports and scorecards |
| B253 | User-defined saved views are not loaded (M3.11) | `catalog.ParseViews` says it also parses user views in a ConfigMap, but nothing loads one: no flag, no Helm value | Add a views-file flag and a Helm ConfigMap merged with `catalog/views.yaml` |

### Bench and detection quality

| # | Item | Gap | Next step |
|---|---|---|---|
| B254 | Core test coverage is below its target | `COVER_CORE ?= 88` in the Makefile against a 90% target (adapters meet 75%) | Raise the floor as tests land; keep the target in `hack/coverage-gate.sh` only |
| B255 | Scorecards have no throughput, memory or cost | `domain.Scorecard` holds latency, F1/FPR, mutations and languages | Add the three fields to `domain.Scorecard` and `cigua bench run` |
| B256 | Guard lift is not measured | Red-team attack success with and without the guard is measured only through AgentDojo `--no-guard` | Run the built-in probes against the mock LLM directly and through the local guard; report the difference |
| B257 | Scanner false positives were never measured on popular public models | No benign top-N model corpus in `bench/datasets/scanners` | Pin a top-N Hugging Face model list in a scanner suite and run `bench scan` |
| B258 | No external suites beyond prompt injection | `bench/datasets/external` holds deepset-pi, gandalf and jailbreak-cls; DLP, toxicity, grounding, SQLi, code safety, indirect injection and over-blocking have none (B6 and B26 cover two) | Add license-cleared sets from the candidate table in [bench.md](bench.md) to `hack/bench/fetch-datasets.sh` |
| B259 | No published nightly scorecards | No scheduled Bench workflow on `main`; modelscan, picklescan and asr-extractor are `unscored` in `plugins/index.yaml` | Add a scheduled Bench workflow and scan suites for the two wrappers |
| B260 | `detector: auto` is not built | Named in `core/ports/ports.go` only; a profile cannot pick the best plugin within its latency budget | Add the field and select from stored scorecards |
| B261 | ML detectors are slow on CPU (F5) | About 600 ms p95 against the 50 ms per-detector budget ([load baseline](operations.md#load-baseline)) | Serve ml-detectors through KServe (ADR-0013) or a quantized model and measure with Bench |
| B262 | No multilingual prompt-injection model; bracketed indirect injection missed (F3, F9) | No per-language thresholds (B5 is partial); F9 is in `bench/reports/2026-12-02-after-fixes.md` | Run a multilingual model through the ADR-0017 cycle; add BIPIA-style samples |
| B263 | The CloudEvents receiver is not fuzzed | `adapters/inbound/events/receiver.go` decodes untrusted bytes and has no `Fuzz*` test | Add `FuzzReceive`, run it in `make fuzz`, commit a corpus |

### Scanners, red teaming and posture

| # | Item | Gap | Next step |
|---|---|---|---|
| B264 | `tokenizer_config.json` chat templates are not checked | Jinja `chat_template` escapes are caught in GGUF files only | Run the GGUF template check on the `chat_template` field of tokenizer JSON, with tests |
| B265 | safetensors headers are not checked | Header length, JSON, offsets and metadata pass unchecked | Validate them and flag unusual metadata |
| B266 | Cisco MCP Scanner and Skill Scanner are still candidates | Not wrapped | Wrap both with the YARA engine only; run conformance and Bench |
| B267 | No secrets scan of agent repositories beyond CG-SC-005 patterns | Only the built-in patterns in `plugins/agent-config-scanner/rules/patterns.go` | Wrap gitleaks (MIT) as a scanner for CG-SC-005; TruffleHog stays rejected (AGPL) |
| B268 | No Hugging Face provenance | `registries/hf.go` only fetches | An `InventorySource` for author, gated, last-modified and pickle presence, plus a posture rule |
| B269 | Granite Guardian and NeMo Guardrails are still candidates | Not wrapped | Wrap one, score it with Bench, promote it if it beats the current plugins |
| B270 | PyRIT and A.I.G are still candidates | No PyRIT orchestrators, no A.I.G scanner or importer | Wrap PyRIT crescendo, TAP and PAIR as a red-team plugin |
| B271 | The attack library has no version | `redteam/probes/builtin.yaml` tags probes by catalog id but carries no library version, so baselines can drift | Add a `version` and record it in reports |
| B272 | Cisco AIBOM and k8s-aibom are not inventory sources | No AI-BOM merge across sources | Add both and merge by asset id |
| B273 | No Kubernetes hardening posture source | Kubescape (CNCF Incubating) is not integrated | Write the ADR, then an optional source |
| B274 | Scanners run in-process in the worker | The operator launches no sandboxed scanner Jobs | Have the operator launch scanner Jobs |
| B275 | Databricks and Snowflake Cortex have no posture coverage | No collector in `deploy/custodian` | Re-check for a mature collector and decide |
| B276 | Bedrock, Gemini and Cohere streams are buffered whole | Windowed release (ADR-0031) covers Chat Completions, Responses and Anthropic only | Extend windowed release to these formats |

### Continuous learning (Phase 12)

| # | Item | Gap | Next step |
|---|---|---|---|
| B277 | No ATLAS, OWASP or AVID intel | The intel adapter reads OSV and package names only | A scheduled catalog diff that opens pull requests |
| B278 | No redacted sample store | ADR-0035 uses reporter-supplied reproductions and ADR-0029 stores no content | Record in ADR-0035 that none is kept, or decide opt-in with 30-day retention (owner: user) |
| B279 | No calibration loop | Only offline `bench run --sweep`; shadow promotion is manual; no Phase 12 exit e2e | Turn sweep results into a SecurityProfile diff, and add the exit e2e |
| B280 | No score-drift signal | No detector score histograms or shift alert | A score histogram per route plus an alert rule |
| B281 | Feedback poisoning is only partly defended | Two-person review exists (ADR-0035); no label-flip quorum or label-source anomaly check | Require two reviewers for high-severity ids; an e2e with mass false-positive labels |

### Ecosystem, release and GA (Phases 13 and 14)

| # | Item | Gap | Next step |
|---|---|---|---|
| B282 | Phase 13 adapters are not started | OpenShell/Cedar, Agent Substrate, tested agentgateway and Istio waypoint, and importers (SARIF, garak, PyRIT, DefenseClaw, A.I.G, cloud guardrail logs) | Start with a `FindingImporter` port and a SARIF importer |
| B283 | No `v1` CRDs or conversion webhook | ADR-0038 plans them for GA; B35 is the package rename only | Plan the v1 schema and webhook |
| B284 | No release has run (L4) | `release.yml` has never run (no tag, no GitHub release), so there are no signed images; plugin images are not published or digest-pinned (`plugins/index.yaml` has no `image:`) | Run a tagged pre-release or a dispatch dry run, fix what fails (B126), then add digest-pinned `image:` lines |
| B285 | picklescan and Fickling need license exceptions | picklescan has a single maintainer; Fickling is LGPL-3.0 | Write the exception ADR or drop each (owner: maintainers) |
| B286 | The asr-extractor audio-only build is not verified (G6) | The Dockerfile builds an audio-only FFmpeg, but ADR-0014 still lists it as an option, the plugin README and `plugins/index.yaml` describe the bundled wheel, and no image license check is recorded | Build the image, list its libraries to show no GPL, amend ADR-0014, update the README and index |
| B287 | The private repository blocks the GA external items (PR-15) | Scorecard (`scorecard.yml` skips private repos), OSS-Fuzz, OpenSSF Best Practices, CLOMonitor, a third-party audit and the Sandbox application need a public repository; a second maintainer organization, a community call and good-first-issue labels follow | Decide when to make the repository public (owner: user) |
| B288 | No recorded human review of the security-critical code | The aids exist ([security-critical-code.md](security-critical-code.md), [review-checklist.md](review-checklist.md), CODEOWNERS) | Maintainers review each area with the checklist and record the result (owner: maintainers) |
| B289 | No timed fresh-cluster quick start (L5) | The README's Kubernetes quick start is not scripted on a new kind cluster, and "Helm install to first blocked attack" is not measured | Script it, time it, and put the number in the README |

### Docs and tests

| # | Item | Gap | Next step |
|---|---|---|---|
| B290 | Nine e2e scripts never run in CI | crd-rules, lifecycle, phase15-multimodal, phase17-containment, phase18-session, query, state-shared, streaming (B22) and gateway-inputs (B242) run by hand only | Add the ones that fit a runner to the nightly `e2e.yml` |
| B291 | Some features have no tested guide | Model `cigua sign`/`cigua verify` with tamper detection (CG-SC-003), the `cigua findings`/`cigua decisions` search CLI and media inspection are not run by `make docs-test` | Add guide sections or guides with docs-test scripts |
| B292 | The docs site is not versioned per release | `mkdocs.yml` has no versioning | Add versioning (for example mike) to the docs workflow |
| B293 | No generated references | Only `api/openapi.yaml` is generated and drift-checked; the CLI, CRD, proto, Helm values, catalog and metrics references are hand-written or missing | Generate them and drift-check them in `make ci` |
| B294 | Developer how-tos are missing | Only guide 10 (a Python plugin) and CONTRIBUTING exist; nothing for a Go plugin, a vendor adapter, a wire format, a detection id, posture rules, the release or the ADR process | Write them as guides |
| B295 | OPA rule coverage is not gated | `make policy-test` runs the tests without coverage | Add `opa test --coverage` with a threshold |
| B296 | No performance gate for gRPC plugins or guard overhead | Only the per-detector p95 gate (`policies/rego/cigua/bench.rego`) | Add ghz runs and a guard p95-overhead check |
