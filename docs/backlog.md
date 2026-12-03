# Backlog: open items to address later

Things found missing or deferred while building, with enough context to pick
them up. Add an item when something is deferred; remove it, or move it to
the roadmap, when it is done. Started 2026-12-03.

Closed on 2026-12-03 (ADR-0035 and ADR-0032 amendments): B14 shadow sampling, B15 route on `/v1/scan`, B16 Presidio masking, B18 `bench check --store`; B12, B17 and B20 narrowed. B23: the lifecycle follow-ups were committed.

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
| B29 | Gemini keys in the `?key=` query parameter are not stripped | The guard strips credential headers when it injects a credential, but a key in the query string reaches the upstream | Rewrite `:path` without `key` when a credential route is set; refuse `?key=` on credential routes |
| B30 | Sentinel and Security Lake paths are indirect | Sentinel goes through workspace-based Application Insights (AppTraces), Security Lake needs an AWS-side JSON-to-Parquet step | A Logs Ingestion API (DCR) exporter path into a custom table; a documented Firehose/Glue recipe, or a Parquet writer behind the same pipeline |
| B31 | No OpenAPI spec for the Scan API | The plan wants generated Python, TypeScript and Go clients; today there is a handwritten stdlib Python client | Write `api/openapi.yaml` from the httpapi handlers, drift-check it in `make ci`, generate clients |
| B32 | Vendor paths are tested against fakes, not live services | Real Bedrock, Gemini, Azure, Cohere, guardrail and SIEM calls need accounts; the SIEM e2e has not run locally (no Docker, collector download not permitted in the session) | Run `hack/e2e/siem.sh` in CI (wired); a recorded-fixture run against each live service once accounts exist | 
| B33 | More frameworks and registries | LlamaIndex, Google ADK, Semantic Kernel, goose hooks; HF Hub, MLflow and Kubeflow `ArtifactFetcher`s; Azure/GCP Custodian AI-SPM policies (11.4) | One adapter each behind the existing ports, with a fake-based contract test |
| B34 | No scorecard for the cloud guardrail adapters | Bench can compare them with open detectors only with accounts; non-commercial suites may be used internally (decision 2026-12-03), scores unpublished | Run `cigua bench run` per backend on the external suites once accounts exist |

## v1.0 hardening (ADR-0038, Phase 14)

| # | Item | Gap | Next step |
|---|---|---|---|
| B35 | The Go package is still `api/v1alpha1` | It holds the `v1beta1` types; the name misleads and every importer would change in a rename | Rename to `api/v1beta1` in one mechanical change (`gofmt -r`/sed over imports), when no other session has open edits |
| B36 | The compatibility matrix covers Kubernetes only | Envoy Gateway, Istio, Kyverno, OPA and Argo are pinned to one version in the cluster e2e | Add a version axis per component to the `compat` workflow (N-1 and N of each) |
| B37 | Strict `fips140=only` is not supported | OSCAL UUIDv5 uses SHA-1 (non-security), and some test fixtures use HMAC keys under 112 bits | Generate OSCAL UUIDs another way that the OSCAL schema allows, lengthen the fixtures, and add a `fips140=only` CI run |
| B38 | The upgrade e2e and compat workflow have not run | Docker did not respond in the session that wrote them (checked statically: `bash -n`, actionlint) | Run `hack/e2e/upgrade.sh` locally or on the first `compat` workflow run, and fix what it finds |

## Console (ADR-0033, [UX specification](console-ux-spec.md))

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B39 | No confirm step before approving a destructive tool call | One click runs the held call. The console cannot tell a destructive call from a harmless one: AgentPolicy rules have no such marker, and a confirm step on every approval would slow the on-call approver | Decide the marker first (a rule field such as `destructive: true`, or reuse the tool class from the catalog), carry it on `domain.Approval`, then add a no-script confirm page for marked calls |
| B40 | The new console behavior has no screenshot or browser check | The Menu toggle and watch mode were tested through the handlers and templates, not in a browser | Open `cigua ui` at under 1000 px and with `?watch=1`; refresh `docs/assets/console-approvals.png` |

## Runtime guard

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B20 | Translation latency on GPU-less hosts is still 0.3 s per flagged message | `CIGUA_MODEL_MT_CT2` (CTranslate2 int8) cut it from 0.73 s to 0.30 s p50 with no decision change on 113 prompts; the default still uses transformers, because the converted model must be provided | Ship the converted model with the plugin image (or a modelcar) and make CT2 the default; GPU serving for larger deployments |
| B21 | Flagged-only translation never adds a detection | An attack that only the translation reveals is missed in the default mode; none were measured on current suites | Keep `CIGUA_TRANSLATE_WHEN=always` for recall-first profiles; recheck when B6 exists |
| B22 | The streaming e2e ran on a local Envoy binary, not the container | Docker Desktop did not respond during the session | Run `hack/e2e/streaming.sh` once with Docker to cover the image path |
