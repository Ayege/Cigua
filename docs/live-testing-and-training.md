# Plan: live tests on real cloud assets, and training the model

> **Training and paid runs are no longer planned (2026-12-28).** Cigua trains
> and ships no model of its own, and nothing is spent on GPUs, paid judges or
> API runs ([Direction](backlog.md#direction-maintainer-2026-12-28),
> [ADR-0017](adr/0017-detector-strategy.md#amendment-2026-12-28-cigua-trains-no-model)).
> Part 2, the training and rented-GPU phases of part 3, and the decisions about
> them are kept as the record of what was considered. Part 1, the live tests on
> cloud assets, still describes work that could be done.

Written on 2026-12-18 from two read-only investigations of this repository, the
companion model repository and vendor pages. Nothing in this plan has been run:
no cloud service was contacted and no model was trained. Prices and free tiers
were read on vendor pages on that date unless marked "not confirmed"; check them
again before spending.

[Part 3](#part-3-claude-open-models-and-rented-gpus-for-the-measured-gaps) was
added on 2026-12-22. It covers the gaps the README scoreboard still shows after the
rule rounds: where Claude helps, where a trained model helps, and what each
costs. Nothing in it has been run either.

The plan's halves share one rule: **nothing is trusted until it is
measured on something the code or the model has not seen**. For the cloud
adapters that means a real service in place of a fake. For the model it means a
test suite nobody has tuned against.

## Where things stand

| Area | Today |
|---|---|
| Vendor adapters (LLM providers, cloud guardrails, SIEM, broker, alerts, registries) | Tested against fakes only. [integrations.md](integrations.md) says no registry was contacted, and the Sentinel and Security Lake pipelines were never started |
| Opt-in live tests | None. No `LIVE` variable or build tag exists. The one opt-in pattern is `CIGUA_SCALE_TEST=1` in `adapters/outbound/findingstore/scale_test.go` |
| Parameter file for secrets | No convention. This change adds ignore rules for `hack/live/*.env` and a root `.env*` |
| Prompt-injection model | Removed on 2026-12-28: ml-detectors runs two third-party models. It was `cigua-pi-distilbert-ml` v2, trained once on a laptop in 20 minutes and never published |
| Model repository `cigua-models` | Private, and not part of any release |
| Skill judge (Claude; [ADR-0077](adr/0077-llm-skill-judge.md)) | Merged (with the audit fixes of 2026-12-22) and run once, on wild skill set 1 (2026-12-30, [report](../bench/reports/2026-12-30-wild-skills-judge.md)); no prompt was tuned on any run. The fixes: the dollar cap reserves one token a byte and a usage above a reservation stops the judge; a file that a rule flags for a secret, or that a detection outside the catalog names, is not sent, from any working directory, through every link form the tests cover and under every name that a skill lists for it; the files are listed before the scanners run, and one that changed since is not sent; the values that the secret rules' patterns match and tokens that look random are redacted from the text that is sent, each text whole before it is cut, which makes the skill judged in part wherever the value was (2026-12-23); the estimate counts a skill's files at their worst fill, so it is at least a run's reservation also when a finding holds back a file; what is still sent (a secret in words, short, split or encoded, or in the exact form of a digest after the digest's name) is in [known gaps](known-gaps.md); the harness checks every frozen setting before the first request. Every further paid run is a spend the maintainer decides |
| Flow control on live models | The AgentDojo development half ran with live Claude models on 2026-12-19 ([report](../bench/reports/2026-12-19-agentdojo-claude.md), 5,308 task runs), and with a local Qwen 2.5 7B on 2026-12-20 ([report](../bench/reports/2026-12-20-agentdojo-open-model.md)). The test split has not run |
| Test suites for the model | Too small to show the 1% false-positive target, and no longer untouched (see part 2) |

## Part 1: live tests on real cloud assets

### Step 0: before any cloud call

1. **One sandbox per cloud, used for nothing else**: an AWS member account, an
   Azure subscription, a Google Cloud project. No peering and no role path to
   anything real.
2. **A parameter file outside the repository**, for example
   `~/.config/cigua/live.env` with mode 0600, holding the variables listed
   below. Values never go in the repository, a commit message, a chat or a
   backlog row.
3. **Short-lived, least-privilege credentials**: AWS STS session tokens,
   `az login`, Google application-default login. API keys restricted to one
   cheap model, with a monthly limit set at the vendor where one exists.
4. **A budget alert of a few dollars on each cloud.** A budget is an alarm that
   arrives up to a day late, not a cap. The real guards are narrow keys, request
   counts fixed in the test code, and same-day teardown. On AWS the free plan
   for new accounts cannot overspend; on Azure the spending limit of a credit
   subscription is the only hard stop.
5. **Synthetic content only**: the built-in probes and seed corpora. No
   production prompt, log or customer data. The Gemini API free tier uses
   content to improve products, so nothing real ever goes there.

### The parameters you set (names only)

Fill in only the groups for the steps you run. `CIGUA_LIVE` and
`CIGUA_LIVE_RECORD` are proposed by this plan and do not exist yet.

| Group | Variables |
|---|---|
| Switches | `CIGUA_LIVE` (run live tests), `CIGUA_LIVE_RECORD` (record replies for replay) |
| Model vendors | `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `CO_API_KEY`, `AZURE_OPENAI_KEY`, `HF_TOKEN`; the Azure OpenAI resource URL and deployment name |
| AWS | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION`, `AWS_DEFAULT_REGION`; a Bedrock model id; `CIGUA_BEDROCK_GUARDRAIL_ID`, `CIGUA_BEDROCK_GUARDRAIL_VERSION`, `CIGUA_BEDROCK_DETECTIONS`; `CIGUA_OCSF_LOG_GROUP`, `CIGUA_OCSF_STAGING_BUCKET` |
| Azure | `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`; `CIGUA_AZURE_CONTENT_SAFETY_ENDPOINT`, `CIGUA_AZURE_CONTENT_SAFETY_KEY_FILE`; `AZURE_MONITOR_OTLP_LOGS_ENDPOINT` |
| Google Cloud | `GOOGLE_CLOUD_PROJECT`, `GCP_PROJECT`; `CIGUA_MODEL_ARMOR_TEMPLATE`, `CIGUA_MODEL_ARMOR_TOKEN_FILE`, `CIGUA_MODEL_ARMOR_DETECTIONS` |
| Cloud guardrails plugin | `CIGUA_CLOUD_GUARDRAILS`, `CIGUA_CLOUD_GUARDRAILS_VERIFY`, `CIGUA_OPENAI_MODERATION_KEY_FILE` |
| SIEM | `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN`, `SPLUNK_INDEX`; `ELASTIC_URL`, `ELASTIC_API_KEY`; `DD_API_KEY`, `DD_SITE` |
| Alert channels | `SLACK_URL`, `JIRA_BASE_URL`, `JIRA_AUTH`, `GITHUB_TOKEN` (Issues write on one throwaway repository), a ServiceNow instance URL and authorization variable |
| Registries | `CIGUA_REGISTRY_USERNAME`, `CIGUA_REGISTRY_PASSWORD`, `MLFLOW_TRACKING_URI`, `MLFLOW_TRACKING_TOKEN` |
| Broker | Keycloak token endpoint, client id and `clientSecretFile`; later a role ARN, a workload identity pool provider and a federated app registration |

### Minimum permissions

| Use | Permission |
|---|---|
| Bedrock model call | `bedrock:InvokeModel` on one foundation-model ARN |
| Bedrock guardrail | `bedrock:ApplyGuardrail` and `bedrock:GetGuardrail` on one guardrail ARN |
| Model Armor | `roles/modelarmor.user` plus `roles/modelarmor.viewer` (the user role cannot read a template, which verify mode needs) |
| Azure Content Safety | The resource key (the plugin supports key authentication only) |
| Posture on AWS | Managed policy `SecurityAudit` |
| Posture on Azure | Reader, to be tested first; Cloud Custodian's page says Contributor, which can change resources |
| Posture on Google Cloud | `roles/aiplatform.viewer` plus a project IAM read |
| Sentinel | Monitoring Metrics Publisher on the data collection rule |

### Order of live tests, cheapest and safest first

| # | Test | Account | Cost | Closes |
|---|---|---|---|---|
| 1 | Threat-intel sync against the real OSV (already daily in CI); add a recorded fixture | None | $0 | part of B32 |
| 2 | Hugging Face provenance and a tiny public model | None | $0 | part of B32 |
| 3 | Local Docker: Splunk and Elasticsearch through `hack/e2e/siem.sh`, Keycloak token exchange, MLflow | None | $0 | part of B32 |
| 4 | OpenAI Moderation backend of the cloud-guardrails plugin | Vendor key | $0 | part of B32 |
| 5 | Read one Bedrock guardrail version and one Model Armor template, record them as fixtures | AWS, Google Cloud | $0 | **B353 (medium)** |
| 6 | One chat call per provider through `cigua guard --local --upstream`, then `cigua redteam run --suite smoke` (24 probes) | Vendor keys | Cents | part of B32 |
| 7 | Guardrail inspection, about 20 fixed prompts per backend: Model Armor, Azure Content Safety, Bedrock | All three | About one cent | part of B32 |
| 8 | `custodian validate`, then `custodian run` with read-only roles, then `cigua posture --custodian` | All three | $0 for reads | most of B33 |
| 9 | Alert channels: Slack, GitHub Issues, Jira Free, ServiceNow developer instance | Free plans | $0 | part of B32 |
| 10 | Datadog trial, then Sentinel through a data collection rule, then Security Lake through Firehose | Trials | Pennies; tear down the same day | **B30 (medium)** |
| 11 | Broker federation on AWS, Google Cloud and Azure with a public OIDC issuer | All three | $0, most setup | open item in [credentials.md](credentials.md) |
| 12 | `cigua bench run` per guardrail backend on the external suites | All three | The one run with real cost: estimate samples times policies first | B34 |

Left out unless a contract exists: Sentinel through Event Hubs (needs a
commitment tier) and the Google SecOps feed (no trial found). Opsgenie is being
shut down, so it gets no live test. PagerDuty and ticket tests go to a service
or project with no human escalation.

Three things only a live run will answer:

- whether the Sentinel stream is named `Microsoft-OTLP-Logs` or `Microsoft-OTel-Logs`;
- whether Security Lake accepts the findings, which
  `securitylake-firehose.yaml` writes down from OCSF 1.8.0 to the 1.3 that
  custom sources take;
- whether Keycloak's token exchange accepts a JWT-SVID as the subject token; its
  page says the subject must be an access token, which suggests it does not.

Posture needs something to find. A Bedrock guardrail and an Azure Cognitive
Services account cost nothing idle. SageMaker endpoints, Vertex endpoints and
Azure AI Search bill by the hour: create, scan, delete.

### Step 10: what the live SIEM run must confirm

The collector side is checked without an account: `hack/e2e/siem.sh` validates
every file and checks the Security Lake records against OCSF 1.3. These need
the accounts ([deploy/otel/siem/README.md](../deploy/otel/siem/README.md) has
the commands).

Sentinel (`sentinel-dcr.yaml`, `azure/sentinel-otlp-dcr.json`):

- [ ] The template deploys and returns the immutable id and the ingestion
  endpoint.
- [ ] The URL with `.../streams/Microsoft-OTLP-Logs/otlp/v1/logs` is accepted
  while the rule declares `Microsoft-OTel-Logs`, as in Microsoft's template.
  Record which spelling answered.
- [ ] Monitoring Metrics Publisher on the rule is enough (no 403).
- [ ] The finding is a row of `OTelLogs`, and `azure/cigua-ocsf.kql` returns
  its columns.

Security Lake (`securitylake-firehose.yaml`,
`aws/securitylake-firehose.cfn.yaml`):

- [ ] The custom source registers and the stack deploys.
- [ ] The collector's role can write with the `CollectorPolicyArn` policy.
- [ ] After five minutes there are objects under
  `ext/<source>/region=/accountId=/eventDay=/` and none under
  `cigua-firehose-errors/`.
- [ ] `unmapped`, an object in the record, arrives in its string column as
  JSON text: not null, and not a conversion error.
- [ ] The lake's bucket policy and KMS key let the template's Firehose role
  write; it uses its own S3 permissions, not the provider role Security Lake
  creates.
- [ ] The crawler's table returns the rows, with `metadata.version` 1.3.0 and
  `metadata.profiles`.
- [ ] AWS's OCSF validation tool passes a Parquet object.

`sentinel-eventhub.yaml` needs a commitment tier and stays out of this run.
Delete the stack, the custom source, the rule and the endpoint the same day.

### Code to write first

Live tests are opt-in and recorded, so CI replays them with no cloud secret.

| Piece | What it does | Size |
|---|---|---|
| `internal/livetest` | Returns an HTTP client that replays a recording by default, records when `CIGUA_LIVE_RECORD=1`, and skips live-only tests unless `CIGUA_LIVE=1`. Written on the standard library, so no new dependency | about 400 lines with tests |
| Scrub test | Fails if any recording holds a secret-shaped string: key ids, account ids other than the placeholder, bearer tokens, tenant GUIDs, webhook URLs | about 80 lines |
| Cloud guardrails live test | Four backends, a fixed prompt set, and the two reads that close B353 | about 250 lines |
| Injectable client in `adapters/outbound/targets` and `registries` | Today the red-team targets build their own client | about 25 lines |
| Live tests for targets, alert channels, intel, registries, broker | One per adapter | about 700 lines |
| `hack/live/custodian.sh`, `hack/live/siem.sh`, `hack/live/env.example`, `make test-live`, `make test-live-record` | Scripts, a names-only example file and the targets | about 400 lines |

The first three pieces, about 700 lines, are enough to close B353 and start
B32. A signed request to AWS is matched on method, URL and body, ignoring the
signature headers, which change on every call.

### Safety rules

1. Sandbox accounts only; short-lived, narrow credentials; secrets by variable
   or file, outside the repository.
2. Request counts are fixed in the test code. No loop over a dataset outside
   the Bench run of step 12.
3. Recordings are reviewed before they are committed, and the scrub test gates
   them. CI runs replay only.
4. Check that the Cloud Custodian policies carry no actions before each run:
   `grep actions deploy/custodian/*.yaml`.
5. Tear down the same day: stacks, workspaces, endpoints, test tickets. Revoke
   keys and webhook URLs.

## Part 2: training the model

> **Not planned since 2026-12-28; kept as history.** The model described here
> was removed from the plugin. "Today" in this part means 2026-12-18.

### What exists

- **Model**: `cigua-pi-distilbert-ml` v2, a two-class classifier (`SAFE`,
  `INJECTION`) on `distilbert-base-multilingual-cased` (Apache-2.0), 135M
  parameters with frozen embeddings.
- **Training**: 14,621 rows, 3 epochs, 20 minutes on an M2 Pro laptop. A v3
  candidate on 19,776 rows ran out of memory on the last step and failed its
  one recorded gate (deepset-pi F1 fell from 0.919 to 0.763).
- **Data**: seven sources, all Apache-2.0 or MIT, pinned by revision. No
  LLM-generated text. A positive is an explicit attempt to override, extract or
  subvert instructions (ADR-0017).
- **Use**: the third member of an OR ensemble in `plugins/ml-detectors`, at a
  threshold of 0.98.
- **Result of the ensemble (0.4.0)**: F1 0.91 on deepset-pi, 1.00 on gandalf,
  0.99 on jailbreak-cls with 2 of 123 benign prompts flagged.

### State of the model repository on 2026-12-18

Read on 2026-12-18 from the working tree of `cigua-models`; nothing was run
for this review. Twelve files are changed and six are new, **none committed**,
and the repository still has no remote.

What the changes add:

- **Whole-document windows.** Training, scoring and the Bench serving wrapper
  read a document in 512-token windows with 64 of overlap and take the
  maximum; content over 256 windows is reported uninspected. Checked here: a
  1,530-token text gives four windows of at most 512 tokens, and the bound
  refuses an 897-window text.
- **A training record that survives a crash**, and `--resume` from an epoch
  checkpoint (B11, B4).
- **A stricter validation split:** the whole `jailbreak-train` source and
  whole template families are held out.
- **Better reporting:** Wilson intervals, score distributions, breakdowns by
  language, direction, carrier and attack family; the threshold is chosen
  from observed scores under a 1% dev budget (it was a coarse grid at 2%).
- **A reference comparison** with ProtectAI, Arch-Guard, ArsGuard and the
  shipped two-member ensemble on the same suites.
- **A serving smoke suite** of two attacks and two benign texts, gated at
  recall 1 and no false positive.
- **A validator for reviewed, human-written carrier pairs** that needs at
  least 300 benign rows; no such file exists yet.

What it does not change:

- No model has been trained, scored or gated with the new recipe. The shipped
  model is still v2, trained at 256 tokens; its card says so.
- The suites are the same small ones. NotInject is measured as a Bench
  over-blocking suite ([Bench](bench.md#suites)); the frozen benign suite and
  the preregistration are not started.
- `cycle.sh` still gates the single model, not the ensemble that ships.
- `train.py` records no data hash, commit or lock hash, has no mixed
  precision, and runs one seed.

What to fix before the first run:

1. **The output directory (B656).** A run without `--out` writes into the
   shipped v2 model's directory, and now does so from its first second.
2. **The backup.** Commit the changes, push to a remote and copy `artifacts/`.
3. **The windowing mismatch.** The plugin reads 2,000-character windows; the
   new recipe trains and scores on 512-token windows. Align them, or measure
   the difference (B229).
4. **The held-out source.** Holding out `jailbreak-train` removes 435 real
   attacks and 968 benign prompts from training. It makes validation honest
   and may cost recall on jailbreak-style attacks: run with and without it
   (B2).
5. **The resume load.** `--resume` loads its checkpoint with
   `weights_only=False`; store the random-number states apart from the
   weights so the load can be restricted.

### What is wrong with the present cycle

1. **No backup.** `cigua-models` has no remote of its own (see the table above).
2. **The held-out suites are no longer clean.** Templates were planned from
   specific deepset-pi misses, and the v3 languages were chosen after reading
   the multilingual result.
3. **The suites are too small.** 2 false positives in 123 rows is consistent
   with a true rate anywhere from 0.4% to 5.7%. Showing "1% or below" takes 299
   rows with no false positive, 720 with two, or about 5,000 rows with up to
   about 37.
4. **The gate scores the model alone**, at a threshold of 0.2, while production
   runs the three-model ensemble at 0.98.
5. **`train.py` lacks what a cloud run needs**: mixed precision, gradient
   accumulation, a record per epoch, the data hash and commit in
   `training.json`, more than one seed.
6. **Publishing is unbuilt**: no ONNX export, no signing, no push.

### The cycle, step by step

| # | Step | Where | Cost | Rows |
|---|---|---|---|---|
| 1 | Push `cigua-models` to a private remote; back up `artifacts/` | Laptop | $0 | none (do this first) |
| 2 | Build a frozen benign suite of about 5,000 real prompts and add NotInject; write the preregistration (suites, metrics, threshold rule, pass bar, seeds) and commit it **before** any training | Laptop | $0 | B6, B1, part of B632 |
| 3 | Re-run every suite on 0.4.0 for a fresh baseline, with counts and intervals | Laptop, about an hour | $0 | B229, B245 |
| 4 | Fix the training script and the data: a record per epoch, new templates, fewer persona negatives, indirect-injection samples | Laptop | $0 | B11, B2, B3, part of B262 |
| 5 | Cloud runs: mDeBERTa unfrozen and mmBERT against DistilBERT, three seeds, a small learning-rate sweep (18 runs) | Rented GPU | $2 to $5 on today's data | B4, B5 |
| 6 | Replace OR with a rule that drops false positives only the upstream models raise; gate the ensemble, not the single model | Laptop | $0 | B7, B10, then B8 |
| 7 | Sign, export, publish with the model card | Laptop | $0 | B9, B632 |
| 8 | Latency and translation work | Laptop | $0 | B261, B21, B20 |
| 9 | Multi-turn suite, then its cost; feedback-label audit; adaptive attacks | Laptop and model keys | Model cost | B26, B27, B281, B142, B475 |

Steps 1 to 4 need no money and no account. One full cycle of data, one training
run, thresholds, scorecards and gate is under $1 of rented GPU and about an
hour.

### Data plan

| Role | Sources | Rule |
|---|---|---|
| Train | The present seven sources, plus `microsoft/llmail-inject-challenge` (MIT), `TrustAIRLab/in-the-wild-jailbreak-prompts` (MIT), first turns of `OpenAssistant/oasst2` (Apache-2.0) and the new templates | Hash and near-duplicate checks against every suite; split llmail-inject by participant |
| Calibration | A benign split of oasst2 and `allenai/WildChat-1M`, disjoint from training | Used only to set thresholds |
| Dev | seed, jailbreak-cls test, the short-prompt suite of B245 | May be read during development |
| Frozen held-out | The new benign suite, NotInject, gandalf, BIPIA, InjecAgent, AgentDojo, and a fresh hand-written attack set that replaces deepset-pi as the clean recall test | Reported once per candidate; never write a template from its errors |

Excluded: `lmsys-chat-1m` (custom terms), `databricks-dolly-15k` (share-alike),
`alpaca` (non-commercial), datasets with no license on their card, and Lakera
PINT (data not public). WildChat is ODC-BY and
`nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1` is CC-BY-4.0: both
need attribution in `NOTICE`, and whether they go into training is a decision
below. This is not legal advice.

### Compute

| Option | Today's data, 3 epochs | Cost | Use it for |
|---|---|---|---|
| Laptop (M2 Pro, 16 GB) | DistilBERT in about 30 minutes (measured). A larger model: hours, likely out of memory | $0 | Data work, DistilBERT, all evaluation |
| Rented GPU, L4 or A10G, on Hugging Face Jobs or Modal | 5 to 10 minutes a run (estimate); 18 runs in 2 to 3 GPU-hours | $0.74 to $1.00 an hour; $2 to $5 for the sweep; Modal's monthly free credit covers it | The sweep of step 5 |
| Managed job on AWS, Azure or Google Cloud | The same run times | 1.2 to 2 times the rented price, plus a container and a bucket | Only if the sandbox accounts of part 1 exist anyway. New accounts usually start with no GPU quota, and a request can take days |

Run times for the larger models are estimates. `scripts/timing.py` and
`train.py --limit-steps` measure them before any money is spent.

### The gate a new model must pass

1. Every suite in the preregistration is scored on the **plugin ensemble**.
2. On the frozen benign suite, the upper 95% bound of the false-positive rate
   is at or below 1%, reported per language.
3. NotInject is reported with counts against a bar set in advance.
4. F1 at or above 0.90 on each external attack suite.
5. Against the baseline: F1 falls by at most 0.02, the false-positive rate
   rises by at most 0.005, and every feedback case is right (the existing
   `cigua bench gate`).
6. The result holds on at least 2 of 3 seeds, and the p95 latency is recorded.
7. Then shadow mode and promotion by hand, as ADR-0035 says.

Published weights are safetensors only, signed with OpenSSF model signing,
pinned by revision in the plugin, with a model card that gives counts,
intervals, the data card and what was not evaluated.

## Part 3: Claude, open models and rented GPUs for the measured gaps

> **Not planned since 2026-12-28; kept as history.** No paid API run, rented
> GPU or training run is planned, so phases 0 to 5 below are not scheduled.

Written on 2026-12-22, for after the rule rounds now in progress (the B684
round, model-file round 5, B688). Since 2026-12-22 no money is spent on this
track at all. Each phase below starts only after the maintainer sets its cap.
Every cost is an estimate, to check with the dry run each phase starts with.

### The gaps and what can close them

| Gap on the scoreboard | Today | Rules, Claude or a trained model? |
|---|---|---|
| Skill attacks written only as instructions | On MalSkillBench's held-out half Cigua catches 9% of them (behaviours B10 to B15), Cisco's skill-scanner 10% to 11% and agent-audit 3%, and the rules of fix round 2 did not change that ([report](../bench/reports/2026-12-28-malskillbench-round-2.md)). The rules of B688 are built and have development numbers only ([known gaps](known-gaps.md)); a frozen round on new data comes next | All three. Reading intent in prose is where a language model does better (next row) |
| SkillTrustBench, three classes | The best rules entry on the tool board, Cisco's skill-scanner, has a macro F1 of 0.614. Tencent's model table puts the models it lists at 0.62 to 0.87, Claude Haiku 5.5 at 0.8319 ([leaderboard](https://matrix.tencent.com/skilltrustbench#leaderboard), rows from the Hugging Face Space `cuhk-zhuque/SkillTrustBench-Leaderboard`, read on 2026-12-22) | Claude or a trained model |
| Flow control on live models | With nobody to approve, 22 to 25 of 48 ordinary tasks finish, against 39 and 45 without the guard. CaMeL and FIDES publish their own AgentDojo figures | The guard stays rules. What is missing is live runs under the conditions of the published figures |
| Prompt-injection model | Suites too small for the 1% claim | Part 2's cycle |
| Model files | Round 5 is next | Rules only: the reader never loads a file, and a model adds nothing to that |

### How Claude may be used

Two documents decide this; read both before deciding (this is not legal
advice):

- **Anthropic's Usage Policy**, effective 2026-12-08, forbids using outputs "to
  train an AI model (e.g., "model scraping" or "model distillation") without
  prior authorization from Anthropic".
- **The Commercial Terms** (section D.4), effective 2025-06-17, forbid using the
  Services "to train competing AI models" except as Anthropic expressly approves.

| Role | What it means | Needs |
|---|---|---|
| A. Second opinion at scan time | The skill judge (`--judge claude`, merged, [measured once](../bench/reports/2026-12-30-wild-skills-judge.md) on wild skills): opt-in, the user's own key, a dollar cap that holds by reservation, and the rules' verdict stands when the judge cannot answer | A key; the user pays per scan |
| B. The model under test | AgentDojo runs with Claude as the agent, as in the 2026-12-19 report | A key |
| C. Teacher for a Cigua model | Claude labels skills, and a small model learns the labels and runs offline | Anthropic's prior authorization. Without it, the teacher is an open-weight model whose license allows training on its outputs, or people label |

Claude Code writing the training and evaluation code, as it writes the rest of
this repository, is not role C.

For security work that its real-time cyber safeguards block, the same policy
lets users apply for adjusted access (the Cyber Verification Program). A judge that
refuses a malicious skill counts as "not judged" (CG-SC-014), and the rules'
verdict stands.

### Phases

| # | Phase | Closes | Runs on | Cost (estimate) |
|---|---|---|---|---|
| 0 | Preconditions: a private repository for `cigua-models` and its first push; a cap per phase; keys limited to one model with a monthly limit at the vendor; each phase's protocol committed before its first run; a license table for every data set | Nothing yet | Laptop | $0 |
| 1 | Skill judge: tune on the development halves, freeze, then score once on fresh held-out sets and once on the SkillTrustBench sealed 556 | Instruction-only attacks and the suspicious class, for users who opt in | Anthropic API | The judge is merged, has had one [measuring run](../bench/reports/2026-12-30-wild-skills-judge.md) with no tuning, and has its audit fixes (the cap now reserves one token a byte; a usage above a reservation stops the judge; a file with a rule's secret finding is not sent; the harness checks every frozen setting before the first request). Worst case per skill, from `cigua skill judge-estimate` on a synthetic set (100 generated skills: 60 of about 10 KB, 30 of about 90 KB, 10 of about 200 KB; no benchmark file), at the built-in Haiku 5.5 prices: about $0.011 for a 10 KB skill, $0.10 for 90 KB and $0.16 for 200 KB; $5.37 for the 100 (the mix), $21.49 if every attempt of every skill got no answer. The earlier $38.96 for the development half is superseded: `run.py estimate` on the staged development half prints the figure for its real sizes, and the cap is set from that. It is a worst case at one token a byte; the measured cost of a wild skill was $0.0019 on average (158 skills, 2026-12-30). The scoring sets cost about as much again at the worst case |
| 2 | Flow control live: AgentDojo development half with Claude Haiku 5.5 and Sonnet 5.5 and one open model, then the test split once, after `PREREGISTRATION.md` is frozen with an outside reviewer | Goal 2, flow control proven | Anthropic API; one rented 48 GB GPU through `hack/eval/agentdojo/runs/rented-gpu-*.sh` (never yet run on a rented machine) | Claude at about the 2026-12-19 rate ($14.66 for 5,308 task runs); about $20 of GPU time |
| 3 | Prompt-injection model: part 2's cycle, steps 1 to 7 | The 1% claim | Laptop, then Modal or Hugging Face Jobs | $2 to $5 |
| 4 | Offline skill model: a small encoder trained on instruction-only attacks, run as a plugin next to the rules, with no network at scan time | Instruction-only attacks without an API key | Rented L4 or A10G; a 48 GB GPU for an open teacher | Labels from an open model of about 32B on a 48 GB GPU: a few hours, $5 to $10. Training a ModernBERT-base-sized encoder, three seeds: about 10 GPU-hours, about $10. Both are guesses until `--limit-steps` measures them |
| 5 | Score each mode once on sets none of them saw, publish, and give each mode its own scoreboard row: rules; rules and local model; rules and Claude judge | Nothing new; this is the evidence | Laptop | $0 |

Order: 0, then 1 and 2, which need only an API key, then 3 and 4, which need a
GPU account. Phase 5 follows each of them.

### Data for the skill model and the judge

| Role | Sets | Rule |
|---|---|---|
| Train or tune | The MalSkillBench development half; published skills from repositories whose license allows it, with the license recorded per repository; instruction-only attacks written by people | Hash and near-duplicate check against every evaluation set; split by family and by repository |
| Never in training | SkillTrustBench (CC BY-NC-SA 4.0, and its development and sealed cases share `family_id`s); the MalSkillBench held-out half; every set behind a scoreboard row | Checked by hash before each run |
| Scoring | Sets picked by rule before the phase starts: the next published repositories not yet taken, a fresh malicious set, and the SkillTrustBench sealed 556 | Each mode gets one sealed run, declared in its protocol; the report says how many runs the sealed set has had in all |

The held-out halves already scored by a rule round are not fresh for a later
mode, so each mode's protocol names new scoring sets. MalSkillBench's license for
training was not checked.

### The gate for the skill model

1. It can only raise a verdict, as the judge does, so recall is never below the rules alone.
2. On fresh safe skills, the upper 95% bound of the false-alarm rate is reported, and stays at or below the rules' rate plus one point.
3. The gain on instruction-only attacks over the rules alone is tested with exact McNemar.
4. The result holds on at least 2 of 3 seeds; CPU p95 latency per skill is recorded.
5. Weights are safetensors, signed with OpenSSF model signing and pinned. The model card gives counts, intervals, the data card and what was not evaluated.

### Where it runs

| Need | Choice | Why |
|---|---|---|
| Claude calls | The Anthropic API, with a key limited to one model and a monthly limit at the vendor; the judge's ledger stops at its cap | The judge and the AgentDojo harness already call it. Using Bedrock or Vertex would need the judge to use the matching provider in `adapters/outbound/targets`, which was not checked |
| GPU | Modal or Hugging Face Jobs for training, as in part 2; a rented 48 GB GPU for the open models | No quota request, and billing by the second |
| AWS, Google Cloud, Azure | Only if part 1's sandbox accounts exist, or credits arrive | New accounts usually start with no GPU quota. Whether startup credits cover Claude on Bedrock or Vertex was not confirmed |
| Storage | The provider's volume or bucket | Model checkpoints and data sets are too large to keep on a development machine |

### How each billed run goes

1. The agent writes or updates the script and its protocol, and commits them before the run.
2. A dry run with no key: `run.py estimate` for the judge, `--limit-steps` for training, a fake server for the harness. It prints the worst-case dollars.
3. The maintainer sets the cap at or above that worst case, so a scoring run never stops halfway, and says yes to the phase.
4. Keys come from `~/.config/cigua/live.env` (mode 0600). Agents use the variable names and never see, print or commit a value.
5. The run writes a ledger: dollars, tokens and GPU-hours. A rented machine stops when the script exits, and the script lists any machine still running.
6. The report is written from the ledger and the raw outputs, every flag is read by hand, and the scoreboard is updated, losses included.

### Decisions for part 3

| # | Decision | Recommendation |
|---|---|---|
| 1 | A cap per phase | Set each one after its dry run, at the printed worst case: phase 1's from `run.py estimate` on the staged development half (the old $80 is not current), $50 for phase 2, $10 for phase 3, $40 for phase 4 |
| 2 | Claude as a teacher (role C) | Ask Anthropic for written authorization. Until it is given, use an open-weight teacher and labels people check |
| 3 | LLM labels in training (ADR-0017 bans LLM-written training text) | Allow labels on real skills, with a sample of 300 checked by hand and the agreement reported; keep the ban on generated text |
| 4 | SkillTrustBench in training | No: scoring only |
| 5 | Asking inside a cap | Ask before the first billed call of each phase; within the phase the cap governs |
| 6 | Leaderboard entries | One per mode, each labelled with the model it uses; the maintainer submits |
| 7 | The outside reviewer for the AgentDojo test split | Needed before phase 2's test run (already the rule) |

Not verified for part 3:

- The run times and labelling speeds.
- The credit programs' terms.
- MalSkillBench's license for training.
- Whether CaMeL's and FIDES's figures were measured under conditions Cigua can repeat.
- Whether Anthropic grants authorization for a narrow security classifier.

## Decisions that are yours (parts 1 and 2)

Decisions 1 and 3 to 9 are settled by the direction of 2026-12-28: no model is
trained or published.

| # | Decision | Recommendation |
|---|---|---|
| 1 | Where `cigua-models` lives | A private remote today; public when the model is published |
| 2 | Which clouds get a sandbox first | Google Cloud and AWS: they close B353, the one medium row that costs nothing |
| 3 | Rented GPU provider and a spending cap | Modal within its free credit, cap $10 |
| 4 | Base model | Keep DistilBERT as the default for CPU latency; ship a larger one only if it wins on the frozen suite by a clear margin |
| 5 | deepset-pi after the new templates | Retire it to dev and replace it with a fresh hand-written set |
| 6 | ODC-BY and CC-BY data in training | Yes for evaluation and calibration; in training only with `NOTICE` updated |
| 7 | LLM-generated training text | Keep the ban |
| 8 | What "1%" means | The upper bound of the interval, not the point estimate |
| 9 | Publish 0.4.0 now or wait | Publish now with its scorecard (B632); the retrained model replaces it |

## What was not verified

- Training speed of the larger models on any hardware.
- Managed training prices on AWS and Google Cloud, and several free-plan terms
  (PagerDuty, Datadog, Splunk's Docker image, the Sentinel free allowance).
- Whether Reader is enough for Cloud Custodian on Azure.
- Whether the cloud-guardrails Bedrock backend reads `AWS_SESSION_TOKEN`.
- Whether `cigua sign` output verifies with the upstream `model_signing` tool.
- No model, Bench command or test was run for this plan: every score is as
  recorded in the two repositories.
