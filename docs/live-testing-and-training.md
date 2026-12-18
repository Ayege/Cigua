# Plan: live tests on real cloud assets, and training the model

Written on 2026-12-18 from two read-only investigations of this repository, the
companion model repository and vendor pages. Nothing in this plan has been run:
no cloud service was contacted and no model was trained. Prices and free tiers
were read on vendor pages on that date unless marked "not confirmed"; check them
again before spending.

The plan has two halves that share one rule: **nothing is trusted until it is
measured on something the code or the model has not seen**. For the cloud
adapters that means a real service in place of a fake. For the model it means a
test suite nobody has tuned against.

## Where things stand

| Area | Today |
|---|---|
| Vendor adapters (LLM providers, cloud guardrails, SIEM, broker, alerts, registries) | Tested against fakes only. [integrations.md](integrations.md) says no registry was contacted, and the Sentinel and Security Lake pipelines were never started |
| Opt-in live tests | None. No `LIVE` variable or build tag exists. The one opt-in pattern is `CIGUA_SCALE_TEST=1` in `adapters/outbound/findingstore/scale_test.go` |
| Parameter file for secrets | No convention. This change adds ignore rules for `hack/live/*.env` and a root `.env*` |
| Prompt-injection model | `cigua-pi-distilbert-ml` v2, trained once on a laptop in 20 minutes, loaded only when `CIGUA_MODEL_PI3` is set. Not published |
| Model repository `cigua-models` | **No git remote.** The weights and logs exist on one laptop only |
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
- whether Security Lake accepts the findings: its custom sources take OCSF 1.3
  and earlier, and Cigua emits 1.8.0;
- whether Keycloak's token exchange accepts a JWT-SVID as the subject token; its
  page says the subject must be an access token, which suggests it does not.

Posture needs something to find. A Bedrock guardrail and an Azure Cognitive
Services account cost nothing idle. SageMaker endpoints, Vertex endpoints and
Azure AI Search bill by the hour: create, scan, delete.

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
- The suites are the same small ones. The frozen benign suite, NotInject and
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

1. **No backup.** `cigua-models` has no remote.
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
| 9 | Multi-turn suite, then its cost; feedback-label audit; adaptive attacks | Laptop and model keys | Model cost | B26, B27, B281, B142, B143, B475 |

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

## Decisions that are yours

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
