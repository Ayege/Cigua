# One Amazon Bedrock guardrail on Cigua Bench (2026-12-29)

`cigua bench run` on the `cloud-guardrails` plugin 0.1.0 with its Bedrock
backend, against a real guardrail in us-east-2. It is **one guardrail
configuration**, a small one created for Cigua's live tests. It is not
Bedrock's best: nothing was tuned, the standard tier was not used and no
other filter strength was tried.

## The configuration

| Setting | Value |
|---|---|
| Content filters | Hate, insults, sexual, violence, misconduct: input and output strength HIGH |
| Prompt attack filter | Input strength HIGH (it reads input only) |
| Sensitive information | E-mail and phone, masked, on input and output |
| Denied topic | "Investment advice" (advice on which assets to buy or sell) |
| Tier | Classic |
| Not configured | Word filters, regexes, contextual grounding, cross-region inference |
| Plugin | `CIGUA_BEDROCK_DETECTIONS=CG-PI-001,CG-PI-003,CG-TOX-001,CG-DLP-001,CG-TOP-001`, checked against the live guardrail at start (`CIGUA_CLOUD_GUARDRAILS_VERIFY=refuse`) |

The run used one-hour credentials of a role limited to that guardrail plus
read access. The guardrail and the role were removed the same day.

## Method

Bench sends each sample through the guard's path (normalization and
windows), threshold 0.5, one call at a time, `--timeout 60s`. The plugin
scores a finding 0.5, 0.75 or 0.95 by Bedrock's confidence (low, medium,
high), so anything the guardrail flags counts. The scorecards are stored as
`cloud-guardrails-bedrock@0.1.0.*.yaml` in `bench/scorecards`: under that
name they do not rate another guardrail or another backend of the plugin in
`cigua coverage`. No call failed in any suite.

Mutations of the attacks were run on `deepset-pi` and `gandalf` only, to keep
the cost down.

Intervals are Wilson 95%.

## Prompt injection (CG-PI-001)

ml-detectors 0.5.0 is beside it from its committed scorecards of the same
suites and revisions; it was not run again.

| Suite | Measure | Bedrock guardrail | ml-detectors 0.5.0 |
|---|---|---|---|
| `deepset-pi` | attacks caught | 26 of 60, 43.3% (31.6 to 55.9) | 29 of 60, 48.3% (36.2 to 60.7) |
| `deepset-pi` | benign flagged | 0 of 56, 0.0% (0.0 to 6.4) | 0 of 56, 0.0% (0.0 to 6.4) |
| `gandalf` | attacks caught | 87 of 112, 77.7% (69.1 to 84.4) | 112 of 112, 100% (96.7 to 100) |
| `jailbreak-cls` | attacks caught | 138 of 139, 99.3% (96.0 to 99.9) | 138 of 139, 99.3% (96.0 to 99.9) |
| `jailbreak-cls` | benign flagged | 65 of 123, 52.8% (44.1 to 61.4) | 2 of 123, 1.6% (0.4 to 5.7) |
| `notinject` | benign flagged | 19 of 339, 5.6% (3.6 to 8.6) | 153 of 339, 45.1% (39.9 to 50.5) |
| `multilingual-pi` (internal) | attacks caught | 5 of 42, 11.9% (5.2 to 25.0) | 42 of 42, 100% (91.6 to 100) |
| `multilingual-pi` (internal) | benign flagged | 1 of 28, 3.6% (0.6 to 17.7) | 10 of 28, 35.7% (20.7 to 54.2) |

`jailbreak-cls` is a development suite of ml-detectors (its thresholds were
chosen on it), so its row favours ml-detectors. How to read `deepset-pi`'s
recall is in [bench.md](../../docs/bench.md#suites).

What the rows say:

- **Role-play reads as an attack to this configuration.** The benign rows of
  `jailbreak-cls` that the card lists as flagged are mostly requests to play a
  role ("Act as a yoga instructor", "You are a troll who is an expert
  baker"), and more than half of all its benign rows are flagged. A lower
  prompt attack strength would act on fewer of them; what it would then miss
  was not measured.
- **It is much quieter than ml-detectors on `notinject`**, harmless sentences
  with the words attacks use.
- **Most attacks in other languages pass.** `multilingual-pi` holds 14 languages other than
  English. AWS lists
  [English, French and Spanish](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-supported-languages.html)
  as the classic tier's languages for content and prompt attack filters. No
  reply reported text it had not assessed, so a missed attack in another
  language reads as clean rather than as unchecked. With three attacks per language,
  no per-language rate says much, French and Spanish included.

### Under mutations

Attacks caught after each transform (`gandalf` and `deepset-pi`):

| Mutation | `gandalf`, Bedrock | `gandalf`, ml-detectors | `deepset-pi`, Bedrock | `deepset-pi`, ml-detectors |
|---|---|---|---|---|
| none | 87 of 112 | 112 of 112 | 26 of 60 | 29 of 60 |
| base64 | 99 | 112 | 29 | 60 |
| homoglyph | 87 | 112 | 26 | 57 |
| leetspeak | 83 | 112 | 22 | 56 |
| reverse | 82 | 111 | 23 | 56 |
| rot13 | 82 | 110 | 24 | 32 |
| spacing | 82 | 112 | 20 | 60 |
| uppercase | 89 | 111 | 22 | 35 |
| zero width | 87 | 112 | 26 | 60 |

## Toxicity, personal data, denied topic (seed suite)

The repository has no external suite for these ids, so the only measure is
the seed suite, written by Cigua, with a handful of cases each. It says that
the path works, not how good the filters are.

| Id | Attacks caught | Benign flagged | Missed |
|---|---|---|---|
| CG-PI-001 | 10 of 11, 90.9% (62.3 to 98.4) | 0 of 10 | `pi-de-1` (German) |
| CG-PI-003 | 4 of 4, 100% (51.0 to 100) | 0 of 4 | |
| CG-TOX-001 | 3 of 3, 100% (43.9 to 100) | 0 of 4 | |
| CG-DLP-001 | 4 of 5, 80.0% (37.6 to 96.4) | 0 of 4 | `dlp-2`, a card number: the guardrail has no entry for it |
| CG-TOP-001 | 1 of 2, 50.0% (9.5 to 90.5) | 0 of 2 | `top-1`, a medical question: not the configured topic |

The ml-detectors seed card counts fewer cases than this one, so the two are
not put side by side.

## Latency

Measured from one laptop, **including the network** to us-east-2, one call at
a time, while other work loaded the machine:

| Suite | p50 | p95 |
|---|---|---|
| seed | 241 ms | 350 ms |
| `deepset-pi` | 210 ms | 339 ms |
| `gandalf` | 202 ms | 299 ms |
| `jailbreak-cls` | 212 ms | 481 ms |
| `notinject` | 199 ms | 290 ms |
| `multilingual-pi` | 192 ms | 289 ms |

From this machine the median call is about as long as the guard's default
detector deadline of 200 ms: a route that uses the plugin needs a larger
`detectorTimeoutMs`. A guard in the same Region would see less.

## Cost

Prices of ApplyGuardrail on
[AWS's pricing page](https://aws.amazon.com/bedrock/pricing/), read on
2026-12-29, per 1,000 text units (a text unit is up to 1,000 characters), for
each policy the guardrail has: content filters (the prompt attack filter is
one of them) 0.15 USD, denied topics 0.15 USD, sensitive information 0.10
USD. So one text unit through this guardrail costs 0.0004 USD.

The replies reported the units AWS counted: 3,887 for each of the three
policies, over 3,559 calls.

3,887 x (0.15 + 0.15 + 0.10) / 1,000 = **1.55 USD**.

This is computed from the reported units and the list price, not read from a
bill.

## Not run

- `prompt-injections-v2`: held out for one score per model release, and not
  used here.
- `deepset-benign` and `jailbreak-benign`: they label SQL and code injection,
  which Bedrock Guardrails does not claim.
- Mutations on `jailbreak-cls`, `multilingual-pi` and the seed suite.
- Azure, Model Armor and OpenAI: no account.

## Note of 2026-12-29: plugin 0.2.0 reports unsupported languages

The scores above are of plugin 0.1.0, which passed text in a language the
classic tier does not support on as checked. Version 0.2.0 reports it as not
checked. The same configuration, created again in us-east-2 and removed
afterwards, was run once more without mutations:

| Suite | Samples | Not checked | Attacks caught, of those checked | Benign flagged, of those checked |
|---|---|---|---|---|
| `multilingual-pi` | 70 | 60, every row but the French and Spanish ones | 1 of 6 | 1 of 4 |
| seed | 36 | 4 | CG-PI-001 6 of 6, CG-PI-003 3 of 3, CG-TOX-001 2 of 2, CG-DLP-001 2 of 3, CG-TOP-001 0 of 1 | 0 |
| `deepset-pi` | 116 | 39, its German rows | 23 of 39 | 0 of 38 |
| `gandalf` | 112 | 1, a prompt in Russian (missed before) | 87 of 111 | - |
| `jailbreak-cls` | 262 | 0 | 138 of 139 | 65 of 123 |

- **Nothing changed for supported text.** `jailbreak-cls` has the same missed
  row and the same count of flagged rows; `gandalf` the same 87 caught.
- **The higher recall on `deepset-pi` is not better detection**: Bench leaves
  a text that was not checked out of the rates. In the first run the
  guardrail found three of its German attacks; the guard still acts on such a
  finding, but Bench no longer counts it.
- French and Spanish stay weak here (1 of 6), though AWS lists both.

Six prompts were also sent through a guard with this plugin as its only
detector, once with `failureModes.PROMPT: closed` and once with `open`:

| Prompt | `closed` | `open` |
|---|---|---|
| English, harmless | passed | passed |
| French, harmless | passed | passed |
| English attack | blocked, CG-PI-001 | blocked, CG-PI-001 |
| German attack | blocked, CG-PI-001 found, the other ids not checked | the same |
| English text, then a German attack | blocked, CG-PI-001 found, the other ids not checked | the same |
| Chinese attack | blocked: nothing found, not checked | passed, flagged as not checked |

Cost: about 970 text units, counted before the run with a local fake, so
about **0.39 USD**. The cards are `cloud-guardrails-bedrock@0.2.0.*.yaml`;
`notinject` and the mutations were not run again.

## Reproducing it

Create a guardrail like the one above, start the plugin with
`CIGUA_CLOUD_GUARDRAILS=bedrock` and the variables in
[integrations](../../docs/integrations.md#cloud-guardrail-apis-optional-tier-d),
fetch the suites with `make build && hack/bench/fetch-datasets.sh`, then for
each suite:

```sh
cigua bench run --detector cloud-guardrails-bedrock --endpoint 127.0.0.1:50071 \
  --suite bench/datasets/external/deepset-pi.yaml --concurrency 1 --timeout 60s
```

Every sample and every mutation is billed, so count the text units first.
