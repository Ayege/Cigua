# Backlog: open items to address later

Things found missing or deferred while building, with enough context to pick
them up. Add an item when something is deferred; remove it, or move it to
the roadmap, when it is done. Started 2026-12-03.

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
| B12 | Feedback only through the CLI and a local file | Reporters need shell access and the file is per machine; in a cluster, cases should live in the store | Scan API routes (`POST/GET /v1/feedback`, review with approver keys) backed by the store-mode worker, then a console page |
| B13 | A shadow disagreement cannot become a feedback case in one step | Decision events hold no content (ADR-0029), so the reviewer must supply a reproduction | Console action that opens a feedback form prefilled with the decision id and ids |
| B14 | No sampling for shadow detectors | Each shadow doubles the calls to its plugin on every inspection, including streaming window passes | Add `shadowSample: 0..1` to the plugin spec, and skip window passes |
| B15 | Shadow events from `/v1/scan` have no route | The route attribute is not passed on that path, so the view's route column is empty | Pass the route (or `profile`) attribute from the Scan API |
| B16 | Feedback masking is pattern based | Names and postal addresses are not masked; review is the safeguard | Use the Presidio detector (ml-detectors) for masking when it is configured |
| B17 | No automated end-to-end test for shadow mode and `bench check` | Both were checked by hand (guard plus toy detector; test sink); the Helm CronJob has not run on kind | Add `hack/e2e/lifecycle.sh` and a kind run of `bench.enabled` |
| B18 | `bench check` without a sink records nothing | Locally, failures show only in the output and exit code | Option to write events to a local store (`--store-dir`) |
| B19 | The ml-detectors nightly check is commented out in Helm values | The chart does not deploy ml-detectors itself | Enable it in the values example once an ml-detectors deployment exists in the chart |

## Runtime guard

| # | Item | Why it matters | Next step |
|---|---|---|---|
| B20 | Translation pass latency on flagged messages | A flagged non-English message still pays about 0.7 s on CPU (ADR-0032 amendment) | CTranslate2 int8 conversion of m2m100 (MIT, already used by asr-extractor), or GPU serving |
| B21 | Flagged-only translation never adds a detection | An attack that only the translation reveals is missed in the default mode; none were measured on current suites | Keep `CIGUA_TRANSLATE_WHEN=always` for recall-first profiles; recheck when B6 exists |
| B22 | The streaming e2e ran on a local Envoy binary, not the container | Docker Desktop did not respond during the session | Run `hack/e2e/streaming.sh` once with Docker to cover the image path |

## Housekeeping

| # | Item | Next step | Owner |
|---|---|---|---|
| B23 | Uncommitted work | Streaming (Envoy e2e), translation (flagged mode), detector lifecycle (ADR-0035) in this repo; v3 data, cycle and docs in `cigua-models` | user (commit when asked) |
