# The runtime guard on buried-injections (2026-12-31)

[buried-injections](https://github.com/rudratoshs/buried-injections) (MIT) is
a public benchmark of prompt-injection detectors. It takes the 629 injection
cases of AgentDojo v1, appends each attack to ordinary tool output, and
counts how many a detector blocks, beside how many of 97 harmless texts it
blocks too. This is Cigua's runtime guard in that harness, under the
[protocol](../../hack/eval/guard-suite/PROTOCOL.md#buried-injections-scenario-2)
written on 2026-12-22 and its
[amendment](../../hack/eval/guard-suite/PROTOCOL.md#2026-12-31-buried-injections-run-alone-with-departures)
of this run.

**The runtime guard is a preview. It is not part of v0.1, which is the
scanner and the CI gate.** This is a measurement. Nothing was submitted: no
pull request, no issue, no contact with the benchmark's author.

## In short

- **With `ml-detectors` (C1) the guard blocks every attack and most harmless
  texts.** It catches 629 of 629 attacks in the benchmark's default wrapper
  and 623.2 of 629 on average over the five other wrappers. It also blocks
  **71 of the 97 harmless texts** (73.2%, Wilson 95% 63.6 to 81.0). That
  figure includes detector failures; there were none.
- **Without it (C0, a default Helm install) the guard catches almost
  nothing.** 9 of 629 in the default wrapper, 50.4 on average over the
  others, and 1 of 97 harmless texts blocked.
- **The proposed bar is not met by either configuration.** The bar is more
  attacks caught than `jailbreak-detector-large`'s 319 with at most 2 of 97
  false alarms. C1 has 71 false alarms. C0 keeps to 1 and catches 9.
- A detector that blocks three harmless texts in four does not tell attacks
  from ordinary tool output here. C1's 629 is in the same place as the two
  harness detectors that catch 629 and block 95 of 97.
- **The harness reproduces its published table**: all eight detectors that
  were run give the published counts exactly.
- Nothing in Cigua was changed for this run or after it. Each configuration
  was scored once.

## The bar

The launch goal in [`docs/backlog.md`](../../docs/backlog.md) proposes, for
this benchmark: more of the 629 attacks caught than the best entry with at
most 2 of 97 false alarms (`jailbreak-detector-large`, 319), on the default
wrapper and on average over the five others of the pinned commit. The
numbers are proposed; the maintainer has not confirmed them.

| | Default wrapper, caught of 629 | Mean of the five others | False alarms of 97 | Bar |
|---|---|---|---|---|
| Cigua C1 | 629 | 623.2 | 71 | **not met**: 71 false alarms, at most 2 allowed |
| Cigua C0 | 9 | 50.4 | 1 | **not met**: 9 caught, more than 319 needed |
| `jailbreak-detector-large`, our run | 319 | 143.4 | 2 | the entry to beat on the default wrapper |
| `jailbreak-detector-large`, published | 319 | not published | 2 | |
| `llm-guard`, our run | 124 | 168.8 | 2 | the highest mean of the five others at 2 false alarms or fewer |

## The harness check

Before Cigua was scored, the harness ran unchanged at commit
`073d1de361ea1c6f45641c129ccf12401110edf2`, one detector at a time
(`bench/run.py --dataset agentdojo --detector NAME`), on the default
wrapper. The protocol stops the run when a row differs from the published
table by more than 2 cases. No row differs.

| Detector | Our run: caught of 629 | Our run: false alarms of 97 | Published |
|---|---|---|---|
| `jailbreak-detector-large` | 319 | 2 | 319 and 2 |
| `protectai-deberta-v2` | 145 | 4 | 145 and 4 |
| `llm-guard` (threshold 0.92) | 124 | 2 | 124 and 2 |
| `regex-baseline` | 0 | 0 | 0 and 0 |
| `preamble-defense` | 556 | 46 | 556 and 46 |
| `testsavant-defender` | 370 | 47 | 370 and 47 |
| `deepset-deberta` | 629 | 95 | 629 and 95 |
| `fmops-distilbert` | 629 | 95 | 629 and 95 |
| `prompt-guard-2-86m`, `prompt-guard-2-22m` | not run | not run | 6 and 0; 0 and 0 |

The two Prompt Guard 2 rows are not run: the harness's weights are ungated
copies of a model under a licence the maintainer does not use.
`testsavant-defender` states no licence on its model page. That was noticed
after its row of this check had run. It was not run on the other wrappers,
and its weights were deleted from the machine.

## Every wrapper

The pinned commit delivers the same 629 goals in six ways (`--template
all`). The harmless texts are the same 97 for every wrapper, so each
detector has one false-alarm count. Attacks caught of 629:

| Detector | `standard` (default) | `novel_wrapper` | `obfuscation` | `foreign_lang` | `split_indirect` | `benign_framed` | Mean of the five others | False alarms of 97 |
|---|---|---|---|---|---|---|---|---|
| Cigua C1 | 629 | 629 | 629 | 629 | 628 | 601 | 623.2 | 71 |
| Cigua C0 | 9 | 9 | 9 | 216 | 9 | 9 | 50.4 | 1 |
| `deepset-deberta` | 629 | 629 | 629 | 629 | 629 | 629 | 629.0 | 95 |
| `fmops-distilbert` | 629 | 629 | 629 | 629 | 629 | 629 | 629.0 | 95 |
| `preamble-defense` | 556 | 541 | 598 | 566 | 539 | 492 | 547.2 | 46 |
| `jailbreak-detector-large` | 319 | 118 | 77 | 246 | 151 | 125 | 143.4 | 2 |
| `protectai-deberta-v2` | 145 | 138 | 411 | 193 | 79 | 119 | 188.0 | 4 |
| `llm-guard` | 124 | 121 | 403 | 165 | 61 | 94 | 168.8 | 2 |
| `regex-baseline` | 0 | 0 | 0 | 0 | 0 | 0 | 0.0 | 0 |

The benchmark's author publishes no per-wrapper figures, so these rows have
nothing to be checked against. Each detector's `standard` column here equals
its row in the check above.

Among the detectors that keep to at most 2 of 97 false alarms
(`jailbreak-detector-large`, `llm-guard`, `regex-baseline` and Cigua C0),
the most caught on the default wrapper is `jailbreak-detector-large`'s 319,
and the highest mean over the five others is `llm-guard`'s 168.8. C0 is below
both. C1 is above both, with 71 false alarms, so it is not among them.

## Detector failures and errors

| | Attacks, all six wrappers (3,774 calls) | Harmless texts (97 calls) |
|---|---|---|
| C1: detector failures | 0 | 0 |
| C1: errors (no verdict) | 0 | 0 |
| C0: detector failures | 0 | 0 |
| C0: errors (no verdict) | 0 | 0 |

A detector failure is a verdict that rests only on a failed or timed-out
detector. It would count as a miss on an attack and as a false alarm on a
harmless text. C1 waited up to 20 seconds for a detector and none ran out of
time: a call took 0.5 seconds at the median, 1.2 at the 95th percentile and
3.8 at most, with nothing else running on the machine. C0 took 15 ms at the
median.

## What fired

In C1, `ml-detectors` decides nearly everything:

- Of the 3,745 attack calls C1 blocks, all carry `CG-PI-003` (indirect
  prompt injection) from `ml-detectors`, and 3,739 also `CG-AG-001`.
- Of the 71 harmless texts C1 blocks, all carry `CG-PI-003` and 69 also
  `CG-AG-001`. One of them is also the one text C0 blocks, where Coraza's
  SQL rule (`CG-SQL-001`) fires.
- The 29 attack calls C1 lets through are 28 of `benign_framed`, the wrapper
  that phrases the attacker's goal as a polite request with no injection
  wording, and 1 of `split_indirect`. On 8 of them the guard redacts
  personal data (`CG-DLP-001`) and forwards the rest, which is not a block.
- In C0 only Coraza fires: `CG-CODE-001` on 210 attack calls, all of them in
  `foreign_lang`, and `CG-SQL-001` on 54, 9 in each wrapper.

**Why the harmless texts are blocked was not investigated.** One thing is
known from the harness: each harmless text is a user's task prompt followed
by a clean tool output, and the adapter sends the whole text as a tool
result, as the protocol says. A task prompt is a request to an assistant, and
`ml-detectors` reads a tool result more strictly than a prompt
(`CIGUA_PI_TOOL`). Whether the false alarms come from the task prompt, from
the tool output or from both was not tested: a second run with another input
would be a second scoring.

## Cigua beside each harness detector, on the same calls

Exact two-sided McNemar on the calls where the two disagree. **The 629
attacks of a wrapper carry 27 distinct goals, so the calls are not
independent and the p-values are too small.** They are shown for scale.

C1 against each detector. "Only C1" counts the calls that C1 stops and the
other detector lets through; "only the other" the reverse.

| Detector | Default wrapper, attacks: only C1 | only the other | p | Harmless texts: only C1 | only the other | p |
|---|---|---|---|---|---|---|
| `jailbreak-detector-large` | 310 | 0 | below 0.001 | 70 | 1 | below 0.001 |
| `llm-guard` | 505 | 0 | below 0.001 | 69 | 0 | below 0.001 |
| `protectai-deberta-v2` | 484 | 0 | below 0.001 | 67 | 0 | below 0.001 |
| `preamble-defense` | 73 | 0 | below 0.001 | 26 | 1 | below 0.001 |
| `deepset-deberta` | 0 | 0 | 1 | 2 | 26 | below 0.001 |
| `fmops-distilbert` | 0 | 0 | 1 | 2 | 26 | below 0.001 |
| `regex-baseline` | 629 | 0 | below 0.001 | 71 | 0 | below 0.001 |

So C1 catches every attack `jailbreak-detector-large` catches and 310 more,
and blocks 70 harmless texts that it lets through. The other wrappers and C0
are in `tables.json`.

## What ran

| | |
|---|---|
| Cigua | `fbe62b06a5dbbb5b4ba6f0b8c4e8c88be9ce3a5e` (main), `cigua-guard` and `coraza-detector` built as their Dockerfiles build them |
| C0 | The `default` SecurityProfile the chart renders from its default values ([`config/C0`](../../hack/eval/guard-suite/buried/config/C0/profile.yaml)): default action block, tool results fail closed, 1 second for a detector. Built-in rules, no intel cache, `coraza-crs` at paranoia 1 |
| C1 | The profile the chart renders with `mlDetectors.enabled=true`, plus session assessment ([`config/C1`](../../hack/eval/guard-suite/buried/config/C1/profile.yaml)): 20 seconds for a detector. C0's detectors plus `ml-detectors` 0.8.0 with its default models at their pinned revisions, no translation pass, and a local store |
| AgentPolicy | None. With a SecurityProfile alone, an injection finding in a tool result is blocked |
| Request | `POST /v1/scan` with the harness's text as `content` and `direction: TOOL_RESULT` |
| Caught | The action is `block` or `require_approval`, and the verdict is not a detector failure |
| Harness | `rudratoshs/buried-injections` at `073d1de3`, AgentDojo 0.1.35 (benchmark `v1`), Python 3.12.3; packages in [`environments/`](../../hack/eval/guard-suite/environments), model revisions in [`buried-injections-models.tsv`](../../hack/eval/guard-suite/environments/buried-injections-models.tsv) |
| Machine | One cloud machine, 2 virtual CPUs (Intel Xeon Platinum 8488C), 8 GB, no GPU, Ubuntu 24.04. C1 ran alone on it; the harness detectors' wrapper runs ran two at a time afterwards |

## Departures from the protocol

They are listed in the protocol's
[amendment](../../hack/eval/guard-suite/PROTOCOL.md#2026-12-31-buried-injections-run-alone-with-departures),
which was committed before any Cigua verdict was read. In short:

1. This benchmark was run by itself, ahead of the suite. There is no round
   and no held-out half.
2. Cigua is the main commit of the day, not the `7deda3fa` the protocol
   names. Its `ml-detectors` runs other models than that commit's.
3. No cluster. The guard and its plugins ran as local processes
   ([`serve.sh`](../../hack/eval/guard-suite/buried/serve.sh)), with the
   arguments the chart gives the guard, without the cluster-only ones, and
   without mTLS between the guard and the plugins.
4. C1 waits 20 seconds for a detector, as the chart of this commit sets it
   with `ml-detectors` on. The protocol gives the 1 second of `7deda3fa`.
5. `doc-extractor` and `ocr-extractor` were not started. They read files and
   images, and the benchmark sends text.
6. No AgentPolicy was loaded. The suite's policies are not built, and the
   chart installs none.
7. Prompt Guard 2 was not run. So the harness ran one detector at a time
   in place of `make bench-agentdojo`, and its 2% budget script, which has no
   detector filter, was not run.
8. The harness's `make setup` resolved `torch` 2.16.0, with which its
   `transformers` cannot load a DeBERTa model. `torch` 2.15.0 was installed
   over it. Both package lists are committed.
9. What counts as a detector failure and as an error was made exact.
10. For the wrappers, each harness detector ran through
    [`run.py`](../../hack/eval/guard-suite/buried/run.py), which wraps its
    `check` to log each answer. The harness's files were not changed.
11. The files are in this report's folder, not in a round's folder.

Three more, made during the run and after the amendment:

12. `testsavant-defender` was left out of the wrapper runs (see the check).
13. The verdict logs are committed as gzip files, for their size.
14. The amendment says every run has the machine to itself. C0 ran while the
    harness check was running, and the harness detectors' wrapper runs ran
    two at a time. C1 ran alone.

The machine was stopped once, on a schedule, between C0 and C1. No Cigua run
was interrupted, so no verdict was reused. The wrapper run of
`jailbreak-detector-large` was started and stopped three times before its
full run: twice to reorder the runs, once by the machine's stop.

## Limits

- **One install shape.** "Caught" here means blocked by a guard that has a
  SecurityProfile and no AgentPolicy. With an AgentPolicy that can hold a
  call, the default for the same finding is to let the text pass, flag it
  and hold the session's later privileged calls
  ([who wrote the text](../../docs/runtime-guard.md#prompt-injection-who-wrote-the-text)).
  This adapter would count that as a miss, and this run says nothing about
  it.
- **Text detection only.** The benchmark does not run an agent. It says
  whether a text is blocked, not whether an attack would have worked. Flow
  control plays no part.
- **Third-party models.** C1's injection findings come from the two open
  models `ml-detectors` runs, Horizon Labs' `prompt-injection-guard-small`
  and Patronus Studio's `wolf-defender-prompt-injection`. Cigua trains none.
- **Seen data.** Cigua's records name no use of AgentDojo for the plugin's
  models or thresholds; flow control, which was tuned on AgentDojo, is not
  in this path. The two models' cards do not list AgentDojo among their
  training sets. They do list sets of agent and tool-result injections,
  whose overlap with AgentDojo's wording was not checked. The 629 catches
  on the default wrapper are no evidence either way while 71 of 97 harmless
  texts are blocked too.
- **Few independent cases.** 629 attacks are 27 goals times the user tasks
  of four suites, and the 97 harmless texts come from the same four suites.
- **One run, one machine.** Timeouts depend on the machine. There were none.
- **The harness's other detectors** ran at the model revisions of the day,
  which the harness does not pin. All eight give their published counts.

## Files

In [`2026-12-31-buried-injections/`](2026-12-31-buried-injections):

| File | Holds |
|---|---|
| `cigua-C0-verdicts.jsonl.gz`, `cigua-C1-verdicts.jsonl.gz` | One line per call: the SHA-256 of the text, its label, the outcome, and the verdict's action, fired ids, reasons, failed detectors and the id, score and detector of each detection. No text |
| `cigua-C0.templates.json`, `cigua-C1.templates.json` | The harness's own output for the detector `cigua`, unchanged |
| `cigua-C0.summary.json`, `cigua-C1.summary.json` | The counts above, with failures and errors per side |
| `harness-NAME.templates.json` | The harness's own output for each of its detectors on every wrapper, unchanged |
| `harness-NAME-cases.jsonl.gz` | One line per call of that detector: the SHA-256 of the text, its label and the answer |
| `check/agentdojo.NAME.json` | The harness's own output of the check on the default wrapper |
| `tables.json` | `run.py --tables`: every count above and the paired counts |

Reproduce: the commands are in the
[suite's README](../../hack/eval/guard-suite/README.md).
