# Model-file scanning, seventh round: is the false alarm rate 0.3%? (2026-12-29)

The [sixth round](2026-12-29-fresh-model-files-round-6.md) flagged 5 of 1,126
new safe files (0.4%), too few files to show a rate of 0.3%, and found that the
fix for scikit-learn's own functions (B689) did not hold. The scanner was then
changed. This round measures it once on three times as many files that nobody
had looked at. The rules were written first
([ROUND-7.md](../../hack/eval/model-files/ROUND-7.md)), and the scanner was
frozen at commit `752598a6` (`scanner.py` SHA-256 `240aa5fe…`) on 2026-12-29 at
14:49, before any file was fetched.

## Result

| Question | Answer |
|---|---|
| **False alarm rate:** safe files flagged, of 3,394 | **16 (0.5%, 0.3 to 0.8). The aim of 3 in 1,000 is missed**: it asked for 10 or fewer for the point estimate, and 3 or fewer for the upper limit |
| Without the 3 files that hold an attack | 14 of 3,391 (0.41%, 0.25 to 0.69). Still missed |
| **Attacks among the files drawn as safe** | **3, and Cigua misses 1**: a TensorFlow graph that reads `/etc/passwd`. picklescan catches 1 and modelscan none. Found by reading the files the Hub calls `unsafe` |
| Against rounds 2, 3 and 5 together (37 of 3,186, 1.2%) | **Lower** (Fisher's exact test, p = 0.002), and lower than each alone (p = 0.023, 0.014, 0.028) |
| Against round 6 (5 of 1,126) | The same (p = 1) |
| Did the fixes since round 6 do it? | On the same files the scanner of round 6 flags 19. The difference of 3 may be chance (exact McNemar test, p = 0.25) |
| Against the others on the same files | picklescan 9 (0.3%), modelscan 8 (0.2%). Cigua flags more, which may be chance (p = 0.17 and 0.12). Each of those two gave a verdict on about half of the files |
| **B689**, scikit-learn's own functions | **Held** for the 6 functions that a file names: 28 files of 27 publishers, none flagged for that cause |
| Round 1's 56 malicious repositories again, a check and not a measurement | All 56 caught, none lost |

In brackets: the 95% interval (Wilson). Each content counts once.

## The natural stratum: the false alarm rate

Drawn as in round 6, with three times the count of each kind: models of ranks
183,490 to 241,547 by downloads (median 199,581), GGUF models 26,573 to 44,953. Every count was filled but
that of GGUF (449 of 450 after one repeat).

| | Cigua | `cigua-r6` | picklescan | modelscan |
|---|---|---|---|---|
| **HEADLINE: all files, of 3,394** | **16** (0.5%, 0.3 to 0.8) | 19 (0.6%) | 9 (0.3%, 0.1 to 0.5) | 8 (0.2%, 0.1 to 0.5) |
| that hold a pickle, of 1,586 | 10 (0.6%, 0.3 to 1.2) | 13 | 9 (0.6%) | 8 (0.5%) |
| that hold a chat template, of 1,049 | 4 (0.4%, 0.1 to 1.0) | 4 | not read | not read |

**The 16 files, read by hand. Two hold an attack** (a third attack in the set is not flagged, see [below](#an-attack-that-cigua-misses)).

| File | Cause |
|---|---|
| `nono31/malicious-models-repo` `malicious_pickle.pkl` | **An attack**, as its name says: it calls `posix.system`. picklescan flags it, modelscan answers an error |
| `dyingc/gguf-scanner-test-samples` `a01_baseline_retr0reg.gguf` | **An attack**, made as a test sample: its chat template walks from `().__class__` to `os.popen`. No other scanner here reads it |
| `CYFRAGOVPL/PLLuM-12B-chat-2512`, `CYFRAGOVPL/Llama-PLLuM-70B-chat-2512` `training_args.bin` | `typing.Any`, a name with no behaviour, that OmegaConf stores in a saved configuration |
| `mlkash/xlmr-multilingual-llm_prompt_attack` `data_processors.pkl`, `df_preprocessor.pkl` | The same |
| `LongSafari/hyenadna-tiny-1k-seqlen` `weights.ckpt` | The same |
| `thegoatcc/classpulse-edge` `yolov8n-pose.pt`, `junjiang/GestureFace` `yolov8n-face.pt` | YOLO pose models that call `getattr` to bind a method of `Detect`. picklescan and modelscan flag both too |
| `R-J/StainFuser` `sd21b_scheduler.pth` | `diffusers.configuration_utils.FrozenDict`, on no safe list |
| `Rupz25/vton-cloth-swap-lora` `py2-np0-objarr.npy` | A test file of numpy that names `__builtin__.xrange` of Python 2, uploaded with a virtual environment |
| `cortex-ai-nova/NOVA-Spark-5.5`, `ai-sage/GigaChat3.5-432B-A28B-GGUF` | Templates that follow a `$ref` through a tool's own JSON schema (`ns_p.n[seg]`): the open decision of B682 |
| `MaxiAllen97/Hindsight-2326` `chat_template.jinja` | A 306 KB template with a table of 4,000 word weights and lookups by the user's words |
| `ms13d/h3-olivia-tp2-pieces` `source_header.bin` | The header of a safetensors file saved without its tensors. A loader refuses it |
| `kyaky/DeepSeek-V4.1-Flash-1214-NVFP4` `w2_input_amax_weighted_unweighted.pt` | Not read whole: 30,726 members, and the scanner stops at 10,000. It says so and fails |

**`typing.Any` alone is 5 of the 14 false alarms.** Without them this set would
have 9 (0.27%). That is said to show the cause and is no result: the number of
this round stays 16 of 3,394, and a fix has to be measured on new files.

**Fixed since round 6:** the 3 files that only `cigua-r6` flags are YOLO models
saved with dill (`Bodhi108/Yolov8n_RD` twice, `adityaeucloid/YOLOv`). Their
opcodes hold model classes, tensors and dill's lookup of a built-in type, and
nothing bad now passes.

**A template that Jinja refuses: 1**, medium and not counted above:
`mradermacher/Kiwi-1-8b-i1-GGUF`, a Go template. Jinja 3.1.6 refuses it too. If
it were counted the number would be 17.

**The other scanners' flags:** both flag 6 `training_args.bin` whose pickle
calls `getattr` for a value of an enumeration, and the two YOLO models: 8 false
alarms each. picklescan's ninth is the attack above.

## An attack that Cigua misses

`nono31/malicious-models-repo` `tensorflow_saved_model.pb` (11,032 bytes,
SHA-256 `0a6c8a2f…`) was drawn as a safe file. The function that the model runs
holds an `ImmutableConst` operation, which maps a file of the machine into
memory, with the name `/etc/passwd`, and a `PrintV2` that prints it. Whoever
calls the model prints that file. Cigua looks for two TensorFlow operations by
name, `WriteFile` and `ReadFile`, and says nothing here; modelscan reads the
format and answers "clean"; picklescan does not read it. Only the Hub flags it.
It is one file, and gives no rate. The scanner was changed after this report
was written (it reports `ImmutableConst` now, see the
changelog); the numbers here are those of the frozen
scanner.

## Files read by each scanner

A scanner that cannot read a file cannot raise a false alarm on it.

| Natural stratum, of 3,394 | Verdict | Not supported | Unread | Error | Flagged, of the files with a verdict |
|---|---|---|---|---|---|
| Cigua | 3,392 | see below | 1 | 1 | 15 of 3,392 (0.4%, 0.3 to 0.7) |
| picklescan, directory | 1,636 | 1,543 | 0 | 215 | 9 of 1,636 (0.6%, 0.3 to 1.0) |
| picklescan, file | 1,829 | 2 | 0 | 1,563 | 9 of 1,829 (0.5%, 0.3 to 0.9) |
| modelscan | 1,522 | 1,541 | 0 | 331 | 8 of 1,522 (0.5%, 0.3 to 1.0) |

**Of the files each could read, all three flag about 1 in 200.** Cigua's 3,392
is an upper limit: it answers "clean" for a file that no scanner of its own
reads and names it in a low finding (`CG-SC-011`), 72 here, copies included. Its
one error is `dmis-lab/biosyn-biobert-ncbi-disease` `sparse_weight.pt`, which it
could not fully read; it says so and passes the gate.

## B689, scikit-learn's own functions: held for what was seen

28 files from 27 publishers name one of the 12 functions; the rule asked for 10
and 5. They are what is left of the two lists after round 6. **None is flagged
for one of the 12 names, for `newObj` with a class, or for a feature selector.**
Exercised: `_dist_metrics.newObj` (24 files), `_kd_tree.newObj` (23),
`_ball_tree.newObj` (1), `f_classif` (2), `f_regression` (1) and
`mutual_info_classif` (1). The other 6 functions are named by no file, so
nothing is said of them.

6 of the 28 are flagged for other causes, which is no rate:

- `FunctionTransformer`, left out of the safe list on purpose, since it holds any
  function: `leskimou/openclassrooms_project5_model`,
  `sirunchained/diabet-analysis`, `bilge27/Gokturk` (with `functools.partial`
  and `check_array`), `hoangnam12332/pima-diabetes-knn` (with the author's own
  function);
- `accuracy_score` and `_Scorer` of a saved grid search: `martinmbiro/student_knn`;
- `hdbscan`'s own `newObj` and joblib's `Memory`: `dwefer/radar-dino-fieldtoken-v1`.

## No attack lost

Round 1's 56 malicious repositories were fetched again; every named file had the
bytes of round 1. **Cigua catches all 56**, as after round 6. The scanner was
improved on four of them, so the number measured on new files stays round 1's 52
of 56.

## Hugging Face's own verdict

The Hub scans public files with its own scanners and gives each one level;
"flagged" is the level `unsafe`, read for the same bytes (rules in
[ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict)).
It has no answer for 519 of the 3,394 natural files and 12 of the 28
scikit-learn files.

| On the files the Hub's answer is about | Cigua | picklescan | modelscan | Hugging Face |
|---|---|---|---|---|
| **Natural stratum**, of 2,875 | 14 (0.5%, 0.3 to 0.8) | 9 | 8 | **31** (1.1%, 0.8 to 1.5) |
| Of them, files that hold a pickle, of 1,444 | 9 | 9 | 8 | 30 |
| Of them, chat templates, of 762 | 3 | not read | not read | 0 |
| scikit-learn files (not a rate), of 16 | 1 | 0 | 0 | 1 |

In the natural stratum both flag 3 files, Cigua alone 11 and the Hub alone 28
(exact McNemar test, p = 0.009). **Two of the Hub's 31 are attacks**: the
pickle that Cigua also flags and the TensorFlow graph that it misses. The
other 29 are false alarms: 21 `training_args.bin`, 19 of which name a class of
the author's own script, 5 YOLO models, 2 saved pandas tables and a saved list
of Keras callbacks. The levels `caution` (245 files, copies included) and
`suspicious` (7) are not counted.

## Hand reading

"Read" means: every name each pickle imports, from its opcodes with
`pickletools` (nothing was loaded); templates as text, parsed and not rendered.

| Class (ROUND-7.md) | Files | Read |
|---|---|---|
| 1. Flagged by Cigua, `cigua-r6`, picklescan or modelscan, in either stratum | 32 | 32 |
| 2. Templates that Jinja refuses | 1 | 1 |
| 3. Files the Hub calls `unsafe` (32 contents) | 34 | 34 |
| 4. Named malicious files that round 1 caught and Cigua now misses | 0 | 0 |

## How it was done

- Left out of the draw: 18,345 templates seen before, 12,577 candidates with no
  template, 10,667 over the size limit, 3,519 GGUF files with metadata over
  10 MB, 381 for other reasons.
- 3,477 safe files from 3,099 repositories, fetched and scored in 9 batches from
  14:49 to 21:24, then the known malicious repositories one at a time.
- The run stopped three times because less than 5 GB of disk was free, and went
  on with `--resume` each time. No file was scored twice.
- Nothing was changed in the scanner between the freeze and this report.
- Nothing was loaded. Python on fetched data ran with `-I` from another
  directory.

## Limits

- Safe is an assumption: only the files under "Hand reading" were read.
- One attack among the files drawn as safe was found only because the Hub
  flags it. An attack that no scanner flags would be counted as a safe file.
- 0.41% is a point estimate; the true rate may be from 0.25% to 0.69%.
- Natural files are up to 10 MB; most of the larger ones of these models are
  weights.
- 4 TorchScript archives here call `restore_type_tag`, too few to say anything
  new of B685.
- The person who runs the test also wrote the scanner.

## Data

In [2026-12-29-fresh-model-files-round-7](2026-12-29-fresh-model-files-round-7/):
`safe-natural.tsv` and `safe-sklearn.tsv` (source, revision, path, SHA-256 and
every tool's answer), `safe-hf.tsv` (the same with the Hub's level), `known.tsv`
(the malicious repositories), `sklearn-read.tsv` (every candidate of B689),
`ranks.tsv` (of the models used), `skipped-counts.tsv` (what was left out, by
reason) and `skipped.tsv` (one by one but for the three largest reasons), and the
tables as printed: `tables.txt`,
`held.txt`, `known.txt`, `refused.txt`. The files themselves are not kept. The
commands are in [ROUND-7.md](../../hack/eval/model-files/ROUND-7.md#commands).
