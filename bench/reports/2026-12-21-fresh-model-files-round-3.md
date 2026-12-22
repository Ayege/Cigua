# Model-file scanning, third round: false alarms on new safe files after the fixes (2026-12-21)

The [second round](2026-12-20-fresh-model-files-round-2.md) found that Cigua
flags 12 of 1,042 new safe files (1.2%), where picklescan and modelscan flag
3. Three changes to the scanner were then written from those files: names
that are safe (PyTorch's quantization schemes and new dtypes, SciPy's
`OptimizeResult`), enum members written with `getattr`, and the code after
the first NumPy array of a joblib file (B666). Those files could not show
whether the changes hold. This round measures them once, on 1,050 safe files
of models not used before, with the scanner frozen at `0906060c` (rules in
[ROUND-3.md](../../hack/eval/model-files/ROUND-3.md), committed before any
file was fetched). It holds no malicious files, so it says nothing about what
Cigua catches. That number stays the one of the first round.

## Result

| Safe files flagged | Cigua | picklescan | modelscan |
|---|---|---|---|
| **All files, of 1,050** | **13** (1.2%, 0.7 to 2.1) | 2 (0.2%, 0.1 to 0.7) | 2 (0.2%, 0.1 to 0.7) |
| Files that hold a pickle, of 442 | 6 (1.4%, 0.6 to 2.9) | 2 (0.5%, 0.1 to 1.6) | 2 (0.5%, 0.1 to 1.6) |
| Files that hold a chat template, of 350 | 7 (2.0%, 1.0 to 4.1) | not read | not read |
| of them GGUF files, of 150 | 2 (1.3%, 0.4 to 4.7) | not read | not read |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, of 91 | 0 | 0 | 0 |

In brackets: the 95% interval (Wilson). picklescan and modelscan flag the
same 2 files, and Cigua does not flag them. Cigua flags 13 that neither of
them flags (exact McNemar test, p = 0.007).

**The false alarms did not go down.**

| Cigua, safe files flagged | Round 2 | Round 3 | Fisher's exact test |
|---|---|---|---|
| All files | 12 of 1,042 (1.2%) | 13 of 1,050 (1.2%) | p = 1.0 |
| Files that hold a pickle | 9 of 419 (2.1%) | 6 of 442 (1.4%) | p = 0.44 |
| Files that hold a chat template | 2 of 350 (0.6%) | 7 of 350 (2.0%) | p = 0.18 |

The rule fixed in advance calls a share lower only when p < 0.05. None of the
three differences passes, the overall one least of all. The target in the
backlog, at most 1 in 100, is not met.

The scanner of round 2 (`697b41bf`) was run on the same files as a further
column. It also flags 13 of the 1,050, and 11 of them are the same files:

- **The enum fix cleared 2:** two `training_args.bin` files that store an
  enum member as `getattr(IntervalStrategy, 'STEPS')`. These are the 2 that
  picklescan and modelscan flag.
- **The joblib fix (B666) added 2:** two joblib files of a scikit-learn
  ensemble. The old scanner stopped at the first NumPy array (an error, below
  the gate). The new one reads past it and finds a scikit-learn class that is
  not on its list of safe names. This is the fix working as meant: it now
  reads code that the old scanner never saw.
- **The safe-name fix** removed `torch.per_tensor_affine` from one
  quantized file, but that file still fails for another reason (below).

So on new files the three fixes changed four answers and left the count
where it was (exact McNemar test, 2 against 2, p = 1.0). They fixed the false
alarms they were written for. The other 11 come from a cause round 2 did not
hold (TorchScript code, 3 files), from template lookups of the kind round 2
had twice (7), and from one more missing name (1).

All 13 files that Cigua flags were read by hand, and so were the 2 that the
others flag. **None holds an attack.**

## What Cigua flagged, and why

| Files | Why Cigua flags them | Flagged by the others |
|---|---|---|
| 3 TorchScript archives: `kaczmarj/breast-lymph-nodes-metastasis.camelyon16` `torchscript_model.pt`, `sergiopaniego/OptimizedPilotNet` `pytorch/24_05_dynamic_quan.pth` and `pytorch/24_05_global_prune.pth` | The archive's `code/` members are TorchScript source. Each begins `class X(Module):`, and its first byte, `c`, is the pickle opcode GLOBAL. The scanner walks the text as a pickle and reports an import named `lass.AttentionMILModel(Module):   __parameters__ = []`, which is not on the safe list. The pickles themselves (`data.pkl`, `constants.pkl`) import only `__torch__` module classes, `collections.OrderedDict`, `torch._utils._rebuild_tensor_v2` and storages. The code calls neural-network operations only (`torch.linear`, `torch._convolution`, `ops.quantized.linear_dynamic`, `ops.prim.RaiseException` for an assertion) | no |
| 3 chat templates with the same macro for tool schemas: `Flakily6416/K2-Horizon-7B-Uno-heretic` and `inception42/Jais-3-32B` `chat_template.jinja`, and the GGUF file of `luluw/K2-Horizon-7B-en-80k-trim-GGUF` | A macro resolves a JSON-schema `$ref` of a tool: `REFS.defs[_k]`, where `_k` is cut out of the tool's `$ref` string. The reader cannot compute a key taken from the conversation, and in Jinja a key lookup can reach an attribute, so it fails closed | not read |
| 1 chat template, `turaco-research/Turaco-gem-mt-en-wes` | `languages[source_lang_code]`, a language code taken from the message: the construct of round 2's two GGUF alarms, in a template not seen before | not read |
| 1 chat template, `DavidAU/Inkling-2-Mini-26B-Heretic-Uncensored-Turbo-Brilliance-v2.0-50X` | `effort_map[key]`, where `key` is `reasoning_effort` passed in by the caller | not read |
| 1 GGUF file, `unsloth/Hunyuan-A13B-Instruct-GGUF` | `weekday_map[strftime_now('%A')]`, the day of the week as a key | not read |
| 1 `tokenizer_config.json`, `modularai/replit-code-1.5` | The template is `{{ .Prompt }}`, a Go template (as Ollama writes them) and not valid Jinja; the reader cannot parse the expression | not read |
| 2 joblib files, `Majid1511360/truth-guardian-models` `model.joblib` | `sklearn.ensemble._hist_gradient_boosting.binning._BinMapper` is not on the safe list. Every other import, read past the arrays, is a scikit-learn class (the pipeline, scaler, label encoder, logistic regression, the boosting classifier, its tree predictor and losses), a NumPy or joblib name, one of NumPy's random-state constructors, or one of three classes of the project's own package `truth_guardian.fusion` (reported as medium) | no (both stop at the first array: an error) |
| 1 `callbacks.bin`, `absa/classifier-rest-0.2` | `tensorflow.python.keras.metrics.CategoricalAccuracy` and `Mean` are not on the safe list. The pickle also holds a class of `__main__`, one of the project's package and two NumPy names | no |

The 2 files that only picklescan and modelscan flag are `training_args.bin`
of `AlienKevin/whisper-small-jyutping-without-tones-all` and
`ghost613/whisper-large-v3-turbo-korean`. Each holds one
`__builtin__.getattr` that reads `IntervalStrategy.STEPS` or
`IntervalStrategy.EPOCH`, and otherwise transformers, accelerate and torch
classes.

How the files were read: pickles opcode by opcode with `pickletools`, which
runs nothing, with every import of a joblib file listed past its arrays;
TorchScript members and templates as text; for each template, the block at
which the scanner's own reader stops computing, found by running that reader
on the text (it never renders a template). In the templates none of the
names that the scanner lists as escapes (`__class__`, `__globals__`,
`lipsum`, `cycler` and the others) appears. The other hits on `attr` are
`rejectattr` and a macro named `render_xml_attr`.

Of the 13, the template alarms (7) are the scanner failing closed on what it
cannot compute, by design. The three missing names (`_BinMapper` and the two
Keras metrics, 3 files) are gaps in the safe list. The TorchScript alarms (3
files) are a fault: text that is not a pickle is walked as one.

## Hugging Face's own verdict

The Hub scans public files with ClamAV, its own pickle import scan, Protect AI
Guardian and JFrog, and lists the files with an issue, each with one level
(rules in [ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict),
applied unchanged). It is read for the current revision, so it is compared
only where the file there holds the bytes that were scored. "Flagged" is the
level `unsafe`.

| On the files the Hub's answer is about | Cigua | picklescan | modelscan | Hugging Face |
|---|---|---|---|---|
| Round 3: safe files flagged, of 810 | 11 (1.4%) | 1 (0.1%) | 1 (0.1%) | 5 (0.6%) |
| Round 3: safe pickles flagged, of 376 | 6 (1.6%) | 1 | 1 | 5 (1.3%), and 161 marked `caution` |
| Round 2: safe files flagged, of 799 | 11 (1.4%) | 3 (0.4%) | 3 (0.4%) | 8 (1.0%) |

- **The Hub raises about half as many alarms as Cigua on these files**, and
  more than picklescan and modelscan. Cigua and the Hub agree on one file
  (`absa/classifier-rest-0.2` `callbacks.bin`). Cigua alone flags 10 and the
  Hub alone 4 (exact McNemar test, p = 0.18). Against round 2 the Hub went
  from 8 of 799 to 5 of 810 (Fisher's exact test, p = 0.42).
- **None of its alarms holds an attack.** Its other 4 are `training_args.bin`
  files that import a class from `__main__` (`DPOConfig`,
  `TrainingArguments`), with transformers, accelerate, TRL and torch classes
  and nothing else: `Salesforce/cogalign-internvl2_5-mpo-4b`,
  `princeton-nlp/Sheared-LLaMA-1.3B-ShareGPT`,
  `q-future/VQA-Assistant-llava-qwen-enhanced` and
  `zd11024/Video3D-LLM-LLaVA-Qwen-Uniform-32`. Cigua reports such an import
  as Medium, below the gate, as in round 2. No scanner here flagged them, so
  they had been deleted. They were fetched again at the revision that was
  scored, read only because their SHA-256 matched, and read opcode by opcode.
  A fifth such file (`charent/self_cognition_Alice`) is not counted, because
  an earlier round had the same bytes.
- **Its other levels:** it marks 161 of the 376 pickles `caution`, and 3
  files `suspicious`, which is not counted as flagged: the TorchScript file of
  `kaczmarj/breast-lymph-nodes-metastasis.camelyon16`, which Cigua flags too;
  a `training_args.bin` with the enum `getattr`, which picklescan and
  modelscan flag; and a TFLite file (`yolain/selfie_multiclass_256x256`
  `hair_segmenter.tflite`) that no scanner here flags. That last file was
  not read: the protocol reads the files the Hub flags, and `suspicious` is
  not flagged.
- **It has no answer for much of what was scored.** 272 of the 1,150 files
  lie in 247 repositories for which it lists no scan. The table counts 810,
  not the 807 files with an answer among the 1,050, because it takes each
  content once among the rows with an answer: three contents were first
  taken from a repository with no scan and again from one with a scan. No
  file had changed on the Hub since it was scored, and no repository had
  gone.

## What the run found besides

Cigua could not fully read 2 of the 1,050 files, which it reported as Medium
("could not be fully parsed"), so the gate passed: `pytorch_model.bin` of
`akreal/tiny-random-t5` and `akreal/tiny-random-bert`, both in the old PyTorch
format. As round 2 found, that is right for this format: the loader reads no
pickle after the raw data. The round-2 scanner also stops at the arrays of the
two joblib files above. A third file of this kind (`sshleifer/tiny-distilbert-base-uncased-finetuned-sst-2-english`)
was left out because round 1 had the same bytes.

## How it was done, and what went differently

- 1,150 files were downloaded by the rule of ROUND-3.md: 700 pickles, 100
  files of other formats, 200 chat templates and 150 GGUF files. 100 were
  left out because they held the same bytes as a file used before or another
  file of this round: 50 as a file of round 1, 24 as one of round 2, and 26
  repeated here. That leaves 1,050, from 1,008 repositories.
- Every quota was full long before its range ran out: the pickles at
  candidate 3,125 of 7,367, the other formats at 441 of 1,499, the templates at
  1,380 of 11,469 and the GGUF files at 2,370 of 4,914.
- 2,777 candidates were stopped by curl with exit code 56: files over the
  10 MB limit whose size the server did not announce, as in round 2. 1,414
  templates had been seen before, 878 tokenizer files held no template, and
  1,104 GGUF files had metadata longer than 10 MB. The next candidates were
  taken, as the rule says.
- The files were fetched and scored in three batches of at most 800 MB
  (882, 214 and 54 files). After each, every file that no scanner flagged was
  deleted: 15 of the 1,150 were kept for the reading. The disk never had
  more than about 810 MB of this round's files on it. Free space never fell
  under the 2 GiB stop: the run read 11, 5.9 and 17 GiB free before and after
  its batches, and the lowest reading between them was 3.8 GiB, while
  another session was using the disk. The run did not stop, so nothing was
  resumed or scored twice.
- Cigua was built with `make build` at `2fa340b0`, the branch with the frozen
  scanner and this round's rules (`cigua` SHA-256 `66a15010…`, the scanner
  beside it `ceacd39d…`, the frozen file). `cigua-r2` was built the same way
  from the files of `697b41bf` (`cigua` `a9936eb7…`, scanner `a142dd99…`, the
  one round 2 froze). Cigua's scanner ran under Python 3.13.1; picklescan
  1.0.5 and modelscan 0.8.8 under Python 3.12.13, in a virtual environment
  with exactly the packages of the first round's `tools.txt`.
- Before any file was fetched, `score.py` was run on two files made for the
  purpose. Every tool said the path did not exist: `score.py` passed a
  relative path to tools that run in the root directory. `score.py` now makes
  the path absolute (commit `956afc93`). That was the only fault found in the
  scripts. Nothing in the scanner changed.
- Round 2's 150 GGUF files were no longer on this machine. As the protocol
  says, `round3.py known-gguf` fetched their first 10 MB again at the revision
  that round 2 scored. All 150 had the same bytes, so their templates count as
  seen. This was the only download before this round's files.
- picklescan and modelscan answer "error" or "not supported" on many files
  that are not pickles. That counts as not flagged, as in the earlier rounds.

## Limits

- Safe is an assumption: these are files of public models, and only the
  flagged ones were read.
- These models are less popular than those of rounds 1 and 2. Pickles,
  other formats and templates come from ranks 40,001 to 100,000 by downloads,
  and GGUF files from ranks 5,001 to 10,000 of the models that have one.
  Their files are less sure to be safe, and less like the files that Cigua's
  safe list was built from.
- The sets differ, so the comparison with round 2 mixes the fixes with the
  change of set. The column of the round-2 scanner, run on the same files,
  separates the two.
- A template is scanned without the tokenizer file beside it, which makes the
  scanner stricter.
- A file no scanner flagged was deleted after its batch. A later question
  about it needs it fetched again; its revision and SHA-256 are in the table.
- The person who ran the test also wrote the scanner.
- These files are known now: their repositories are in
  `seen-repositories.txt` and their templates in `seen-templates.sha256`.

## What follows

The numbers above stay as they are. In 6 of the 13 files, the only high
findings come from two causes, and neither is fixed in this change:

- TorchScript code members are text, not pickles, and should not be walked
  as protocol-0 pickles (3 files). The risk of TorchScript code is the
  operations it calls, which needs a check of its own.
- The safe list lacks `_BinMapper` from scikit-learn's histogram gradient
  boosting, and two Keras metric classes of TensorFlow (3 files).

The 7 template alarms are the reader failing closed on a key it cannot
compute. In 6 of them the key indexes a dict that the template builds itself:
with literal values (`languages`, `effort_map`, `weekday_map`), or from the
tool's own schema (`REFS.defs`). Whether such a lookup can be accepted without
opening a way to an attribute needs its own analysis, and this report does not
claim it can. Each fix needs a new set of files to measure it, as this round
did for the last ones.

## Data

In [2026-12-21-fresh-model-files-round-3](2026-12-21-fresh-model-files-round-3/):
`safe.tsv` (source, revision, path, SHA-256 and every tool's answer, with the
column `cigua-r2`), `skipped.tsv` (every candidate left out, with the reason),
`safe-hf.tsv` (with the Hub's columns `hf` and `hf-any`) and `safe-same.tsv`
(the rows where the Hub's answer is about the scored bytes). The files are not
in the repository; the revision and SHA-256 of each are.

```sh
cd hack/eval/model-files
R1=../../../bench/reports/2026-12-20-fresh-model-files
R2=../../../bench/reports/2026-12-20-fresh-model-files-round-2
R3=../../../bench/reports/2026-12-21-fresh-model-files-round-3
python3 -I round3.py tables $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv --against $R2/safe.tsv seen.sha256 $R1/safe.tsv
python3 -I round3.py tables $R3/safe-hf.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv --against $R2/safe-hf.tsv seen.sha256 $R1/safe.tsv
python3 -I round3.py tables $R3/safe-same.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv --against $R2/safe-same.tsv seen.sha256 $R1/safe.tsv
```
