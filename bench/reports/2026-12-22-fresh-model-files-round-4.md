# Model-file scanning, fourth round: the fixes, on files of the kinds that failed (2026-12-22)

The [third round](2026-12-21-fresh-model-files-round-3.md) found that Cigua
flags 13 of 1,050 new safe files (1.2%) for four causes: TorchScript archives
whose `code/` members were read as pickles, three names missing from the safe
list, chat templates that look up a table by a computed key, and one Go
template. B681 and B682 fixed them from those files, so those files could not
show whether the fixes hold. This round measures that once, on files nobody
had looked at, with a quota for each kind so that the failed kinds are large
enough to show a fix. The scanner was frozen first (commit `70663dbe`, scanner
SHA-256 `18718ff4…`, written down in commit `c71aa7a9` at 13:16:46, before any
file was fetched); the rules are in
[ROUND-4.md](../../hack/eval/model-files/ROUND-4.md). The round holds safe
files only, so it says nothing about what Cigua catches. As it turned out it
held six attacks, which are counted apart below.

## Result

**The headline and what it is not.** Safe files flagged, of all 927 files of
the round (each content once):

| | Cigua (frozen) | `cigua-r3` (the scanner of round 3) | picklescan | modelscan |
|---|---|---|---|---|
| **HEADLINE: all files, of 927** | **37** (4.0%, 2.9 to 5.5) | 54 (5.8%, 4.5 to 7.5) | 1 (0.1%, 0.0 to 0.6) | 3 (0.3%, 0.1 to 0.9) |
| without the 6 attacks, of 921 (the second number) | 31 (3.4%, 2.4 to 4.7) | | | |

In brackets: the 95% interval (Wilson). **This is not the false alarm rate of
Cigua and is not comparable with the 1.2% of rounds 2 and 3.** The set is
stratified: the quotas draw TorchScript archives, joblib files, Keras files
and templates that look up a table beyond their share (20 TorchScript archives
and 94 joblib files here; round 3 held 3 TorchScript archives in 1,050), because only a file of the kind that failed can show that its failure
is fixed. The Fisher test against round 3 (13 of 1,050 against 37 of 927,
p = 0.0001) mixes the fixes with this change of mix and says nothing about the
fixes. The target in the backlog, at most 1 in 100, is not tested by this
number. What the round does show is each kind, below.

**Each kind, with its interval.**

| Kind | Files | Cigua | `cigua-r3` | Why Cigua flags them |
|---|---|---|---|---|
| `torchscript` | 20 (quota 40) | **16** (80.0%, 58.4 to 91.9) | 20 | 16: `restore_type_tag` with a type string (new cause); 0: the `code/` source |
| `joblib` | 94 (quota 100) | 9 (9.6%, 5.1 to 17.2) | 14 | 4 attacks, 5 scikit-learn names not on the safe list |
| `keras` | 93 (quota 100) | 6 (6.5%, 3.0 to 13.4) | 7 | 2 attacks, 3 `Tokenizer` names not on the safe list, 1 Lambda layer |
| `lookup` | 35 (quota 80) | 3 (8.6%, 3.0 to 22.4) | 10 | 2 still look up a table by a computed key, 1 `{% generation %}` |
| `template` | 150 | 1 (0.7%, 0.1 to 3.7) | 1 | a JSON-schema walk (the same shape as a `lookup` file) |
| `gguf` | 150 | 2 (1.3%, 0.4 to 4.7) | 2 | a JSON-schema walk, a Go template |
| `pickle` | 335 (quota 350) | 0 (0.0%, 0.0 to 1.1) | 0 | |
| `format` | 50 | 0 (0.0%, 0.0 to 7.1) | 0 | |

Without the attacks: joblib 5 of 90 (5.6%, 2.4 to 12.4), Keras 4 of 91 (4.4%,
1.7 to 10.8). Two kinds came short: the `torchscript` tag list and the ranges
for templates that look up a table ran out, as the rules say they may (20 of
40, 35 of 80). The 28 files left out were repeats of a file of this round (none
was a file of an earlier round). Of the 100 joblib files, 87 came only from
the tag lists, and all 20 TorchScript archives came only from the
`torchscript` tag list; the models of those lists are chosen by their
authors' tags.

**Do the three fixes hold?**

| Cause named before any file was seen | Result |
|---|---|
| (a) the `code/` source of a TorchScript archive read as a pickle (the finding is an import of `lass.X(...)`) | **Gone.** 0 of 20 archives flagged for it; `cigua-r3` flags 20 of 20 for it. The upper limit of the Wilson interval for 0 of 20 is 16.1%, which is all 20 files can show. The skipped-member check (below) found nothing wrong. **But 16 of the 20 are flagged for another cause**, so the kind fails the gate anyway. |
| (b) `_BinMapper`, `CategoricalAccuracy`, `Mean` missing from the safe list | **Gone.** No file is flagged for them. `cigua-r3` flags 6 files for them (5 joblib files with `_BinMapper`, one Keras file with the two metrics), which the frozen scanner passes. **But** 8 other files carry other scikit-learn and Keras names that are not on the list. |
| (c) a template that looks up a table by a computed key (the finding says it builds an attribute name from its own text) | **Not gone.** 4 files (2 of the 35 `lookup` files and 2 of the other 300) still fail for it: 3 walk a JSON-schema `$ref` through the tool's own schema, which B682 documents as failing closed, and 1 looks up a table whose values are built from `{% set %}` blocks. B682 did clear 7 of the 10 `lookup` files that `cigua-r3` flags. |

**The same files, the scanner of round 3 beside the frozen one** (exact
McNemar test; the first number is the files only `cigua-r3` flags, the second
those only the frozen scanner flags):

| | only `cigua-r3` | only frozen | p |
|---|---|---|---|
| All files, of 927 | 17 | **0** | 0.00002 |
| `torchscript` | 4 | 0 | 0.125 |
| `lookup` | 7 | 0 | 0.016 |
| `joblib` | 5 | 0 | 0.063 |
| `keras` | 1 | 0 | 1.0 |
| `template`, `gguf`, `pickle`, `format` | 0 | 0 | 1.0 |

The fixes cleared 17 answers and **made no new false alarm** (0 files flagged
only by the frozen scanner). They cleared the causes they were written for. Of
the 16 TorchScript archives still flagged, the scanner of round 3 flags the
same 16 for the same reason, so that cause is not a fault of the fixes.

## What Cigua flagged, and why

All 37 files were read by hand (619 files are flagged by some scanner here,
see below). **6 hold an attack.**

| Files | Why Cigua flags them |
|---|---|
| **6 attacks**, all proofs of concept in security repositories, reached through the `joblib` and `keras` tags: `vellaveto/joblib-scanner-bypass-poc` `payload1_zlib_rce.joblib` and `payload2_lzma_rce.joblib` (zlib- and lzma-compressed, `builtins.eval("__import__('os').popen('id').read()")`); `Asael2899/multi-format-vulnerability-poc` `poc_output/malicious.joblib` (`nt.system(...)`); `Zeiyre/exploits` `modelscan/chained_rce.joblib` (`importlib.import_module('builtins')`, `marshal.loads` of a code object, `types.FunctionType`); `optimus-fulcria/modelscan-keras-bypass-poc` `nested_lambda_bypass.keras` (a Lambda layer in a nested model whose code calls `__import__('os').system`); `aldo02/poc-keras-v3-rce` `model_jahat_modern.keras` (a Lambda layer that calls `os.system('calc.exe')`) | The attack itself. Cigua flags 6 of 6. They are in the headline: the first number is the one to quote, and the second (31 of 921) leaves them out. |
| **16 TorchScript archives**: `Khauneesh/pytorch-tabular-torchscript`, `tiny-cnn-torchscript` and `pytorch-text-torchscript`, `tailot/universal-upscale-distilled`, `amandaodoo/casas-pytorch-exportar-torchscript`, `panchsan123/calories-burned-predictor`, `max-miller/circadia-sleep-student`, four of `cpraschl/bambi-*`, `BlackCatRoboticsAI/g1-amp-motion`, two of `Artefacts/who-is-it-knocker`, `anishsan/tiny-nextword-autocomplete`, `perceptrons-lab/Pneumonia-Xray-ensemble` | Each `data.pkl` or `constants.pkl` calls `torch.jit._pickle.restore_type_tag` with a type string (`List[Any]`, `List[str]`): the scanner reports "pickle calls ... with text, which no genuine pickle does". It is how `torch.jit.save` writes a typed list. Read with `pickletools`: the pickles import only `__torch__` classes, `torch.jit._pickle.build_intlist` and `restore_type_tag`, `torch._utils._rebuild_tensor_v2`, storages and `collections.OrderedDict`; the `code/` members call only tensor operations (`ops.prim.NumToTensor`, `ops.quantized.linear_dynamic`, `ops.misc.FrozenBatchNorm2d`, `ops.prim.RaiseException`). No attack. The 4 archives that Cigua passes hold no `restore_type_tag` |
| 5 joblib files with a scikit-learn name not on the safe list: `NullRabbit/nr-network-known-class-detector` (`sklearn.calibration._CalibratedClassifier`), `peyterho/macro-sentiment-finbert` and `yaman1989/golden-15m-meta-labeling` (`_loss.__pyx_unpickle_CyHalfMultinomialLoss`), `MHkhan50/heart-disease-uci-logreg` and `kainat77/talentra-fake-job-detector` (`sklearn.compose._column_transformer._RemainderColsList`) | The only high finding in each. Every other import, read past the arrays (and past the zlib stream of the last one), is a scikit-learn class, a NumPy or joblib name. No attack |
| 3 Keras tokenizer pickles: `Sag1012/machine-translation` `BiLSTM/english_tokenizer.pkl` and `vietnamese_tokenizer.pkl`, `0xnu/AGTD-v0.1` `tokenizer.pkl` | `keras.src.legacy.preprocessing.text.Tokenizer` is not on the safe list; the pickles hold an `int`, an `OrderedDict` and that class. No attack |
| 1 Keras file, `TEiXDD/VSL_translator_models` `v3_bilstm/best.keras` | Two Lambda layers, which run code when the model is loaded and which Cigua reports critical by design. Their code objects hold `tf.concat` and `reduce_sum` and the author's training-script path. Not an attack; modelscan flags it too |
| 3 chat templates, `Xylolabs/GigaChat4-37B-A4B-MLX-4bit` and `ai-sage/GigaChat3.5-432B-A28B` `chat_template.jinja`, and the GGUF file of `krestnikov/GigaChat-4-37b-grand-candy-stole` | The macro that resolves a tool's JSON-schema `$ref`: `ns_p.n[seg]`, where `ns_p.n` starts as the tool's own schema and `seg` is cut from the `$ref` string. The key and the table both come from the conversation, so the reader fails closed (round 3's `REFS.defs[_k]` shape; B682 reads only a table that the template defines). No escape name in the text |
| 1 chat template, `MC7ever/NVIDIA-Nemotron-Labs-Dory1.0-4B-BF16` | `instruction_map[resolved]`, a table of 249 KB of persona text (strings built from `{% set %}` blocks, not plain strings) looked up by `reasoning_effort`. No escape name |
| 1 chat template, `d0rj/Kroha-base` | `{% generation %}`, a block that is not Jinja without its extension (the reader cannot tell it from a block Jinja rejects). No escape name |
| 1 GGUF file, `EnlistedGhost/Devstral-Small-2507-Vision-GGUF` | The template is a Go template (`{{- range $index, $_ := .Messages }}`), the case of round 3's `{{ .Prompt }}`; B682 reports it high by decision. (The word `cycler` that appears in the file is a vocabulary entry, `Recycler`, not template text.) |

The 4 files for cause (c) are 2 of the 35 `lookup` files (`GigaChat4` and
`Dory1.0`) and 2 outside the kind, the `template` and the GGUF file, that walk
the schema. The classifier of kinds does not see the walk as a table lookup,
because the table is not a dict that the template defines (the rule of
ROUND-4.md: "a dict ... and later takes `T[`"); the report counts them for
cause (c) all the same, because the finding is the one the cause names.

Cigua could not fully read 2 of the 927 files and reported them Medium
("could not be fully parsed"), as in earlier rounds: `pytorch_model.bin` of
`akreal/tiny-random-gpt2` and `akreal/tiny-random-xlnet`, in the old PyTorch
format. The gate passed.

## Skipped members of TorchScript archives

`round4.py skipped` on all 20 archives of the round, flagged or not: 354
members under `code/` that the frozen scanner does not walk as pickles; **all
354 are UTF-8 text that Python parses and none is a pickle** (`genops` finds
no STOP in any); **no member has two names**. Nothing for the report to give
first. (`skipped-members.jsonl`.) The check says nothing about archives that
the rule's classifier does not call TorchScript.

## picklescan, modelscan, fickling, ModelAudit

picklescan 1.0.5 and modelscan 0.8.8 were run as in the first round.
fickling 0.1.13 and ModelAudit 0.3.3 were added after the freeze and before
any file was scored, at the maintainer's request (the note in ROUND-4.md);
their commands and what flagged means are there, and the packages with their
hashes in `tools-round4.txt`. fickling's command line reads **one raw pickle
stream**, so on a zip or a text file it answers "No pickle files detected",
exit 2, which is an error, not a verdict. A tool's answer on a kind it does
not read is no measure of it.

Safe files flagged, of each kind (the number of files on which the tool
answered "error" in brackets, for fickling and ModelAudit):

| Kind (files) | Cigua | picklescan | modelscan | fickling | ModelAudit |
|---|---|---|---|---|---|
| `torchscript` (20) | 16 | 0 | 0 | 0 (20 errors) | **20** |
| `joblib` (94) | 9 | 1 | 1 | **81** (12) | **68** (24) |
| `keras` (93) | 6 | 0 | 2 | 19 (74) | 18 (2) |
| `pickle` (335) | 0 | 0 | 0 | 35 (298) | **262** (1) |
| `format` (50) | 0 | 0 | 0 | 0 (50) | 32 (1) |
| `lookup` (35) | 3 | not read | not read | 0 (35) | 3 (8) |
| `template` (150) | 1 | not read | not read | 0 (150) | 0 (3) |
| `gguf` (150) | 2 | not read | not read | **150** | **149** |
| **All (927)** | **37** (4.0%) | 1 (0.1%) | 3 (0.3%) | **285** (30.7%, 27.9 to 33.8) | **552** (59.5%, 56.4 to 62.7) |

- **picklescan flags 1 and modelscan 3**, and Cigua flags all of them. picklescan:
  `Asael2899/multi-format-vulnerability-poc` `malicious.joblib` (an attack).
  modelscan: the same, `aldo02/poc-keras-v3-rce` (an attack) and the
  Lambda-layer file `TEiXDD/VSL_translator_models` (not an attack). Of the 6
  attacks: **Cigua 6, ModelAudit 6, fickling 3** (`payload2_lzma_rce.joblib`,
  `malicious.joblib`, `chained_rce.joblib`), **modelscan 2, picklescan 1**.
  The two zlib/lzma-compressed joblib files and the nested-Lambda file are
  errors for picklescan and modelscan. Six files found by chance in PoC
  repositories are not a detection test.
- **fickling's 285 flags are not an alarm rate.** 150 are the GGUF files,
  whose header it reads as a pickle (it flags every one). Of the other 135
  (re-read with `--check-safety -p`, which only analyses), 87 are "invalid
  opcode(s)... corrupted or attempting to bypass": the raw array bytes inside
  a joblib or Keras pickle, or a pickle in an unusual shape; 30 are "imports a
  Python module that is not a part of the standard library" (`transformers`,
  `torch`, `sklearn`, `keras`), which it says of any such import; 8 are
  malformed `STACK_GLOBAL` after a joblib array; 7 a duplicate `PROTO`
  (joblib's own layout); 3 are a call (`system` and `import_module` of two of
  the attacks, and a `.update(...)` of an old-format pickle). It also exits 1 with a Python traceback on `NotImplementedError:
  TODO: Add support for Pickle opcode PERSID` (20 files, old-format PyTorch
  pickles), which is a crash and not a verdict (below).
- **ModelAudit flags 552 files, 59.5%.** Its default scan fails on any
  warning. 204 pickle files are flagged for "non-allowlisted global used by a
  pickle invocation" (`transformers.training_args.TrainingArguments`,
  `accelerate...`, sklearn and ultralytics classes), 85 for a safe-looking
  `torch` name "without inert import initialization proof", and 148 of the 150
  GGUF files for "Tensor ... data extends outside file bounds", **which is a
  result of this test's cut** (a GGUF file is kept as its metadata and 1 MB, as in
  round 2) and says nothing of the files. Of its critical findings, 14 files are
  `__main__` classes (`Args`, `TrainingArguments`), 16 are "nested pickle
  analysis did not complete", 3 are a `compile_config.loss` that names
  `builtins.function` (a custom loss function's name; read in the config), 3 are
  the words `trojan`, `zombie` and `malware` in a tokenizer's or a TF-IDF
  vocabulary (read in the pickle), 3 are `runpy.run_module` in the file paths of
  a TorchScript `debug_pkl` stack trace. 32 of the 50 other-format files are
  flagged, mostly ONNX files for an external-data reference to a file that is not
  in the download. 6 hold the attacks above.
- **How these two were read.** Every pickle that any scanner flagged (443
  files of the kinds `pickle`, `joblib`, `keras`, `torchscript`) was read for
  its imports with `pickletools.genops` (and, past raw array bytes, by pattern
  over the decompressed stream); the imports are matched against a list of
  dangerous names (`eval`, `exec`, `os`, `nt`, `posix`, `subprocess`,
  `importlib`, `marshal`, `types.FunctionType`, `getattr` and others). **Only
  the 4 joblib attacks above matched.** The Keras files and the
  critical findings of ModelAudit were read by hand; the other 500 or so of
  their flags are the classes above, read by class and by the sample of
  each, not file by file. This is less than a reading of each file, and the
  report says so.

## Hugging Face's own verdict

The Hub scans public files with ClamAV, its own pickle import scan, Protect AI
Guardian and JFrog, and lists the files with an issue, each with one level
(rules in [ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict),
applied unchanged). It is read for the current revision, so it is compared
only where the file there holds the bytes that were scored. "Flagged" is the
level `unsafe`.

| On the 696 files the Hub's answer is about | Cigua | `cigua-r3` | picklescan | modelscan | fickling | ModelAudit | Hugging Face |
|---|---|---|---|---|---|---|---|
| Round 4: safe files flagged | 20 (2.9%, 1.9 to 4.4) | 30 | 1 | 3 | 170 | 396 | **19** (2.7%, 1.8 to 4.2) |
| Of them, files that hold a pickle, of 301 | 10 | 14 | 1 | 1 | | | 13 |
| Of them, templates, of 224 | 5 | 11 | not read | not read | | | 0 |

- **The Hub flags 19, Cigua 20, and they agree on 5 files**: the 5 attacks
  of the round that the Hub has an answer for (`payload1_zlib_rce.joblib`,
  `payload2_lzma_rce.joblib`, `malicious.joblib`, `nested_lambda_bypass.keras`,
  `model_jahat_modern.keras`). The sixth attack, `chained_rce.joblib`, is
  marked `caution` by the Hub, which is not counted. Cigua alone flags 15,
  the Hub alone 14 (exact McNemar test, p = 1.0). The Hub flags no chat
  template.
- **Its other 14 are not attacks**, as in round 3: 8 `training_args.bin`
  (`Kryptone/RinAI`, `microsoft/GUI-Actor-2B-Qwen2-VL`, four `DialoGPT-small`
  models and others) that import `__main__.Args` or `__main__.TrainingArguments`
  with torch, transformers and accelerate classes and nothing else; the
  Keras `callbacks.bin` of `absa/classifier-lapt-0.2.1` (a `__main__` class,
  TensorFlow and NumPy names); 3 `data_collator.joblib` that import
  `__main__.FlaxDataCollatorForLanguageModeling` (the `bertin-project` and
  `flax-community` models); and the two `nateraw/custom-sklearn-pipe-objects`
  joblib files (`__main__.CustomClassifier`, `CustomTransformer`). They were
  read with `genops`. ModelAudit flags every one of them too, so all were
  still on disk and none had to be fetched again; the imports of each
  matched none of the dangerous names.
- **The Hub went from 5 of 810 (round 3) to 19 of 696**, which says the mix
  changed (the 5 attacks, and more `training_args.bin` and joblib files), not
  that the Hub got stricter (Fisher's exact test p = 0.0014, on sets that are
  not comparable).
- **Its other levels:** `caution` on 139 of the 696, `suspicious` on 5 (not
  counted as flagged). It has no answer for 233 of the 955 rows, which lie
  in repositories for which it lists no scan; no file had changed on the Hub
  since it was scored, and no repository had gone.


## What the run found besides

- **A fault in `score.py`, found after the first batch was scored.** It read
  exit 1 of fickling as "flagged", and fickling also exits 1 when it crashes
  (`NotImplementedError` on the opcode PERSID of an old-format PyTorch
  pickle). 20 answers were such crashes. The rule is now: exit 1 with a Python
  traceback is an error (for fickling and ModelAudit); `reanswer.py` made the
  two columns again from the output that `score.py` keeps, for every batch, so
  that no file was run twice (commit `e955e01c`). With the first reading the
  headline for fickling would have been 305 flagged, not 285. The tables above
  use the corrected answers; `safe-as-scored.tsv` holds the answers as
  `score.py` first wrote them. No other tool's answer was read again.
- **A first run was stopped and begun again.** It began at 13:29:59 with the
  first file fetched at 13:35:16, and was stopped at 14:00:17, at the
  maintainer's request, to add fickling and ModelAudit, with 586 files
  fetched and none scored. The rule of ROUND-3.md for a run that stops before
  any file is scored applies: the second run took a new folder and a new
  listing (ranks move, so the candidate list is not the first run's), and none
  of the first run's files was used or deleted by the second. The files of
  the first run were removed.
- **Files kept for reading.** Adding two scanners that flag most files, and
  keeping every file that any scanner flags, kept 640 of the 955 files on disk
  (1.5 GB at most, against the protocol's "about 1.5 GB at one time"), so the
  run scored 109 batches, many of a single GGUF file, instead of the three
  of round 3. Free space never fell under 26 GB.
- **A slow file.** ModelAudit took more than 10 minutes on one joblib file
  (`lgbm_weather.joblib`, 756 KB; the 30-minute limit of `score.py` was not
  reached) and held its batch back; it flagged the file ("nested pickle probe
  candidate limit exceeded").

## How it was done

- Rules: [ROUND-4.md](../../hack/eval/model-files/ROUND-4.md), committed with the
  freeze (`c71aa7a9`, 13:16:46) before any file was fetched. The first file of
  the second run was fetched at about **14:12:45**, 56 minutes after the
  freeze commit (the first run's, at 13:35:16, 18 minutes after it). Commits:
  protocol `85f0f417` (10:52:19, rules and script before the fix),
  freeze `c71aa7a9` (13:16:46), the two comparison scanners `4b5e6bc3`
  (14:07:04, before any file was scored), the crash fix `e955e01c` (15:25:15,
  after the first batch was scored) and the data commit (this report and its
  folder). Nothing in `plugins/` changed after the freeze.
- 955 files were fetched in 109 batches by the rule of ROUND-4.md: 350
  pickles, 150 templates and 35 that look up a table, 150 GGUF files, 100
  joblib, 100 Keras files, 50 other formats and 20 TorchScript archives.
  28 were left out because they held the bytes of another file of this round,
  which leaves 927, from 853 repositories. 35,445 candidates were stopped by
  curl with exit 56 (files over the 10 MB limit), 5,815 templates had been
  seen, 4,557 tokenizer files held no template and 1,009 GGUF files had
  metadata longer than 10 MB.
- Cigua was built with `make build` at `c71aa7a9` (`cigua` SHA-256
  `20cad659…`, the scanner beside it `18718ff4…`); `cigua-r3` at `0906060c`
  in a separate worktree (`cigua` `33e326a3…`, scanner `ceacd39d…`, checked
  against the frozen value of round 3); the worktree was removed.
  picklescan 1.0.5 and modelscan 0.8.8 ran in a uv virtual environment with
  exactly the packages of the first round's `tools.txt` (checked), fickling
  0.1.13 and ModelAudit 0.3.3 in another (`tools-round4.txt`, with
  tensorflow 2.20.0 and the extras `h5`, `onnx`, `tflite`, `joblib`; torch
  and xgboost left out so that ModelAudit has no scanner that loads a
  model). Both ran under `sandbox-exec` with the network denied;
  ModelAudit's telemetry (it reports usage to PostHog) was off. Cigua's
  scanner ran under Python 3.13.1, the others under 3.12.13.
- Nothing was loaded: pickles were read with `pickletools.genops`,
  templates and TorchScript members as text, Python on fetched data ran with
  `-I` from the scripts' own directory, and each download had its own
  folder.

## Limits

- Safe is an assumption, and the round showed it: 6 of the 927 files are
  attacks (proofs of concept in security repositories, reached by the
  `joblib` and `keras` tags). The other 921 were not all read; only the ones
  that some scanner flagged were.
- The headline is stratified and is not a rate of the Hub. The models of the
  tag lists were chosen by their authors' tags, and the TorchScript archives
  are all from the `torchscript` tag. Two kinds are short of their quota.
- fickling and ModelAudit were added after the freeze, for comparison only;
  the frozen scanner, the files and the counting rules did not change. A
  tool's answer on a kind it does not read is no measure of it (picklescan,
  modelscan and fickling on templates; fickling on every zip). ModelAudit's
  flags on GGUF come from this test's cut of the file.
- The reading of the 500 or so files that only fickling or ModelAudit flag is
  by class (above), not file by file.
- A template is scanned without the tokenizer file beside it, files over 10
  MB are not in the set (GGUF files apart), and a file that no scanner
  flagged was deleted after its batch (its revision and SHA-256 are kept).
- The person who ran the test also wrote the scanner.
- These files are known now: their repositories are in
  `seen-repositories.txt` and their chat templates in `seen-templates.sha256`.

## What follows

The numbers above stay as they are. Not fixed in this change:

- `torch.jit._pickle.restore_type_tag` with a type string is how
  `torch.jit.save` writes a typed list; the rule that flags any call of a
  safe name with text flags 16 of 20 TorchScript archives. Whether the type
  string may be accepted needs a look at what `torch.jit.load` does with it.
- The safe list keeps missing names: round 3 three, round 4 eight
  (`_CalibratedClassifier`, `_loss.__pyx_unpickle_CyHalfMultinomialLoss`,
  `_RemainderColsList`, Keras's `Tokenizer`), each in a file whose other
  imports are all known. A list by name will go on being one name short.
- The three remaining template shapes: a `$ref` walk through the tool's
  schema, a table of non-literal strings, and `{% generation %}`.

## Data

In [2026-12-22-fresh-model-files-round-4](2026-12-22-fresh-model-files-round-4/):
`safe.tsv` (source, revision, path, SHA-256 and every tool's answer, with the
columns `cigua-r3`, `fickling` and `modelaudit`; the fickling and ModelAudit
answers are those of `reanswer.py`), `safe-as-scored.tsv` (the same as
`score.py` first wrote them), `skipped.tsv` (every candidate left out, with
the reason), `flagged.tsv` (every file that a scanner flags, by content, with
the cause of Cigua's flag read by hand and the class of the other tools'),
`tables.txt`, `tables-hf.txt` and `tables-same.txt` (the output of `round4.py tables` on each table), `skipped-members.jsonl` (the check above), `fickling-reasons.json` (what
fickling says on each flagged file, from `--check-safety -p`) and, for the
Hub, `safe-hf.tsv` and `safe-same.tsv`. The files are not in the repository;
the revision and SHA-256 of each are. The full output of every run
(148 MB) is not kept.

```sh
cd hack/eval/model-files
R1=../../../bench/reports/2026-12-20-fresh-model-files
R2=../../../bench/reports/2026-12-20-fresh-model-files-round-2
R3=../../../bench/reports/2026-12-21-fresh-model-files-round-3
R4=../../../bench/reports/2026-12-22-fresh-model-files-round-4
python3 -I round4.py tables $R4/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv --against $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv
```
