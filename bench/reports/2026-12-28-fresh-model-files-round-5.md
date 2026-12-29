# Model-file scanning, fifth round: the false alarm rate again, and the B685, B686 and B689 fixes (2026-12-28)

The [fourth round](2026-12-22-fresh-model-files-round-4.md) found two causes
of false alarms in model files: the type tag of TorchScript archives (B685)
and library classes missing from the safe list (B686). B689 added the
functions that scikit-learn's own pickles name. All three were fixed from
files already seen. This round measures them once on files nobody had looked
at, and measures the false alarm rate again. The rules were written before
the fixes ([ROUND-5.md](../../hack/eval/model-files/ROUND-5.md)). The scanner
was frozen in commit `a6b549e9` (2026-12-28 16:33:19; scanner SHA-256
`b139beb3…`, code at `c64a6f00`) before any file was fetched.

**This pass ran the two strata of safe files only. The malicious stratum was
not fetched and not run**, so this report says nothing new about what Cigua
catches: that number stays the first round's 52 of 56 repositories.

## Result

| Question | Answer |
|---|---|
| **False alarm rate** (natural stratum): files flagged, of 1,094 | **12 (1.1%, 0.6 to 1.9)**. The aim of 1 in 100 is not met, by the point or by the upper limit |
| The same without 3 files that are test attacks, of 1,091 (the second number) | 9 (0.8%, 0.4 to 1.6): the point meets the aim, the upper limit does not |
| Against round 2 (12 of 1,042), round 3 (13 of 1,050) and both (25 of 2,092) | p = 1.0, 0.84 and 0.86 (Fisher's exact test): **no lower; any difference may be chance** |
| Did the fixes change the rate? | **No.** The scanner of round 4 flags the same 12 files. No file of this draw is flagged for the fixed causes by either scanner |
| **B685**, TorchScript type tag | **Not measured.** The round holds no TorchScript archive |
| **B686**, scikit-learn and Keras classes | **Holds.** No file is flagged for a class of the pinned releases. 17 files that the scanner of round 4 flags for such a class pass |
| **B689**, scikit-learn's own functions | **Not measured in effect.** No file is flagged for one, but no file names one either |

In brackets: the 95% interval (Wilson). Each content counts once.

## The natural stratum: the false alarm rate

Drawn as in rounds 2 and 3, with no quota for any kind and no tag list, so
its number can be put beside theirs. The models are less popular (ranks
40,068 to 103,290, median 80,492; GGUF models 15,005 to 18,376), so the files
are less sure to be safe and less like those the safe list was built from.

| | Cigua | `cigua-r4` | picklescan | modelscan | fickling | ModelAudit |
|---|---|---|---|---|---|---|
| **HEADLINE: all files, of 1,094** | **12** (1.1%, 0.6 to 1.9) | 12 | 6 (0.5%, 0.3 to 1.2) | 5 (0.5%, 0.2 to 1.1) | 225 (20.6%) | 673 (61.5%) |
| without the 3 test attacks, of 1,091 | 9 (0.8%, 0.4 to 1.6) | 9 | 3 | 3 | | |
| that hold a pickle, of 476 | 5 (1.1%, 0.4 to 2.4) | 5 | 6 | 5 | 26 | 458 |
| that hold a chat template, of 350 | 7 (2.0%, 1.0 to 4.1) | 7 | not read | not read | 150 | 159 |

Cigua against picklescan: 8 files only Cigua flags, 2 only picklescan (exact
McNemar test, p = 0.11); against modelscan 9 and 2 (p = 0.07). On pickles
the three are level. Cigua's extra alarms are chat templates, which the other
two do not read.

By kind: TorchScript none in the draw, joblib none, other pickles 5 of 643,
Keras 0 of 7, other formats 0 of 94, templates that look up a table 1 of 6,
other templates 0 of 194, GGUF 6 of 150.

**The 12 files, read by hand:**

| Files | Cause |
|---|---|
| **3 test attacks.** `alltrue-ai/christina-model-1000-small-files` `model-00001-of-00700.bin` (`posix.system('echo "malicious code"')`; `model-00002` holds the same bytes and is counted once); `scannenai-fixtures/scan-fixtures` `model.pkl` and `pytorch_model.bin` (a call of `os.getpid`, made to try scanners) | A call that runs when the file is loaded. picklescan flags all 3, modelscan the 2 fixtures |
| 3 GGUF files of `EnlistedGhost` (`Ministral-3-3B-Reasoning-2512`, `Ministral-3-8B-Reasoning-2512`, `Mag-Mell-Reasoner-12B`) | The template is Go text, not Jinja (`{{- $remMessage := false }}`), reported high by decision |
| 2 GGUF files of `mradermacher` (`OREAL-7B-i1`, `Parrot-0.5B-i1`) | The template is not valid Jinja: an apostrophe (`the user's`) ends a string in single quotes. Jinja's own parser refuses both |
| 1 GGUF file, `ggufvault/Prism-4B-Flare-1213-GGUF`, and 1 template, `LibertAIDAI/DeepSeek-V4.1-Flash-1017-EXL3-2.9bpw` | A table looked up by a computed key (`unit[ahead]`, `JSON_CONST[tok]`), the kind of B682. No escape name in the text |
| 1 pickle, `yale-cultural-heritage/yale-scanning-qc` `starter/badscan/model.pt` | An Ultralytics classifier that keeps its `torchvision.transforms` (`Compose`, `Resize`, `CenterCrop`, `ToTensor`, `Normalize`, `InterpolationMode`), classes that are not on the safe list |
| 1 pickle, `AlekseyCalvin/text_to_UMR_T5_gguf` `mappings.pickle` | `builtins.getattr` takes a class nested in the author's own class (`UDPipe2Dataset`, `_Factor`), as protocol 2 writes it. picklescan and modelscan flag it too |

picklescan and modelscan alone flag 2 `training_args.bin`
(`timinar/baby-llama-58m`, `RTannous/gpt-oss-20b-multilingual-reasoner`): a
`getattr` that makes an enum member, which Cigua reads.

## The quota stratum: whether the fixes hold

**20 of 318 files flagged (6.3%, 4.1 to 9.5) is not a false alarm rate** and
is not comparable with 1.2%: the kinds the fixes are about are drawn beyond
their share, from the Hub's tag lists. 15 of the 20 are attacks or proofs of
concept. Without them it is 5 of 303 (1.7%, 0.7 to 3.8), which is no rate
either. The models of the tag lists are chosen by their authors' tags.

| Kind | Files (aim) | Cigua | `cigua-r4` | picklescan | modelscan | fickling | ModelAudit |
|---|---|---|---|---|---|---|---|
| `torchscript` | **0** (40) | | | | | | |
| `joblib` | 93 (100) | 4 (4.3%, 1.7 to 10.5) | 6 | 1 | 1 | 77 | 55 |
| `keras` | 98 (100) | 16 (16.3%, 10.3 to 24.9) | 31 | 0 | 7 | 25 | 41 |
| `pickle` | 47 (50) | 0 | 0 | 0 | 0 | 4 | 40 |
| `format` | 20 (20) | 0 | 0 | 0 | 0 | 0 | 10 |
| `template` | 30 (30) | 0 | 0 | not read | not read | 0 | 1 |
| `gguf` | 30 (30) | 0 | 0 | not read | not read | 30 | 30 |
| **All** | **318** | **20** | 37 | 1 | 8 | 136 | 177 |

Without the attacks: joblib 3 of 92 (3.3%, 1.1 to 9.2), Keras 2 of 84 (2.4%,
0.7 to 8.3). 12 files held the bytes of another file of the stratum. All
joblib files came from the `joblib` tag; the Keras files from the `keras` tag.

The scanner of round 4 on the same files flags 17 more, and the frozen one
flags none that it does not (exact McNemar test, p = 0.00002; Keras 15 and
0, joblib 2 and 0). So the fixes made **no new false alarm**, here or in the
natural stratum.

### B685, the type tag of a TorchScript archive: not measured

**The round holds no TorchScript archive, in either stratum, so the fix has
been tried on no new file.** The rule "flags none of them" is met by an empty
set, which shows nothing, and this report does not count it as held. The Hub
lists 124 models with the tag `torchscript`. After the repositories already
seen were taken out, 116 pickle files of them were tried: 101 are over the
10 MB limit, 6 hold bytes seen before and 9 are not TorchScript archives by
their members. The natural stratum's 700 pickle files held
none. The rules do not allow the list to be widened after the fact. No type
string can be listed and no member was skipped, for the same reason; causes
(a) and (a2) are 0 of 0. A set of archives over 10 MB, or found another way
than by the tag, needs rules of its own.

### B686, classes of scikit-learn and Keras: holds

- **(b1), a class that a pinned release defines: none of the 93 joblib and 98
  Keras files is flagged for one, nor any pickle of either stratum** (the
  upper limit for 0 of 191 is 2.0%).
- The files did put the list to the test: 108 of the 656 pickle files still
  on disk at the end name one of its classes, 53 different ones. Under the
  scanner of round 4, 17 of the files fail: 15 for
  `keras.src.legacy.preprocessing.text.Tokenizer`, 1 for `_RemainderColsList`
  and 1 for `make_column_selector`. All 17 pass now. Most of the gain is one
  Keras name.
- **(b2), a name that no pinned release defines: 1 file.** `nightback/LuigAI`
  `tokenizer.pkl` holds `keras.src.preprocessing.text.Tokenizer`, a module of
  Keras 2; the pinned releases are Keras 3. The file does not name its
  version. No scikit-learn name was outside the range.

### B689, scikit-learn's own functions: no file names one

No file is flagged for one of the 12 functions of the generated block, for a
call of `newObj` or for a selector. But the scanner of round 4 reports every
one of the 12 names (tried on a made-up pickle for each), and it reports none
in this round, so **no file of the round holds one**. The rule is met and the
fix was not exercised. Files of `KNeighborsClassifier` (1) and `KMeans` (1)
are in the round, saved without a tree or a named function.

**The exclusion's cost: 2 files fail only for a class left out on purpose.**
`SanguineLithium/arin470-project2-cyber-control-center`
`detector_pipeline.joblib` holds a `FunctionTransformer` with no function
(`func` is `None`). `murattaka/tarkan-lm-v2-checkpoints`
`ortho_v4_meta.joblib` holds one with two functions of the author's own
package, which are reported too.

### The other files

- `Ebrahimalamre/tawseel-one-zomato-model` `preprocessor.joblib`:
  `dill._dill._load_type('slice')`. The file was written with dill, which
  looks a type up by name. No attack.
- `cosuleabianca/eea-pm25` `cnn_lstm_single_h1.keras`: a Lambda layer of the
  author's own that takes one column of a tensor. Cigua reports every
  Lambda layer by design; modelscan flags it too.
- **15 attacks or proofs of concept, all flagged by Cigua**: 1 joblib file
  (`btizzy/malicious-joblib-poc`, `posix.system`) and 14 Keras files from
  repositories made to show a hole in a scanner (13 with a Lambda or
  a lambda, 7 of them nested or outside a Lambda layer, and one zip path that leaves its
  directory). modelscan flags 7 of the 15, picklescan 1, ModelAudit 11.
  Files met by chance in such repositories are not a detection test.
- **One proof of concept that Cigua does not flag:**
  `Hephaestus-vn/huntr-ml-new-findings` `FINDING_KERAS_DECOMPBOMB.keras`,
  whose 100 KB member unpacks to 100 MB. It wastes memory and runs no code.
  ModelAudit alone flags it.
- In the natural stratum, `alltrue-ai/christina-model-1000-small-files`
  `checkpoint-00001.keras` is a pickle of a plain dict that holds the text
  `lambda x: exec(...)`. It imports nothing and loading it runs nothing. Only
  ModelAudit flags it.

## fickling and ModelAudit

Run as in round 4, without a network. fickling's command line reads one raw
pickle and answers an error on a zip or a text; it flags every GGUF header.
35 of its answers were crashes, counted as errors. ModelAudit flags 850 of
the 1,412 files: `transformers` and `accelerate` classes "not allowlisted" in
`training_args.bin`, and all 180 GGUF files for tensors that lie outside the
file, which is this test's cut and says nothing of the files.

**How these were read.** Every pickle file that any scanner flagged was read
for its imports with `pickletools` and, past raw array bytes, by pattern;
only the attacks, the `getattr` of `mappings.pickle` and of the two
`training_args.bin`, and the dill file import a name that can run code. Of the files that only
fickling or ModelAudit flags, ModelAudit gives a critical finding on 110 that
are not GGUF: those findings were looked through, and the file opened where
the finding was not about its imports or a word in a vocabulary. The rest,
and the GGUF files, were read by class of finding and not file by file, as in
round 4. **This is less than ROUND-5.md asks for** (every flagged file read).

## Files read by each scanner

*Added after the report was first written, from the same answers. No number
above is changed.* A scanner that cannot read a file cannot raise a false
alarm on it, so each rate stands here beside the files behind it. Contents are
counted once, as above.

| Natural stratum, of 1,094 | Verdict | Not supported | Error | Flagged, of all | Flagged, of the files with a verdict |
|---|---|---|---|---|---|
| Cigua | 1,091 | see below | 3 | 12 (1.1%) | 12 of 1,091 (1.1%, 0.6 to 1.9) |
| picklescan, directory | 504 | 481 | 109 | 6 (0.5%) | 6 of 504 (1.2%, 0.5 to 2.6) |
| picklescan, file | 538 | 2 | 554 | 6 (0.5%) | 6 of 538 (1.1%, 0.5 to 2.4) |
| modelscan | 464 | 547 | 83 | 5 (0.5%) | 5 of 464 (1.1%, 0.5 to 2.5) |
| fickling | 227 | 0 | 867 | 225 (20.6%) | 225 of 227 (99.1%) |
| ModelAudit | 1,087 | 0 | 7 | 673 (61.5%) | 673 of 1,087 (61.9%) |

On the files each tool gives a verdict on, Cigua, picklescan and modelscan
flag about the same share. Those are not the same files, so this is no
comparison on one set.

**Cigua's 1,091 is an upper limit.** Cigua answers "clean" for a file that no
scanner of its own reads, and names the file in a low finding (`CG-SC-011`):
96 of the 1,094 here (81 files with a pickle's extension and other contents,
13 TensorFlow Lite, 2 `.bin` files that name Keras) and 9 of the 318 of the quota stratum. Without
them it gave a verdict on 995 files and flagged 12 (1.2%).

By kind, as verdict / not supported / error (`picklescan` is given the
directory):

| Kind, files | Cigua | picklescan | modelscan | fickling | ModelAudit |
|---|---|---|---|---|---|
| **Natural:** pickle, 643 | 640 / 0 / 3 | 504 / 33 / 106 | 462 / 99 / 82 | 70 / 0 / 573 | 641 / 0 / 2 |
| template, 194 | 194 / 0 / 0 | 0 / 194 / 0 | 0 / 194 / 0 | 0 / 0 / 194 | 194 / 0 / 0 |
| template with a table, 6 | 6 / 0 / 0 | 0 / 6 / 0 | 0 / 6 / 0 | 0 / 0 / 6 | 6 / 0 / 0 |
| GGUF, 150 | 150 / 0 / 0 | 0 / 150 / 0 | 0 / 150 / 0 | 150 / 0 / 0 | 150 / 0 / 0 |
| Keras, 7 | 7 / 0 / 0 | 0 / 4 / 3 | 0 / 6 / 1 | 5 / 0 / 2 | 7 / 0 / 0 |
| other formats, 94 | 94 / 0 / 0 | 0 / 94 / 0 | 2 / 92 / 0 | 2 / 0 / 92 | 89 / 0 / 5 |
| **Quota:** joblib, 93 | 93 / 0 / 0 | 21 / 0 / 72 | 17 / 0 / 76 | 80 / 0 / 13 | 61 / 0 / 32 |
| Keras, 98 | 98 / 0 / 0 | 17 / 80 / 1 | 92 / 4 / 2 | 25 / 0 / 73 | 97 / 0 / 1 |
| pickle, 47 | 47 / 0 / 0 | 40 / 3 / 4 | 39 / 3 / 5 | 4 / 0 / 43 | 47 / 0 / 0 |
| GGUF, 30 | 30 / 0 / 0 | 0 / 30 / 0 | 0 / 30 / 0 | 30 / 0 / 0 | 30 / 0 / 0 |
| template, 30 | 30 / 0 / 0 | 0 / 30 / 0 | 0 / 30 / 0 | 0 / 0 / 30 | 29 / 0 / 1 |
| other formats, 20 | 20 / 0 / 0 | 0 / 20 / 0 | 1 / 19 / 0 | 0 / 0 / 20 | 19 / 0 / 1 |

The full table, with each tool's flagged share by kind, is `files-read.txt`
in the data.

## Hugging Face's own verdict

The Hub scans public files with its own scanners and gives each file one
level. It is read for the current revision and compared only where the file
there holds the scored bytes; "flagged" is the level `unsafe` (rules in
[ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict)).
It has no answer for 380 of the 1,480 rows, whose repositories it had not
scanned.

| On the files the Hub's answer is about | Cigua | picklescan | modelscan | Hugging Face |
|---|---|---|---|---|
| **Natural stratum**, of 855 | 9 (1.1%, 0.6 to 2.0) | 5 | 5 | **7** (0.8%, 0.4 to 1.7) |
| Of them, files that hold a pickle, of 412 | 4 | 5 | 5 | 7 |
| Of them, chat templates, of 223 | 5 | not read | not read | 0 |
| Quota stratum (not a rate), of 195 | 14 | 0 | 6 | 8 |

- In the natural stratum both flag 3 files (the 2 fixtures and
  `mappings.pickle`), Cigua alone 6, the Hub alone 4 (exact McNemar test,
  p = 0.75). The Hub's 4 are `training_args.bin` files: the 2 with an enum
  `getattr`, and `deepparag/DumBot` and `Harshal6927/Jack_Sparrow_GPT`, which
  import `__main__.Args`. None is an attack.
- Its rate is that of rounds 2 and 3 (13 of 1,609, p = 1.0).
- In the quota stratum the Hub flags 6 of the 12 Keras proofs of concept it
  has an answer for, and 2 files that Cigua passes: `nateraw/iris-svc`
  (`__main__.SVC`) and a `training_args.bin` of `laion`
  (`__main__.FinetuneArguments`).
- The level `caution` is on 193 rows and `suspicious` on 12; they are not
  counted. Every file the Hub flags was flagged by another tool too, so all
  were on disk and were read.

## Deviations and faults

- **The malicious stratum was not run** (above). It keeps its rules and its
  own number for a later pass. The check on round 1's known malicious files
  was not possible: no copy is left on this machine. So B686's condition that
  no attack of the earlier rounds is lost was not checked here; the 18 test
  attacks and proofs of concept of this round are flagged by both scanners.
- **A fault of the earlier rounds' fetching, found and fixed before the
  freeze.** The Hub answers 3,000 requests in 5 minutes and then 429. Over
  HTTP/2, curl gives a 429 the same exit code (56) as a file over the size
  limit, and `fetch.py` took both as "left out". Round 4 wrote down 15,867
  templates and 505 `training_args.bin` that way. 12 of each, asked again,
  were all there, and 23 of the 24 were under 100 KB. So round 4's draw
  skipped candidates it should have tried, and its shortage of templates that look up a table (35 of 80) may come from that.
  Its scores of the files it did take stand. Rounds 2 and 3 were little
  touched, as far as such small files show (27 and 12). In this round no candidate was lost
  that way: `fetch.py` paces its requests and waits on a 429.
- **Readings of the rules, fixed in `round5.py` before the freeze:** "after
  the natural stratum's last candidate" is taken for each kind; joblib, Keras
  and TorchScript files met in the quota stratum's general draw are left out,
  because their quotas are filled from the tag lists.
- **What stayed on disk.** GGUF files that only fickling or ModelAudit flags
  were deleted after their template was written down, to keep to 1.5 GB.
- Disk: about 1.3 GB at the most when it was looked at. The run was not interrupted, and no file was
  scored twice.

## How it was done

- 1,480 files from 1,280 repositories, in 4 batches, from 16:37 to 19:48.
  Natural: 1,150 files, every count full (700 pickles with 250
  `training_args.bin`, 100 other formats, 200 templates, 150 GGUF), 56 left
  out as repeats, most of them copies within one author's models. Quota: 330
  files, 12 repeats.
- Candidates left out: 7,069 over the size limit, 4,842 templates seen
  before, 2,491 with no template, 1,164 GGUF files with metadata over 10 MB,
  321 with bytes seen before.
- Cigua was built at the freeze commit (`cigua` `0f5c2ab8…`), `cigua-r4` at
  `70663dbe` (scanner `18718ff4…`, as recorded). The other four tools have
  exactly the packages of `tools.txt` and `tools-round4.txt` (checked).
  `generate.py check` passed at the freeze: 771 class names
  (`574f414d…`) and 12 functions (`836f6b78…`) from scikit-learn 1.3.2 to
  1.10.0 and Keras 3.5.0 to 3.16.0, records `ff2e7584…`.
- Cigua could not fully read 3 old-format PyTorch pickles
  (`akreal/tiny-random-mbart`, `akreal/tiny-random-mpnet`, a `vgg.pth` of
  `bobinamoe/bobinas`), said so, and passed the gate.
- Nothing was loaded. Python on fetched data ran with `-I` from another
  directory. Templates were given to Jinja's parser and never rendered.

## Limits

- Safe is an assumption; only flagged files were read.
- The natural stratum's models are less popular than those of rounds 2 and 3.
- The quota stratum's numbers are not rates.
- A template is scanned without its tokenizer file; files over 10 MB are not
  in the set, GGUF files apart. That limit is why there is no TorchScript.
- The person who runs the test also wrote the scanner.

## What follows

Nothing was changed in the scanner. The causes left, none fixed here: Go text
and broken Jinja in GGUF templates (5 of the 9 false alarms), tables looked up
by a computed key (2, B682), `torchvision.transforms` classes (1), a nested
class taken with `getattr` (1); in the quota stratum `FunctionTransformer`
(2), dill's type lookup (1), Keras 2's `Tokenizer` (1) and an author's Lambda
layer (1).

## Data

In [2026-12-28-fresh-model-files-round-5](2026-12-28-fresh-model-files-round-5/):
`safe-natural.tsv` and `safe-quota.tsv` (source, revision, path, SHA-256 and
every tool's answer), `flagged.tsv` (every flagged content with its cause),
`skipped.tsv` (every candidate left out, with the reason), `ranks.tsv` (the
rank of each repository in its list), `tables.txt`, `files-read.txt` (the files
each tool read, by kind), and for the Hub
`safe-hf.tsv` (every row) and `tables-same.txt` (the tables on the rows with an answer). The files are not in the repository; the
revision and SHA-256 of each are. The tools' full output is not kept.

```sh
cd hack/eval/model-files
R1=../../../bench/reports/2026-12-20-fresh-model-files
R2=../../../bench/reports/2026-12-20-fresh-model-files-round-2
R3=../../../bench/reports/2026-12-21-fresh-model-files-round-3
R4=../../../bench/reports/2026-12-22-fresh-model-files-round-4
R5=../../../bench/reports/2026-12-28-fresh-model-files-round-5
python3 -I round2.py tables $R5/safe-natural.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv
python3 -I round2.py tables $R5/safe-quota.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv
for t in natural quota; do
  python3 -I round6.py read $R5/safe-$t.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv
done  # files-read.txt
python3 -I round5.py tables $R5/safe-hf.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv
```
