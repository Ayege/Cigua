# Model-file scanning, second round: false alarms on new safe files (2026-12-20)

The [first round](2026-12-20-fresh-model-files.md) found that Cigua flags 8 of
245 safe pickles and 14 of 58 safe GGUF files. Cigua was then changed on those
files, so they could no longer show whether it raises fewer false alarms. This
round answers that on 1,042 safe files of models not used before, scored
once with a frozen scanner (commit `697b41bf`, rules in
[ROUND-2.md](../../hack/eval/model-files/ROUND-2.md)). It holds no malicious
files, so it says nothing about what Cigua catches. That number stays the one
of the first round.

## Result

| Safe files flagged | Cigua | picklescan | modelscan |
|---|---|---|---|
| **All files, of 1,042** | **12** (1.2%, 0.7 to 2.0) | 3 (0.3%, 0.1 to 0.8) | 3 (0.3%, 0.1 to 0.8) |
| Files that hold a pickle, of 419 | 9 (2.1%, 1.1 to 4.0) | 3 | 3 |
| Files that hold a chat template, of 350 | 2 (0.6%, 0.2 to 2.1) | not read | not read |
| of them GGUF files, of 150 | 2 (1.3%, 0.4 to 4.7) | not read | not read |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, of 89 | 0 | 0 | 0 |

In brackets: the 95% interval (Wilson). The 3 files the other two flag are
among Cigua's 12. Cigua flags 9 that neither flags (exact McNemar test,
p = 0.004).

In plain words:

- **Cigua's false alarms fell, but it is still the noisiest of the three.**
  On safe pickles the rate went from 3.3% in the first round to 2.1%, against
  0.7% for the other two. The target in the backlog, at most 1 in 100, is not
  met: 1.2% overall.
- **Chat templates and GGUF files improved most.** GGUF files went from 14 of
  58 to 2 of 150. Neither other tool reads these files at all.
- **All 12 flagged files were read by hand. None holds an attack.**

## What Cigua flagged, and why

| Files | Why Cigua flags them | Flagged by the others |
|---|---|---|
| 3 `training_args.bin` | enum members such as `IntervalStrategy.NO` and `IntervalStrategy.EPOCH`: PyTorch's pickle protocol 2 writes an enum member as a call to `getattr` | both |
| 2 NVIDIA FP8 `modelopt_state.pth` | the dtype `torch.float8_e4m3fn` is not on the list of known safe names | no |
| 1 quantized `.pth` | the constant `torch.per_tensor_affine`, the same | no |
| 1 joblib `cr_gp.pkl` | `scipy.optimize._optimize.OptimizeResult`, a dict, the same | no |
| 1 Whisper `processor.pkl` | `regex._regex.compile`, which builds a regular expression from a compiled program | no |
| 1 `result.bin` | `datasets.arrow_dataset.Dataset` | no |
| 1 `original_header.bin` | the header of a 66 GB safetensors file without its tensors: the loader refuses it | not read |
| 2 GGUF files | a chat template looks up a key it computes from the conversation (`languages[source_lang_code]`), which the reader does not follow, and in Jinja a key lookup can reach an attribute | not read |

In the first four rows (seven files) the names are safe: the dtype, the
constant and `OptimizeResult` are missing from the list of safe names, and
the enum `getattr` is a form the list does not allow. `cr_gp.pkl` still fails
once those are fixed, for what lies in the part of it Cigua could not read
(below). The next two rows stay flagged on purpose (see What follows). The
last two are cases where the scanner refuses what it cannot read, by design.

## Hugging Face's own verdict

The Hub scans public files with ClamAV, its own pickle import scan, Protect AI
Guardian and JFrog, and lists the files with an issue, each with one level
(rules in [ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict)).
It is read for the current revision, so it is compared only where the file
there holds the bytes that were scored. "Flagged" is the level `unsafe`.

| On the files the Hub's answer is about | Cigua | picklescan | modelscan | Hugging Face |
|---|---|---|---|---|
| Round 2: safe files flagged, of 799 | 11 (1.4%) | 3 (0.4%) | 3 (0.4%) | 8 (1.0%) |
| Round 2: safe pickles flagged, of 333 | 8 (2.4%) | 3 | 3 | 8 (2.4%), and 183 marked `caution` |
| Round 1: safe pickles flagged, of 183 | 7 (3.8%) | 0 | 0 | 2 (1.1%), and 83 marked `caution` |
| Round 1: malicious repositories caught, of 38 | 36 | 28 | 37 | 35 |

Round 1's malicious repositories are the
[first round's](2026-12-20-fresh-model-files.md); its safe files were scored
with the scanner of that round.

- **On malicious files the Hub is about level with Cigua and modelscan.** It
  passes three files that Cigua flags (`Yash2998db/totally_safe_model`
  `python_model.pkl`, `moom825/testing` `mal.pkl`,
  `matanby/unsafe-diffusion` `vae/diffusion_pytorch_model.bin`) and calls a
  fourth only "suspicious" (`aviol/MobileNetV4` `tf_model.h5`). Cigua misses
  two repositories the Hub flags (`mkiani/unsafe-saved-model`,
  `opendiffusion/sentimentcheck`). The difference is not significant (exact
  McNemar test, p = 1.0).
- **On safe files it raises fewer alarms than Cigua, but not fewer than the
  other two.** None of its 8 alarms in round 2 holds an attack: five are
  `training_args.bin` files that import a class from `__main__`, which Cigua
  reports as Medium, below the gate; two are the enum `getattr` of
  `training_args.bin` that Cigua and the others flag too; one is a
  scikit-learn scaler saved with joblib, which holds scikit-learn, pandas and
  NumPy classes and standard helpers (`_codecs.encode`, `builtins.slice`,
  joblib's array wrapper) only. It gives no reason per file to a reader who is not
  logged in.
- **Its `caution` level is common.** It marks more than half of the safe
  pickles of round 2 so, most of them `training_args.bin`.
- **It has no answer for much of what was scored.** Of the 1,042 files of
  round 2, 245 are in repositories it lists no scan for and 797 have an
  answer. The table counts 799 because it takes each content once among the
  files with an answer: two contents were first taken from a repository with
  no scan and again from one with a scan (both clean for Cigua and the Hub).
  Of the first round's 56 malicious repositories it can be compared on 38, the
  others being gone, changed or not scanned.

While the Hub's interface was tested, its answers on six repositories of the
first round were seen before this rule was written; they are named in
ROUND-2.md.

## What the run found besides

Cigua could not fully read 11 of the 1,042 files: three old-format PyTorch
files and eight joblib files (scikit-learn scalers and logistic regressions,
and the scikit-optimize file `cr_gp.pkl`). It reported ten of them as Medium
("could not be fully parsed"), so the gate passed; `cr_gp.pkl` was flagged
for a name read before it stopped. For old-format PyTorch files that is right:
the loader also reads no further pickles after the raw data.

For joblib files it is a hole. `joblib.load` reads a NumPy array's raw bytes
in the middle of the stream and then goes on unpickling. Cigua stops at those
bytes, so code placed after the first array is never read. A file made for
the test (an array, then a call to `eval("1+1")`) passed Cigua's gate, and
`joblib.load` ran the call. picklescan 1.0.5 and modelscan 0.8.8 also miss
it: both stop with a parse error, and modelscan reports "No issues found".
`cr_gp.pkl` holds 5.9 MB after its first array that no scanner read. The
scanner with B666 fixed reads it all: besides scikit-optimize classes and
`builtins.float`, it imports `__main__.cr_fn` (kept as a value, never called),
the `scipy.stats` classes `uniform_gen` and `rv_continuous_frozen`, and
NumPy's random-state constructors. None of it is an attack. Cigua rates the
first three High, so the file stays flagged after the fix of
`OptimizeResult`. This is B666, fixed in the scanner after this report.

## How it was done, and what went differently

- 1,150 files were downloaded by the rule of ROUND-2.md: 700 pickles, 100 files
  of other formats, 200 chat templates and 150 GGUF files. 108 were left out
  because they had been used before or held the same bytes as another file,
  leaving 1,042.
- 3,882 candidates were stopped by curl mid-transfer with exit code 56. They
  are files over the 10 MB limit whose size the server did not announce: a
  random 12 of them were 245 MB to 1.7 GB. The next candidates were taken, as
  the rule says.
- The binary that was built for the test did not have the scanner beside it,
  which `cigua scan` needs. Before any file was scored, the scanner of the
  frozen commit (SHA-256 `a142dd99…`) was installed beside a binary built at
  that commit. The setup was checked on two files made for the purpose, not on
  the test's files.
- picklescan and modelscan answer "error" or "not supported" on many files
  that are not pickles. That counts as not flagged, as in the first round.

## Limits

- Safe is an assumption: these are files of public models, and only the
  flagged ones were read.
- Less popular models than in the first round are less sure to be safe, and
  also less like the files Cigua's list was built from. Pickles and the other
  formats come from ranks 8,000 to 40,000 by downloads; templates from the
  first 40,000; GGUF files from the first 5,000 models that have one.
- A template is scanned without the tokenizer file beside it, which makes the
  scanner stricter.
- The person who ran the test also wrote the scanner.
- These files are known now.

## What follows

B666 (the joblib hole) is fixed in the scanner next, with a test that fails
on the frozen scanner. Of the false alarms, the missing safe names (the
dtypes and constants of PyTorch, `OptimizeResult`) and the enum `getattr` of
`training_args.bin` are fixed next as well; the `getattr` is to be allowed
only on a known class, with a plain name, where the result is never called.
`regex._regex.compile` and `datasets.arrow_dataset.Dataset` stay flagged: the
first runs a compiled program in C, and the second opens files named in the
pickle. The numbers above stay as they are. A third set of new files is
needed to measure the fixes.

## Data

In [2026-12-20-fresh-model-files-round-2](2026-12-20-fresh-model-files-round-2/):
`safe.tsv` (source, revision, path, SHA-256 and every tool's answer),
`skipped.tsv` (every candidate left out, with the reason), and the Hub's
answers: `safe-hf.tsv` (with the columns `hf` and `hf-any`) and `safe-same.tsv`
(the rows where the Hub's answer is about the scored bytes), for this round,
and `round-1-safe-hf.tsv`, `round-1-safe-same.tsv`, `round-1-malicious-hf.tsv`
and `round-1-malicious-same.tsv` for the first. The files are not in
the repository; `round2.py fetch` downloads them again.

```sh
cd hack/eval/model-files
R=../../../bench/reports/2026-12-20-fresh-model-files-round-2
python3 -I round2.py tables $R/safe.tsv seen.sha256 ../../../bench/reports/2026-12-20-fresh-model-files/safe.tsv
python3 -I round2.py tables $R/safe-same.tsv seen.sha256 ../../../bench/reports/2026-12-20-fresh-model-files/safe.tsv
python3 -I tables.py seen.sha256 seen-repositories.txt $R/round-1-malicious-same.tsv $R/round-1-safe-same.tsv
```
