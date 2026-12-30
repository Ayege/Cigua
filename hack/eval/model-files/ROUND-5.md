# Fresh-file test, fifth round: safe files of two strata, and the malicious files left out for size in round 1

Written before the scanner was changed for B685 and B686 and before any file was
downloaded for this round. The fourth round
([rules](ROUND-4.md), [report](../../../bench/reports/2026-12-22-fresh-model-files-round-4.md))
found that Cigua flags 37 of 927 safe files of a stratified set (4.0%, which is not the false alarm rate), and named
two causes in model files that the next change fixes: 16 of 20 TorchScript archives call
`torch.jit._pickle.restore_type_tag` with a type string (B685), and library classes of scikit-learn and Keras are
missing from the safe list (B686: 8 files in round 4, 3 in round 3). B685 and B686 are fixed from those files, so those
files cannot show whether the fixes hold. This round answers that, once, on files nobody has looked at.

It has three parts, each with its own number, none quoted in the place of another:

1. a **natural stratum** of safe files, drawn as in rounds 2 and 3: the false alarm rate (the headline);
2. a **quota stratum** of safe files, drawn as in round 4: whether the two fixes hold for the kinds of file they are about;
3. a **malicious stratum**: what Cigua catches, beside the other four tools.

It does not touch chat templates' B682 cause, nor skills. A template flagged here is read and reported under its cause
and counts against neither B685 nor B686.

## The number to quote

**Safe files flagged in the natural stratum**, each content once, with a Wilson 95% interval, beside picklescan 1.0.5,
modelscan 0.8.8, fickling 0.1.13, ModelAudit 0.3.3 and, on the files its answer is about, Hugging Face's own verdict. The
aim in the backlog is at most 1 in 100. The report says whether the point estimate meets it and whether the upper limit
of the interval does; with about 1,000 files and none flagged the upper limit is 0.4%, with 10 flagged the point estimate
is 1.0% and the upper limit 1.8%. This stratum is not stratified, so its number is **comparable with the 1.2% of
rounds 2 and 3** (12 of 1,042 and 13 of 1,050), as the draws are the same; the models are less popular than theirs
(below), which the report says beside the number. The comparison is Fisher's exact test, two-sided, against round 2 and
round 3 each and pooled; "lower" is said only when p < 0.05, else "may be chance".

The quota stratum's number is **not** a false alarm rate: it holds more TorchScript archives, joblib files and Keras
files than a random draw would. The report says this beside it, as round 4's did.

## What "fixed" means, fixed now

Each flagged file is read by hand, and its cause is named by the rule below. Three causes are fixed now, before any file
is seen.

**B685, cause (a): `restore_type_tag` in a TorchScript archive.** The finding is a call of
`torch.jit._pickle.restore_type_tag` with a type string (the scanner's report of a call with text), in a `data.pkl`, a
`constants.pkl` or a `traced_inputs.pkl` of a `torch.jit.save` archive (the third name was added to this rule while
fixing B685, before any file of this round was fetched: 12 of the 16 archives of round 4 carried the call there). The fix holds for TorchScript archives when the frozen scanner flags
**none** of them for this cause, in the quota stratum and in the natural one. A TorchScript archive that is flagged
because its type string falls outside the scanner's grammar of types is also cause (a): the report prints every distinct
type string seen in the archives (read with `pickletools`, nothing loaded) and says which the grammar refuses and why. A
file flagged for another cause (a name missing, a template, an attack) is read and reported under that cause. With 40
archives and none flagged the Wilson upper limit is 8.8%, with 20 it is 16.1%, with 10 it is 27.8%; the report says that
this is all the count can show. Round 4 found 20 TorchScript archives in all, drawn from the first 10,000 models with
the tag `torchscript` and all now seen, so fewer than 40 fresh ones are to be expected; the list is not widened.

*Amended on 2026-12-22, before any file of this round was fetched.* The frozen scanner accepts the call only in the
three members named above, at the top of a directory that holds the archive's code, and only when the archive holds
that name once. A type tag in any other member of a TorchScript archive (the `bytecode.pkl` of a lite-interpreter
archive, a pickle under `extra/`, a `data.pkl` in another folder or held twice) stays a call with text and is reported.
Such a file is **cause (a2)**, counted and listed apart from (a) with the member's name: it does not fail the fix, whose
rule names the three members, and it is not counted as held either. A safe file flagged only for (a2) is a false alarm
in its stratum's rate; the report says how many there are, and reads in torch's source whether its loaders read that
member with their own unpickler. If one does, that is a proposed row for the next round; if none does, the finding is
kept.

**B686, cause (b): a class of scikit-learn or Keras that is not on the safe list.** The finding is an import of a name in
`sklearn.*`, `keras.*` or `tensorflow.python.keras.*` (also `tf_keras.*`, which the list does not cover and which is
reported apart) that the scanner calls unknown. The list covers scikit-learn 1.3.2 to 1.10.0 and Keras 3.5.0 to 3.16.0
(Keras 3 only: Keras 2 and `tensorflow.python.keras` names are (b2), except `tensorflow.python.keras.metrics.CategoricalAccuracy`
and `Mean`, which `SAFE_EXACT` holds by hand and which therefore pass); the rule that let every capitalised `sklearn.` name
pass was removed while fixing B686, before any file was fetched, so a name is on the list or reported. It is split by the
generated list's own record:

- (b1) the name is a class (or a `__pyx_unpickle_<Class>` helper of a class of the same module) that a pinned release of
  the generator's list defines: the list was meant to hold it. The fix holds when **none** of the joblib and Keras files
  of either stratum is flagged for (b1);
- (b2) the name is not defined by any pinned release: the file was written by an older or a newer release, or by a
  third-party library. This is reported, with the version that wrote the file when the file says (`sklearn_version`
  inside a pickle's state), and it is the measure of how far the pinned range reaches. A (b2) finding is not a failure
  of the fix and not a success of it: it shows that the list cannot catch up by being made once.

- (c) B689, added on 2026-12-22 before any file was fetched: the name is a module-level function that the pickles of
  the pinned scikit-learn releases name (`hack/safelist/generate.py`, the second block: nine functions that estimators keep
  as a value, and the `newObj` of the trees and distance metrics). It is judged like (b1): the fix holds when **none** of
  the joblib files, and no other pickle, is flagged for one of those names or for a call of `newObj` with a class. A
  function the block does not hold (a user's `numpy.median`, scipy's `BSpline`) is read and reported as the exclusion's
  cost, like a name of (b2). The seven feature selectors (`SelectKBest`, `SelectPercentile`, `SelectFpr`, `SelectFdr`,
  `SelectFwe`, `GenericUnivariateSelect`, `_BaseFilter`) were admitted for `score_func` alone on 2026-12-22, still before
  any file was fetched, so a file flagged for one of them or for a function of the second block is a failure of the fix. The
  classes that stay excluded (`FunctionTransformer`, `TransformedTargetRegressor`, the scorers, Keras `LambdaCallback`,
  `LearningRateScheduler`, `MeanMetricWrapper`) are counted under (c) as the exclusion's cost: the report gives the files
  that fail only on one.

A flagged name that is a function not on the lists above, a method (`Class.method`) or a class that the generator excludes (constructors that
take code or a callable by name) is read and, if the file is safe, reported as a gap that the exclusion causes: the
exclusion is kept, and the report says how many files it costs.

*Amended on 2026-12-22, before any file of this round was fetched, after the audit of the generated list.* A REDUCE of a
class runs its constructor, so the generator now reads what a load runs of every listed class, in every pinned release,
and leaves out a class whose load opens, lists or deletes a file, starts a thread, opens a socket, imports by name or
changes what is global, and a class it cannot read in every pinned release that defines it. The wheels of scikit-learn
1.3.2 and 1.4.2 hold their Cython modules compiled, with no `.pyx`; those modules are read from the release's sdist,
pinned with the other release pins (`RELEASES` in `hack/safelist/generate.py`) by PyPI's SHA-256:
`scikit-learn-1.3.2.tar.gz` `a2f54c76accc15a34bfb9066e6c7a56c1e7235dda5762b990792330b52ccfb05` and
`scikit-learn-1.4.2.tar.gz` `daa1c471d95bad080c6e44b4946c9390a4842adc3082572c20e4f8884e39e959`, each checked to hold
every `.py` of its wheel unchanged, and named with its hash in the release's line of the records. The list is 771 names
(SHA-256 `574f414d8ef530337f579552e1383344bd32c674d560d8081e5a390178f03b81`); it was 834 when this protocol was written.
The 63 that left are in `hack/safelist/records/sklearn-left-out.tsv` and `keras-left-out.tsv` with their reasons: 54
Keras classes (the metrics and five callbacks), `ImageDataGenerator` (its `preprocessing_function` takes a function),
`Channel`, `ScoringMonitor` and 6 classes with a base outside the package. A name in those tables is counted as above,
as **the exclusion's cost**, apart from (b1), (b2) and (c), by its reason; it is not a failure of B686 or B689. All seven
selectors, `Tree`, `KDTree`, `BallTree`, the distance metrics and the SGD losses are on the list, read in every release;
a file flagged for one of them is a failure of B686 or B689 as written above.

**The same files, the scanner of round 4 beside the frozen one.** Commit `70663dbe4ce959f77b8ab23bf6b414f8ba90e4e8`
(scanner SHA-256 `18718ff4245a9f21d7d8e875e1082684d0d3fd105ffd3ae7596f891662fe5344`, the scanner of round 4, which is
that of `main` at `2ed33a1c`; main's scanner has since changed in one comment only, to `062b4a48...` with `8b7ee1e0`)
is run on every file as the column `cigua-r4`, and compared with the frozen scanner by an exact McNemar test, over all
files of a stratum and for each kind. It shows what B685 and B686 changed on new files, and any new false alarm that a
fix made. Any file that the frozen scanner flags and `cigua-r4` does not is a **new** false alarm or a new catch, and is
read first.

## Rules

1. The scanner is frozen after B685 and B686 are fixed and audited, and before any file is fetched. The commit and the
   SHA-256 of `plugins/pickle-scanner/scanner.py` are written here in a commit that changes only this file:

   > Frozen: commit `c64a6f00f05027c3d0c32ceff343d61bc332bb5b`, with `plugins/pickle-scanner/scanner.py` of SHA-256
   > `b139beb387db5538a0a849933ef8b47e9b818829470c2a12c8d890cb8b71abf2`, on 2026-12-28 16:33, after B685, B686 and B689 were fixed,
   > audited and merged to main (`5b94c9af`). No file had been fetched. `generate.py check` passes. The records of the
   > generated lists are confirmed: SHA-256 `ff2e75841a43f404f900a2d701cf32b25e05709a75b74149c688d4c543c786aa` (`hack/safelist/records/sklearn.jsonl`
   > and `keras.jsonl`, one after the other; the headers of both blocks carry it); 771 class names, SHA-256
   > `574f414d8ef530337f579552e1383344bd32c674d560d8081e5a390178f03b81`; 12 function names, SHA-256
   > `836f6b782084b480462fc97b00bf8622ad6a9e261e50e06f4fcf2f920558268b`. This pass runs the two safe strata only; the malicious stratum
   > is not fetched or scored in it, and stays to be run by these rules with its own number.

   The commits of this round after it change only `hack/eval/model-files/` and documents. The generated lists (the marked
   blocks `SAFE_CLASSES`, and `SAFE_FUNCTIONS` with `NEWOBJ_FUNCTIONS`, in `plugins/pickle-scanner/scanner.py`; there is
   no other file of them), their generator and the records they are made from (`hack/safelist/records/`) are part of
   what is frozen: the report gives the SHA-256 of the names and of the records, and the pinned versions, that the
   headers record, and `generate.py check` passes at the frozen commit.
2. The files are scored one time, and the result is published whatever it is.
3. Nothing is changed in the scanner between the freeze and the report. A false alarm or a miss found here is fixed
   afterwards, and the report says so beside the unchanged number.
4. These files are then known files: their repositories go to `seen-repositories.txt`, their chat templates to
   `seen-templates.sha256`, and their table, with every SHA-256, to the report's data. Hashes are kept, not files.
5. Nothing is ever loaded or run. Every file is read as bytes by the scanners and, by hand, with `pickletools` and
   `zipfile`'s listing. Any Python that reads a downloaded file runs with `-I`, from a directory other than the file's.
6. What may be repeated or corrected is what ROUND-3.md and ROUND-4.md say: a run that stops before any file is scored
   is begun again; a run that stops later for a reason outside the scanners goes on with `--resume`; a fault in the
   scripts that stops a run or misreads a tool's answer is corrected and named in the report. The rules for which files
   are taken, how they are counted and which cause a finding has are not changed after a file is seen. **The run script
   for this round (`round5.py`, made from `round4.py`) is written before the freeze; writing it is no change of these
   rules.**

## Files: safe, two strata

Files of models on Hugging Face in order of downloads, without gated models. **Excluded, all that was seen before:**
every repository in `seen-repositories.txt` (which holds round 4's) and in the tables of rounds 1 to 4; every file whose
SHA-256 is in `seen.sha256` or in those tables (such a file is left out when it is fetched and counts toward nothing);
every chat template whose digest is in `seen-templates.sha256` (with round 4's added before the run). Nothing is ever
loaded, and each file lies alone in a directory. The natural stratum is drawn first, the quota stratum after it, and a
repository or a content that is in the first is left out of the second: a file counts once, in the stratum that took it
first.

### The natural stratum

As rounds 2 and 3: no quota for any kind of file, no tag list.

| Kind | Taken from | At most |
|---|---|---|
| Files with the extension of a pickle, two of a model, 250 `training_args.bin` | models ranked 40,001 to 160,000 by downloads | 700 |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, one of a model | the same | 100 |
| `chat_template.jinja`, or else `tokenizer_config.json` with a template in it | the same | 200 |
| GGUF files, the first by name of a model | the models ranked 15,001 to 20,000 among those that have one | 150 |

That is up to 1,150 files, fewer after repeats and after the exclusions: "about 1,000". The ranges are the ones round 4
read for its general draw (it tried less than half of its candidates), so the models are those of rank order that
rounds 3 and 4 did not take, and they are less popular and less sure to be safe than those of rounds 2 and 3. The report
gives the rank of each repository. A file is counted as a kind only for the report's tables (by its bytes, as round 4's
`classify`); the kind sends it to no quota. If a range runs out before its count is full, the round has fewer files, and
the range is not widened.

### The quota stratum

As round 4: the kinds the fixes are about are drawn beyond their share, from the Hub's tag lists, and reported apart.

| Kind | What it is | Taken from | Aim |
|---|---|---|---|
| `torchscript` | a zip with, under one directory, a `constants.pkl` and source members `code/**/*.py` | the first 10,000 models with the tag `torchscript` | 40 |
| `joblib` | a file named `*.joblib` | the first 10,000 with the tag `joblib`, then `sklearn` | 100 |
| `keras` | a file named `*.keras` or `*.h5`, or a pickle (not a zip) that holds the word `keras` | the first 10,000 with the tag `keras`, then `tf-keras` | 100 |
| `pickle` | any other pickle file, two of a model, 150 `training_args.bin` | models ranked 40,001 to 160,000, after the natural stratum's last candidate | 50 |
| `format` | ONNX, TensorFlow `.pb` and TFLite, one of a model | the same | 20 |
| `template` | any chat template | the same | 30 |
| `gguf` | the first GGUF file by name, with a chat template | models ranked 20,001 to 22,000 among those that have one | 30 |

The aims are upper limits, as round 4's quotas were. A file from a tag list counts only toward its own kind. These
models are chosen by their authors' tags, so likely more careful than the natural draw, which the report says. Round 4 found 20 TorchScript archives of the 40 it allowed, so a kind found short is a finding: the report gives how many of each kind came from which list, and the list is
not widened. Chat-template lookups (`lookup`) have no quota here: they are B682's, which this round does not measure.

How a file is told apart, and its limits, are round 4's: the kind is told by the member names of a zip's central
directory, the extension, or the word in the bytes of a file that is not a zip, and it sends a file to a quota and never
judges it.

Files are up to 10 MB (a GGUF file: the first 10 MB, kept as its metadata and 1 MB after it). The disk is shared with
other work: the files are fetched and scored in batches of 800 MB, so at most about **1.5 GB** are on disk at one time,
a file that no scanner flags is deleted when its batch is scored, and the run stops under 2 GiB free (about 27 GB were
free when this round was written).

## Files: malicious

The rule is the method of the first round ([PROTOCOL.md](PROTOCOL.md)), applied to the part of its source that it did not
use, and written now, before any file of it is fetched and before any of it is scanned.

**The source.** The archive of the MalHug study ([paper](https://arxiv.org/abs/2409.09368),
[data](https://zenodo.org/records/13850049), CC BY 4.0): 100 repositories that its authors confirmed by hand. Round 1
took the 70 whose archive is 50 MB or less. **This round takes the other 30**, which it left out for size and for no
other reason. The central directory of the archive was read (names and sizes only, the last megabyte of the zip) to
write this rule, and the study's table of named files (the same file, same SHA-256 `a5eb5f30...`, that round 1 read).
Nothing else of them was fetched.

**The rule.**

1. The repositories are the 30 whose archive is more than 50,000,000 bytes (78.9 MB to 925.9 MB).
2. Of them, a repository is left out when it is in `seen-repositories.txt`, or holds a file whose SHA-256 is in
   `seen.sha256`. By the names alone two are left out: `ykilcher/totally-harmless-model` and `MustEr/m3e_biased`, which
   the comparison of 2026-12-19 used. That leaves **28**; a hash found after the fetch can leave out more, and the report
   names each.
3. A named file is one that the study's table names for the repository, as round 1 matched it (`fetch.py`'s
   `place`). A repository with none of its named files in the archive cannot be scored and is named in the report.
4. Nothing else is added. **No other source is used, and the rule is not widened after the files are looked at.** In
   particular, the larger set [PickleBall](https://zenodo.org/records/16974644) (its malicious part is a 10 GB
   download) and any newer set of attacks are not used here.

**What this set is, plainly.** 28 repositories at most, of which 10 are copies of the same `bsidesSF-gordon-ramsey`
model by different accounts, 3 are the same `gpt2` pickle (`mkiani/gpt2-runpy`, `gpt2-exec`, `gpt2-eval`), 2 are
`Retr0REG/EvanModel` and `AvanModel`, and 3 are `MustEr` Keras `tf_model.h5` files; the number of distinct contents is
smaller, and the report gives the score by repository, by publisher and by content, as round 1 did. They are attacks
of 2024 and earlier, which tools of that time found, so the set holds few that today's tools cannot see. Of the 28
repositories the study names a pickle (`pytorch_model.bin`, `.pth`, `.pt`, `.pkl`, `.pickle`, `.bin`) in 25 and a Keras `.h5` in
4 (`MustEr/best_model_for_identifying_frogs` names both). **None names `keras_metadata.pb`**, so this stratum cannot
measure B662's reader of that file, which was added after the 4 misses of round 1 and has not been measured on new
attacks; the report says that it remains unmeasured. With about 28 repositories the intervals are wide (for 28 of 28 the
Wilson lower limit is 87.9%) and an exact McNemar test between two tools that differ on a few repositories cannot show a
difference; the report says so beside each p-value, and does not call a tie a win.

**What is measured, and the release criterion.** The first round's number 1: **malicious model repositories caught**,
of those the test keeps (at least one named file flagged), with a Wilson 95% interval, for Cigua, `cigua-r4`,
picklescan (`-p FILE`, and `-p DIR` beside), modelscan, fickling and ModelAudit, and the same counted where the attack is
in a pickle (picklescan reads pickles only). Cigua against each of the other tools on the same repositories: the number
only one caught, and an exact McNemar test. **The user's criterion, fixed now: Cigua catches at least as many
repositories as modelscan.** The report says whether it does on this set, and says that on 28 repositories this does not
prove the claim in general; round 1's 52 against 55 stays the number of round 1, with its four misses (all
`keras_metadata.pb`).

**Handling.** Read bytes only: never load or run a file. One repository at a time: fetch it by range request from the
archive, check its CRC, score it with every tool, then delete its files. At most one repository is on disk at a time (the
largest unpacks to about 0.93 GB, under the 1.5 GB limit; a member over 1 GiB is skipped as in `fetch.py`'s
`MAX_MEMBER` and named). **Hashes are kept, not files**: the table has every file's SHA-256. Every file of a repository
that Cigua does not flag, although the study names it, is read by hand, opcode by opcode, and the report says what it
does; a named file that holds no code-running import when its opcodes are read stays in the score, and is named, as
round 1 did.

**A check on known files, not a test.** If copies of round 1's malicious files are still on this machine (their
SHA-256 values are in round 1's table), the frozen scanner is run on them once and the result is shown beside the 52 of
round 1, with the four `keras_metadata.pb` repositories listed. Those files are known, and the check is a regression
check on the reader added for B662, not a fresh measure.

## Scanners

Cigua, built with `make build` at the commit that freezes the scanner, with the frozen scanner beside it as
`bin/cigua-pickle-scanner`; `cigua-r4`, Cigua built at `70663dbe` with that commit's scanner; picklescan 1.0.5 and
modelscan 0.8.8 with the packages of the first round's `tools.txt` (the `7z` extra for picklescan, `h5py` and
`tensorflow` for modelscan), in a virtual environment made by uv; fickling 0.1.13 and ModelAudit 0.3.3 as pinned with
their hashes in [`tools-round4.txt`](tools-round4.txt), run under `sandbox-exec` with the network denied and
ModelAudit's telemetry off, with the commands and the meaning of "flagged" that ROUND-4.md gives (an exit 1 of fickling
with a traceback is an error, not a verdict). `score.py` runs them. As before, picklescan, modelscan and fickling do not
read chat templates or GGUF files, and fickling reads no zip, so a tool's answer on a kind it does not read is no measure
of it; the report gives each tool's answers by kind.

## Hand reading, and the Hub's verdict

As round 4: every file that any scanner flags (Cigua, `cigua-r4`, picklescan, modelscan, fickling or ModelAudit) is
read, a pickle opcode by opcode with `pickletools`, a template as text, a TorchScript member as text; the Hub's own
verdict is read with `hf_status.py` after every batch, and a file it flags that no scanner here flags is fetched again
at its revision and read only when its SHA-256 is the one scored. When a file holds an attack, the report says so and
gives a second number without it.

For every TorchScript archive, flagged or not, `round4.py skipped FILE...` (the same check) lists the members that the
scanner did not walk as pickles, and checks each is Python text that parses and no pickle. For every archive that
contains `restore_type_tag`, the report lists the type strings (an archive that carries one outside the grammar, or
that carries it in a file name the scanner does not treat as part of a TorchScript archive, is a finding, given first).

## Known limits

- Safe is an assumption: nobody checked these files, and only the flagged ones are read.
- The natural stratum's models are less popular than those of rounds 2 and 3, so its files are less sure to be safe and
  less like those the safe list was built from; its rate may be higher than a rate on popular models.
- The quota stratum is stratified and its models are chosen by their authors' tags. Its number is not a rate.
- The generated list covers the pinned releases of scikit-learn and Keras only. A model written by another release can
  carry a name that the list does not hold; (b2) says how often.
- The Cython types of scikit-learn 1.3.2 and 1.4.2 were read in the pinned sdists, which are taken as the source the
  wheels were compiled from (their `.py` files are the wheels'); the compiled code itself is not compared with them.
- The malicious stratum is at most 28 repositories of 2024 and before, with many copies and none with
  `keras_metadata.pb`. It cannot show that Cigua matches modelscan in general, and it cannot measure B662.
- A template is scanned without the tokenizer file that lies beside it. Files over 10 MB are not in the safe strata.
- A file no scanner flags is deleted after its batch; its revision and SHA-256 are kept.
- The person who runs the test also wrote the scanner.

## Commands

```sh
R1=../../../bench/reports/2026-12-20-fresh-model-files
R2=../../../bench/reports/2026-12-20-fresh-model-files-round-2
R3=../../../bench/reports/2026-12-21-fresh-model-files-round-3
R4=../../../bench/reports/2026-12-22-fresh-model-files-round-4
SEEN="seen-repositories.txt seen.sha256 $R1/safe.tsv $R1/malicious.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv"
python3 -I round5.py run FILES seen-templates.sha256 $SEEN \
  -- --cigua BIN --cigua-r4 BIN-70663dbe --picklescan CMD --modelscan CMD --fickling CMD --modelaudit CMD
python3 -I round5.py malicious FILES-MAL $SEEN \
  -- --cigua BIN --cigua-r4 BIN-70663dbe --picklescan CMD --modelscan CMD --fickling CMD --modelaudit CMD
python3 -I round5.py tables FILES/round5.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv \
  --against $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv
python3 -I tables.py seen.sha256 seen-repositories.txt FILES-MAL/malicious.tsv FILES/safe-natural.tsv
python3 -I hf_status.py add FILES/round5.tsv > round5-hf.tsv
python3 -I hf_status.py same round5-hf.tsv > round5-same.tsv
```
