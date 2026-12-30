# Fresh-file test, sixth round: the false alarm rate again, larger TorchScript files, scikit-learn's functions, and the malicious files

Written before any file of this round was fetched. The fifth round
([rules](ROUND-5.md), [report](../../../bench/reports/2026-12-28-fresh-model-files-round-5.md)) found that Cigua flags
12 of 1,094 new safe files (1.1%, 0.6 to 1.9), and left three things open: B685 was not measured (no TorchScript
archive under 10 MB), B689 was not exercised (no file names one of the 12 functions), and the malicious files were not
run. Since then the scanner was changed from round 5's false alarms (`865c452d`, `a8620e0f`), so round 5's files cannot
show whether those changes hold.

What was read to write these rules: the Hub's metadata only (names, tags, downloads, file sizes) and the directory of
the study's zip (names and sizes, its last megabyte). No file's contents were read.

## The parts, each with its own number

None is quoted in the place of another, and none is added to another.

| Part | Its number | Is it a rate? |
|---|---|---|
| 1. Natural stratum | safe files flagged | **Yes, the headline** |
| 2. TorchScript archives (B685) | archives flagged for the type tag | No: held, not held, or not measured |
| 3. Files that name one of the 12 functions (B689) | files flagged for one of them | No: the same three answers |
| 4a. Malicious, 28 repositories | repositories caught | Yes, of this set |
| 4b. Round 1's 56 repositories again | attacks lost since round 1 | No: a check on known files |

## Rules

1. The scanner is frozen before any file is fetched. The commit and the SHA-256 of `plugins/pickle-scanner/scanner.py`
   are written here, in a commit that changes only this file:

   > Frozen: commit `b45109de2c03a2fbd18228a1c3969a4f80d1e8fd` (`main`), with `plugins/pickle-scanner/scanner.py` of SHA-256
   > `53acc13bef6ee4e3ca7bf19f346a118a983196bfd344aeb183c51d4fb15d37ad`, on 2026-12-29 07:26. No file had been fetched.
   > `generate.py check` passes. The scanners are those of round 5's installation, and all of them ran on six made-up files first.

   `hack/safelist/generate.py check` passes at that commit. Later commits of this round change only
   `hack/eval/model-files/` and documents.
2. The files are scored one time, and the result is published whatever it is.
3. Nothing is changed in the scanner between the freeze and the report. A false alarm or a miss found here is fixed
   afterwards, and the report says so beside the unchanged number.
4. These files are then known: repositories go to `seen-repositories.txt`, template digests to `seen-templates.sha256`,
   and the tables, with every SHA-256, to the report's data. Hashes are kept, not files.
5. Nothing is ever loaded, unpickled or run. Python that reads a fetched file runs with `-I` from another directory.
6. A run that stops for a reason outside the scanners goes on with `--resume`. A fault in the scripts that stops a run or
   misreads a tool's answer is corrected and named in the report. Which files are taken, how they are counted and which
   cause a finding has are not changed after a file is seen, and no range, limit or cap below is widened.

**Left out, as seen before:** gated models; every repository in `seen-repositories.txt` and in the tables of rounds 1
to 5; every file whose SHA-256 is in `seen.sha256` or in those tables; every chat template whose digest is in
`seen-templates.sha256`. The strata are drawn in the order below. A repository with a file in one stratum gives none to
a later one, and a content counts once.

## 1. The natural stratum: the false alarm rate

Round 5's draw with the same kinds and counts, from new ranks. The highest ranks that round 5 tried, kept or left out,
in either of its strata, were 156,591 in the general list (`format`; `pickle` 148,983, `template` 76,381) and 20,649
among the models with a GGUF file. Its lists ended at 160,000 and 22,000, and this round begins after those ends.

| Kind | Taken from | At most |
|---|---|---|
| Files with the extension of a pickle, two of a model, 250 `training_args.bin` | models ranked 160,001 to 280,000 by downloads | 700 |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, one of a model | the same | 100 |
| `chat_template.jinja`, or else `tokenizer_config.json` with a template in it | the same | 200 |
| GGUF files, the first by name of a model | models ranked 22,001 to 32,000 among those that have one | 150 |

Files are up to 10 MB; of a GGUF file the first 10 MB are fetched, and its metadata and 1 MB after it are kept. If a
range runs out before its count is full, the round has fewer files. Models at rank 160,001 had about 325 downloads and
at 280,000 about 110 when this was written, so they are less popular than round 5's and less sure to be safe.

**The number:** safe files flagged, each content once, with a Wilson 95% interval, for Cigua and each other tool. The aim
is at most 1 in 100, and the report answers two questions apart: does the **point estimate** meet it, and does the
**upper limit** of the interval meet it. With 1,100 files the point estimate meets it with 11 flagged or fewer, and the
upper limit with 4 or fewer.

**Beside earlier rounds:** rounds 2, 3 and 5 (12 of 1,042, 13 of 1,050, 12 of 1,094) each and pooled, with Fisher's exact
test, two-sided. "Lower" is said only when p < 0.05, else "may be chance". The first number is the one quoted. When a
flagged file holds an attack, the report says so and gives a second number without it.

**A template that Jinja refuses.** Since `865c452d` Cigua reports a chat template that Jinja provably refuses as medium,
below the default gate. Such a file is **not counted as flagged**, as the gate passes. It is not passed over either:

- the report gives the count of these files, and lists each, apart from the number and next to it;
- each is parsed, never rendered, with Jinja 3.1.6 (pinned in [`tools-round6.txt`](tools-round6.txt)), with the
  extensions transformers gives it (loop controls and the `generation` tag), so that a tag of transformers is not taken
  for a syntax error;
- a template that Jinja **accepts** is a failure of the scanner. The report gives it first, before the headline, whatever
  the rate is;
- the report also says how many files would be flagged if these were counted, so that the change of severity cannot be
  taken for a better reader.

## 2. TorchScript archives (B685)

**Files.** The first 10,000 models with the tag `torchscript` (there were 124), two pickle files of a model by name, as
in round 5, up to **300,000,000 bytes**. A file counts when it is a TorchScript archive: a zip with, under one directory, a
`constants.pkl` and source members `code/**/*.py`. The zip's directory, its last megabyte, is fetched first, and a file
that is no archive is not fetched whole.

**Why 300 MB.** Of round 5's 116 candidates 101 were over 10 MB. By the sizes the Hub lists, 64 of them, from 31 of 43
publishers, are up to 300 MB, 6.6 GB in all. A limit of 400 MB adds 8 files for 2.9 GB more, and 1 GB adds 19 for 8.3 GB.
13 files of the rest are over 3 GB each. How many of the 64 are archives is not known: many are ordinary checkpoints.

**What counts.** Causes (a) and (a2) are ROUND-5.md's, unchanged: (a) is a call of `restore_type_tag` with a type
string in `data.pkl`, `constants.pkl` or `traced_inputs.pkl`, also with a type that the scanner's grammar refuses; (a2)
is the same call in another member, listed apart. The report gives every distinct type string.

- **Held:** at least **10 archives of distinct content, from at least 5 publishers, hold the call** in one of the
  three members, and Cigua flags none of them for (a).
- **Not held:** Cigua flags one or more for (a), however few archives there are.
- **Not measured:** fewer than 10 such archives, or fewer than 5 publishers, and none flagged. The row then stays open.

In round 4, before the fix, 16 of 20 archives were flagged. If that share still held, 10 archives with none flagged would
be a chance of 1 in 10 million, so 10 are enough to see that the fix works. They are not enough for a rate: the upper
limit for 0 of 10 is 27.8%, for 0 of 20 it is 16.1%, and the report gives it.

## 3. Files that name one of scikit-learn's functions (B689)

**The 12 functions** are those of the scanner's second generated block: `numpy.mean`;
`sklearn.cluster._kmeans._kmeans_single_elkan` and `_kmeans_single_lloyd`;
`sklearn.feature_selection._mutual_info.mutual_info_classif` and `mutual_info_regression`;
`sklearn.feature_selection._univariate_selection.chi2`, `f_classif`, `f_regression` and `r_regression`; and `newObj` of
`sklearn.metrics._dist_metrics`, `sklearn.neighbors._ball_tree` and `sklearn.neighbors._kd_tree`.

**Files.** The pickle files, two of a model by name, of the first 10,000 models with the tag `joblib` and then of those
with the tag `sklearn`, in order of downloads, up to 10 MB each. Each candidate is fetched and its bytes are searched for
the names (`functions` in `round6.py`): the two lines of `GLOBAL`, or the strings before a `STACK_GLOBAL`, also inside a
file that joblib compressed with zlib, gzip, bz2, lzma or xz. A file that names one is taken. **No scanner's answer has a
part in this.** The search is over bytes and not opcodes because joblib writes arrays between the opcodes. A file
compressed with lz4 cannot be read this way and is not taken.

**It stops at the first of:** 60 files taken; **3,000 candidates** tried, which includes those over 10 MB;
**3,000,000,000 bytes** read; the end of the lists. At most 5 files of one publisher are taken. `sklearn-read.tsv` lists
every candidate with what it names. A sample of 438 of the 11,252 candidates round 5 left has 22% over 10 MB and a mean
of 0.8 MB for the rest, so 3,000 candidates are about 1.9 GB.

**What counts.** Cause (c) of ROUND-5.md, unchanged: a finding for one of the 12 names, for a call of `newObj` with a
class, or for one of the seven feature selectors.

- **Held:** at least **10 files of distinct content, from at least 5 publishers**, and none flagged for (c).
- **Not held:** one or more flagged for (c), however few files there are.
- **Not measured:** fewer files or publishers, and none flagged.

The report gives the count for each function. A function that no file names is listed as not exercised, and "held" is
said only of the others. Each file taken is checked by its import list; one in which the name turns out to be no import
is listed and not counted. Another cause (`FunctionTransformer`, a name of (b2), a user's own function) is reported as
itself. These files are picked for what they hold, so their share of flagged files is not a rate.

## 4. Malicious files

**4a. The 28 repositories.** The rule is the section "Files: malicious" of [ROUND-5.md](ROUND-5.md), unchanged: the MalHug
repositories whose archive is over 50,000,000 bytes, 30, without the two that were used before. 12.55 GB are fetched
(78.9 to 925.9 MB each). Its number is **malicious model repositories caught**, by a file that the study names, and what
that section says of the set's limits holds. **The criterion: Cigua catches at least as many repositories as modelscan.**
On 28 repositories, many of them copies, meeting it is no proof in general, and a tie is not called a win.

**4b. Round 1's 56 repositories, a check on known files.** B686 waits for it: that no attack of the earlier rounds was
lost. The 56 repositories of round 1's number are fetched again from the same archive (0.21 GB) and scored by Cigua and
`cigua-r5`. A file counts when its SHA-256 is the one in round 1's table, and any other is named. The report lists what
round 1 caught and Cigua now misses, and the four `keras_metadata.pb` repositories that round 1 missed. modelscan's 55
is taken from round 1's table, as the files and its version are the same. **This is shown as a check and never as a
new measurement**, and its number is not added to 4a's. The condition of B686 is met when every repository caught in round 1 is
caught now.

**Handling.** One repository at a time: fetched by range request, checked by its CRC, scored, deleted. A named file that
Cigua misses stays for reading, up to 1 GB of them; past that it is fetched again by its SHA-256. A repository of more
than 2 GB unpacked is not scored and is named.

## Scanners

- `cigua`: built with `make build` at the freeze commit, with the frozen scanner beside it.
- **`cigua-r5`**: round 5's frozen build, commit `c64a6f00`, scanner SHA-256
  `b139beb387db5538a0a849933ef8b47e9b818829470c2a12c8d890cb8b71abf2`. It shows on the same files what changed since round
  5, with an exact McNemar test. A file that `cigua` flags and `cigua-r5` does not is read first, and one that only
  `cigua-r5` flags is read to see that nothing bad now passes.
- picklescan 1.0.5 (directory and file), modelscan 0.8.8, fickling 0.1.13 and ModelAudit 0.3.3, with the packages,
  commands and meaning of "flagged" of [ROUND-4.md](ROUND-4.md), the last two without a network. Hugging Face's own
  verdict is read with `hf_status.py`, for the safe files.

A tool that takes more than 30 minutes on one file is stopped, and that is an error of the tool (`score.py`'s `TIMEOUT`, as
in every round). ModelAudit may meet it on the larger archives of parts 2 and 4; the report gives the count.

### Files read, beside each rate

A tool that cannot read a file cannot raise a false alarm on it, so a rate alone flatters it. For **each tool and each
kind of file**, the report gives beside the tool's rate: the files it gave a **verdict** on (flagged or clean), those it
does **not support**, those it could not read (`unread`, Cigua's failed gate for that reason, which counts as flagged)
and its **errors**. The share of flagged files is given twice, of all files and of the files with a verdict. One limit is
stated with the table: Cigua says "clean" of a file that it has no reader for, so its count of verdicts is an upper
limit; the files its report names as read by no scanner (`CG-SC-011`) are counted and given beside it.

## Hand reading

Round 5 asked that every flagged file be read, and more than 900 that only fickling or ModelAudit flags were read by class
instead. This rule asks for less, and all of it is done before the report is written.

**Read one by one**, a pickle by its opcodes with `pickletools`, a template as text:

1. every file that `cigua`, `cigua-r5`, picklescan or modelscan flags, in any stratum;
2. every template that Cigua says Jinja refuses;
3. every file the Hub calls `unsafe`. One that was deleted is fetched again and read when its SHA-256 is the one scored;
4. every named malicious file that Cigua misses.

**Files that only fickling or ModelAudit flags** are read by the script and in part by hand. `round6.py` lists the imports
of each and marks those that can run code, open a file or reach the network (`RUNS` in the script, fixed at the freeze),
or whose name it could not read. By hand are read:

5. every such file with a marked import;
6. every such file on which ModelAudit has a critical finding, GGUF files apart: the test cuts them, and ModelAudit calls
   the missing tensors critical;
7. a sample of all such files: those whose SHA-256, its first 8 digits taken as a number, divides by 20.

The rest are given as counts by class of finding and are **said to be not read by hand**. On round 5's files the rule
gives 54 files under 1, 83 under 6 and 48 under 7. The report gives, for each of the seven, how many files there were and how
many were read. If one was not, it says which.

For every TorchScript archive, flagged or not, the script writes down the type strings, the members the scanner did not
walk as pickles and those with two names (ROUND-4.md's check), and keeps the pickles; the archive itself is deleted.

## Disk

At most **3 GB** of the round's files are on the disk at one time. The free space is checked before each fetch, and the
run stops cleanly, to go on with `--resume`, when less than **5 GB** would be left. The safe files are scored in batches
of 800 MB, or when 1.5 GB are on the disk, and a file that is not to be read by hand is deleted after its batch. The largest
malicious repository needs about 7.8 GB free to begin: 5 GB, and three times its archive for the archive, its unpacked
copy and its files.

## Known limits

- Safe is an assumption: nobody checked these files, and only those listed under "Hand reading" are read.
- The scanner was changed from round 5's files, and this round's differ from them in rank. A lower rate can come from
  the changes, from the files or from chance; `cigua-r5` on the same files tells the first from the others.
- The TorchScript limit was chosen by size with the names in view, and before anything was fetched. Archives over 300 MB
  are not measured.
- The files of part 3 are found by a search over bytes. It can miss a file that writes a name another way, which makes
  the set smaller and not better.
- The malicious files are of 2024 and before, and many are copies.
- A template is scanned without the tokenizer file beside it.
- The person who runs the test also wrote the scanner.

## Commands

```sh
B=../../../bench/reports
R1=$B/2026-12-20-fresh-model-files
R2=$B/2026-12-20-fresh-model-files-round-2
R3=$B/2026-12-21-fresh-model-files-round-3
R4=$B/2026-12-22-fresh-model-files-round-4
R5=$B/2026-12-28-fresh-model-files-round-5
OLD="seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv"
SEEN="seen-repositories.txt $OLD $R1/malicious.tsv $R5/safe-natural.tsv $R5/safe-quota.tsv"
TOOLS="--cigua BIN --cigua-r5 BIN-c64a6f00 --picklescan CMD --modelscan CMD --fickling CMD --modelaudit CMD"
python3 -I round6.py run FILES seen-templates.sha256 $SEEN -- $TOOLS
python3 -I round6.py tables FILES/round6.tsv $OLD $R5/safe-natural.tsv $R5/safe-quota.tsv \
  --against $R2/safe.tsv seen.sha256 $R1/safe.tsv --against $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv \
  --against $R5/safe-natural.tsv $OLD
python3 -I round6.py held FILES
uv run --no-project --isolated --with-requirements tools-round6.txt python -I round6.py refused FILES/readings.jsonl
python3 -I hf_status.py add FILES/round6.tsv > round6-hf.tsv
python3 -I round6.py malicious FILES-MAL seen.sha256 seen-repositories.txt -- $TOOLS
python3 -I round6.py malicious-tables FILES-MAL/malicious.tsv seen.sha256 seen-repositories.txt
python3 -I round6.py malicious FILES-KNOWN seen.sha256 seen-repositories.txt --known $R1/malicious.tsv \
  -- --cigua BIN --cigua-r5 BIN-c64a6f00
python3 -I round6.py malicious-tables FILES-KNOWN/malicious.tsv seen.sha256 seen-repositories.txt --known $R1/malicious.tsv
```
