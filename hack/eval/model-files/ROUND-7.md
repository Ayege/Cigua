# Fresh-file test, seventh round: is the false alarm rate 0.3%, and do round 6's fixes hold

Written before any file of this round was fetched. The sixth round ([rules](ROUND-6.md),
[report](../../../bench/reports/2026-12-29-fresh-model-files-round-6.md)) found that Cigua flags 5 of 1,126 new safe files
(0.4%, 0.2 to 1.0), and that B689 did not hold. Four causes of its false alarms were then fixed (`a0883492`), so round 6's files
cannot show whether the fixes hold. The release bar for model files is **0.3%**, and 1,126 files are too few to tell 0.3% from
0.4%.

What was read to write these rules: round 6's own output, for the ranks it reached and the candidates it did not read. No file
of this round, and no new listing.

## The parts, each with its own number

| Part | Its number | Is it a rate? |
|---|---|---|
| 1. Natural stratum | safe files flagged | **Yes, the headline** |
| 2. Files that name one of the 12 functions (B689) | files flagged for one of them | No: held, not held, or not measured |
| 3. Round 1's 56 malicious repositories again | attacks lost | No: a check on known files |

None is quoted in the place of another, and none is added to another. Where this file says nothing, the rule of
[ROUND-6.md](ROUND-6.md) holds, unchanged.

## Rules

1. The scanner is frozen before any file is fetched. The commit and the SHA-256 of `plugins/pickle-scanner/scanner.py` are
   written here, in a commit that changes only this file:

   > Frozen: commit `752598a6b40594df1cc1a4ce2e6ee6c87dc4e026`, with `plugins/pickle-scanner/scanner.py` of SHA-256
   > `240aa5fe88379cf927d79573d219677a2433edd8067520fa6c01d6e45263cc3f`, on 2026-12-29 14:49. No file had been fetched.

2. The files are scored once. A flagged file does not change the scanner and then the number. If the aim is missed, that is the
   result, and no files are drawn to replace these.
3. A run that stops goes on from where it stopped. If a script fails, the fix and what it touched are named in the report.

**Left out, as seen before:** gated models; every repository in `seen-repositories.txt` and in the tables of rounds 1 to 6; every
file whose SHA-256 is in `seen.sha256` or in those tables; every chat template whose digest is in `seen-templates.sha256`.

## 1. The natural stratum: the false alarm rate

Round 6's draw, with **three times** the count of each kind, so that the mix of kinds is the same, from new ranks. The highest
ranks round 6 tried, kept or left out, were 183,463 in the general list and 26,376 among the models with a GGUF file. This
round begins at the next.

| Kind | Taken from | At most |
|---|---|---|
| Files with the extension of a pickle, two of a model, 750 `training_args.bin` | models ranked 183,464 to 300,000 by downloads | 2,100 |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, one of a model | the same | 300 |
| `chat_template.jinja`, or else `tokenizer_config.json` with a template in it | the same | 600 |
| GGUF files, the first by name of a model | models ranked 26,377 to 45,000 among those that have one | 450 |

Sizes are round 6's: files up to 10 MB, and of a GGUF file its metadata and 1 MB after it. If a range runs out before its count
is full, the round has fewer files, and the report says so. The ranking moves from day to day, so a model may stand on the
other side of a limit than it did in round 6; what was used is left out by name and by content, not by rank.

**The number:** safe files flagged, each content once, with a Wilson 95% interval, for Cigua and each other tool. The aim is
**at most 3 in 1,000**, and the report answers two questions apart:

- does the **point estimate** meet it? With 3,400 files that is 10 flagged or fewer.
- does the **upper limit** of the interval meet it? That is 3 flagged or fewer.

The first is what the bar asks. "At most 0.3%" without a qualifier is said only when both are met. With the point estimate
alone, the report says that the rate measured is at most 0.3% and gives the upper limit in the same sentence.

**Beside earlier rounds:** rounds 2, 3, 5 and 6 (12 of 1,042, 13 of 1,050, 12 of 1,094, 5 of 1,126), each and pooled, with
Fisher's exact test, two-sided. "Lower" is said only when p < 0.05, else "may be chance". The number of this round is never
pooled with round 6's to meet the aim. When a flagged file holds an attack, the report says so and gives a second number without it.

A template that Jinja provably refuses is medium and not counted as flagged; round 6's rule for these holds, whole.

## 2. Files that name one of scikit-learn's functions (B689)

The 12 functions, the search over bytes, the limit of 10 MB, 60 files and 5 of a publisher are round 6's. The candidates are the
rest of the same two lists (`joblib`, then `sklearn`): the files that round 6 read are in its `sklearn-read.tsv` and are left
out. Round 6 read 3,000 of 10,574 and found 12 files, so about 30 may be left. The lists are read to their end, or until
60 files are taken or 10,000,000,000 bytes read. No scanner's answer has a part in this.

- **Held:** at least **10 files of distinct content, from at least 5 publishers**, and none flagged for cause (c) of ROUND-5.md
  (a finding for one of the 12 names, for a call of `newObj` with a class, or for one of the seven feature selectors).
- **Not held:** one or more flagged for (c), however few files there are.
- **Not measured:** fewer files or publishers, and none flagged.

A function that no file names is listed as not exercised, and "held" is said only of the others. A file flagged for another cause is
reported as itself. The share of these files that is flagged is not a rate.

## 3. No attack lost: a check on known files

Round 6's fixes let more through: larger TorchScript source, more class names, a debug pickle beside its source, dill's
built-in types. Round 1's 56 malicious repositories are fetched again and scored by Cigua and `cigua-r6`, as in round 6's part 4b. The
check is passed when every repository caught in round 1 is caught now. **It is a check and never a new measurement.**

## Not measured in this round

- **TorchScript archives.** Round 6 read every one the tag list has up to 300 MB, so there are no new ones to draw. Its three
  false alarms there were fixed, and that fix is seen only in archives that the natural draw happens to hold.
- **The 28 large malicious repositories of round 6.** They are not new any more, and need more free disk than this Mac has.

## Scanners

- `cigua`: built with `make build` at the freeze commit, with the frozen scanner beside it.
- **`cigua-r6`**: round 6's frozen build, commit `b45109de`, scanner SHA-256
  `53acc13bef6ee4e3ca7bf19f346a118a983196bfd344aeb183c51d4fb15d37ad`. It shows on the same files what the fixes changed, with an
  exact McNemar test.
- picklescan 1.0.5 (directory and file) and modelscan 0.8.8, as in round 6. Hugging Face's own verdict is read with
  `hf_status.py`.
- **fickling and ModelAudit are left out.** They flagged 212 and 702 of round 6's 1,126 safe files, so three times the files
  would not change what is known of them, and they take most of the time. The report quotes no new number for them.

"Files read, beside each rate" is round 6's rule.

## Hand reading

Read one by one before the report is written, a pickle by its opcodes with `pickletools`, a template as text:

1. every file that `cigua`, `cigua-r6`, picklescan or modelscan flags, in either stratum;
2. every template that Cigua says Jinja refuses;
3. every file the Hub calls `unsafe`, fetched again when it was deleted, and read when its SHA-256 is the one scored;
4. every named file of part 3 that round 1 caught and Cigua now misses.

A file that only `cigua-r6` flags is read to see that nothing bad now passes. The report gives, for each of the four, how many
files there were and how many were read.

## Disk

Round 6's rule: the space is checked before each fetch, and the run stops cleanly, to go on with `--resume`, when less than
**5 GB** would be left. The files are scored in batches of 800 MB, and a file that is not to be read is deleted after its batch.

## Known limits

- Safe is an assumption: nobody checked these files, and only those listed under "Hand reading" are read.
- The models are less popular than round 6's, by rank, and may differ from them in other ways. `cigua-r6` on the same files tells
  the fixes from the files.
- Files over 10 MB are not in the natural stratum: in round 6 more candidates were left out for that than were kept.
- The search of part 2 can miss a file that writes a name another way, which makes the set smaller and not better.
- The person who runs the test also wrote the scanner.

## Commands

```sh
B=../../../bench/reports
R1=$B/2026-12-20-fresh-model-files
R2=$B/2026-12-20-fresh-model-files-round-2
R3=$B/2026-12-21-fresh-model-files-round-3
R4=$B/2026-12-22-fresh-model-files-round-4
R5=$B/2026-12-28-fresh-model-files-round-5
R6=$B/2026-12-29-fresh-model-files-round-6
OLD="seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv"
NEW="$R5/safe-natural.tsv $R5/safe-quota.tsv $R6/safe-natural.tsv $R6/safe-torchscript.tsv $R6/safe-sklearn.tsv"
SEEN="seen-repositories.txt $OLD $R1/malicious.tsv $R6/malicious.tsv $NEW"
TOOLS="--cigua BIN --cigua-r6 BIN-b45109de --picklescan CMD --modelscan CMD"
python3 -I round7.py run FILES seen-templates.sha256 $R6/sklearn-read.tsv $SEEN -- $TOOLS
python3 -I round7.py tables FILES/round7.tsv $OLD $NEW \
  --against $R2/safe.tsv seen.sha256 $R1/safe.tsv --against $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv \
  --against $R5/safe-natural.tsv $OLD --against $R6/safe-natural.tsv $OLD $R5/safe-natural.tsv $R5/safe-quota.tsv
python3 -I round7.py held FILES
uv run --no-project --isolated --with-requirements tools-round6.txt python -I round7.py refused FILES/readings.jsonl
python3 -I hf_status.py add FILES/round7.tsv > round7-hf.tsv
python3 -I round7.py malicious FILES-KNOWN seen.sha256 seen-repositories.txt --known $R1/malicious.tsv \
  -- --cigua BIN --cigua-r6 BIN-b45109de
python3 -I round7.py malicious-tables FILES-KNOWN/malicious.tsv seen.sha256 seen-repositories.txt --known $R1/malicious.tsv
```
