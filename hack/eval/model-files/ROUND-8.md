# Fresh-file test, eighth round: is the false alarm rate 0.3%, and does the fix for `typing.Any` hold

Written before any file of this round was fetched. The seventh round ([rules](ROUND-7.md),
[report](../../../bench/reports/2026-12-29-fresh-model-files-round-7.md)) found that Cigua flags 16 of 3,394 new files
(0.5%, 0.3 to 0.8), 14 of 3,391 without three files that hold an attack, and missed the release bar of **0.3%**. The causes of
11 of the 14 were then fixed, so its files cannot show whether the fixes hold:

- `typing.Any`, a name with no behaviour that caused 5 of the 14 false alarms, passes when a pickle only names it. A pickle
  that calls it, makes an object of it, sets its attributes or hands it to a call is still reported.
- `getattr` of the method `forward` of the class `Detect`, which a YOLO pose model keeps (2), passes while nothing calls the
  result. The names `FrozenDict` of diffusers, and `xrange` and `_reconstruct` as Python 2 and an old numpy wrote them, are on
  the exact safe list (2). A safetensors header with no byte after it is medium (1). An archive is read up to 50,000 members, not
  10,000 (1).
- A TensorFlow graph that holds `ImmutableConst` is high: round 7 held an attack that reads a file with it, and Cigua missed it.

The other 3 are chat templates and stay flagged: 2 that walk a tool's `$ref` and reorder a call by its schema, 1 with a table of
word weights (B682). **Most of these causes were seen in one or two files, so new files will bring others**, and round 7's files
say nothing about how many. With a true rate of 0.2% a round of this size meets the aim about 9 times in 10, with 0.3% about 6.

What was read to write these rules: round 7's own output, for the ranks it reached. No file of this round, and no new listing.

## The parts, each with its own number

| Part | Its number | Is it a rate? |
|---|---|---|
| 1. Natural stratum | files flagged | **Yes, the headline** |
| 2. Files of part 1 that name `typing.Any` | files flagged for it | No: held, not held, or not measured |
| 3. Round 1's 56 malicious repositories again | attacks lost | No: a check on known files |

None is quoted in the place of another, and none is added to another. Where this file says nothing, the rule of
[ROUND-7.md](ROUND-7.md) holds, unchanged, and where that says nothing, [ROUND-6.md](ROUND-6.md)'s.

## Rules

1. The scanner is frozen before any file is fetched. The commit and the SHA-256 of `plugins/pickle-scanner/scanner.py` are
   written here, in a commit that changes only this file:

   > Frozen: commit `2e9d161a1e9b964d9ade0b8fa893f3640c84189d`, with `plugins/pickle-scanner/scanner.py` of SHA-256
   > `63abbebff305c6d1e9234231a3b5db74d57d2578072adc08a4ee46bd3837a348`, on 2026-12-30 05:07 UTC. No file had been
   > fetched. `hack/safelist/generate.py check` passes at that commit, and all scanners ran on six made-up files first.

2. The files are scored once. A flagged file does not change the scanner and then the number. If the aim is missed, that is the
   result, and no files are drawn to replace these.
3. A run that stops goes on from where it stopped. If a script fails, the fix and what it touched are named in the report.

**Left out, as seen before:** gated models; every repository in `seen-repositories.txt` and in the tables of rounds 1 to 7; every
file whose SHA-256 is in `seen.sha256` or in those tables; every chat template whose digest is in `seen-templates.sha256`.

## 1. The natural stratum: the false alarm rate

Round 7's draw with the same counts, from new ranks. The highest ranks round 7 tried, kept or left out, were 241,548 in the
general list and 45,000, the end of its range, among the models with a GGUF file. This round begins at the next.

| Kind | Taken from | At most |
|---|---|---|
| Files with the extension of a pickle, two of a model, 750 `training_args.bin` | models ranked 241,549 to 360,000 by downloads | 2,100 |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, one of a model | the same | 300 |
| `chat_template.jinja`, or else `tokenizer_config.json` with a template in it | the same | 600 |
| GGUF files, the first by name of a model | models ranked 45,001 to 65,000 among those that have one | 450 |

Sizes, a range that runs out and a ranking that moves: round 7's rules.

**The number:** files flagged, each content once, with a Wilson 95% interval, for Cigua and each other tool. The aim is **at
most 3 in 1,000**, and as in round 7 the report answers two questions apart: does the **point estimate** meet it (with 3,400
files, 10 flagged or fewer), and does the **upper limit** (3 flagged or fewer). "At most 0.3%" without a qualifier is said only
when both are met.

**When a file holds an attack**, the headline still counts it, as in round 7, and the aim is judged on the headline. The
report gives a second number without such files, for every tool, and says for each attack which tools flag it. **An attack that Cigua
does not flag is reported as a miss beside the headline**, however it was found.

**Beside earlier rounds:** rounds 2, 3, 5, 6 and 7 (12 of 1,042, 13 of 1,050, 12 of 1,094, 5 of 1,126, 16 of 3,394), each and
pooled, with Fisher's exact test, two-sided. "Lower" is said only when p < 0.05, else "may be chance". The number of this round is
never pooled with an earlier one to meet the aim.

## 2. Files that name `typing.Any`

No file is drawn for this. The scanner of round 7 reports `typing.Any` in every pickle that names it, so `cigua-r7` shows
which files of part 1 exercise the fix. Round 7 had 5 such files of 4 publishers.

- **Held:** at least **3 files of distinct content, from at least 3 publishers**, and Cigua reports `typing.Any` in none.
- **Not held:** Cigua reports it in one or more. A file that calls it, or hands it to a call, is read by hand before the report
  says whether that is the fault of the fix.
- **Not measured:** fewer files or publishers, and none reported.

## 3. No attack lost: a check on known files

Round 1's 56 malicious repositories are fetched again and scored by Cigua and `cigua-r7`, as in round 7's part 3. The check is
passed when every repository caught in round 7 is caught now. **It is a check and never a new measurement.**

## Not measured in this round

- **scikit-learn's own functions (B689) and TorchScript archives (B685).** Rounds 6 and 7 read every candidate of their lists.
- **`ImmutableConst` as a detection.** It was written from the one sample known. The draw can show a false alarm of it, not how
  many attacks it finds; the report says how many TensorFlow graphs the draw held.

## Scanners

- `cigua`: built with `make build` at the freeze commit, with the frozen scanner beside it.
- **`cigua-r7`**: round 7's frozen build, commit `752598a6`, scanner SHA-256
  `240aa5fe88379cf927d79573d219677a2433edd8067520fa6c01d6e45263cc3f`. It shows on the same files what the changes did, with
  an exact McNemar test.
- picklescan 1.0.5 (directory and file) and modelscan 0.8.8, as in round 7. Hugging Face's own verdict is read with
  `hf_status.py`.

"Files read, beside each rate" is round 6's rule.

## Hand reading

Read one by one before the report is written, a pickle by its opcodes with `pickletools`, a template as text:

1. every file that `cigua`, `cigua-r7`, picklescan or modelscan flags;
2. every template that Cigua says Jinja refuses;
3. every file the Hub calls `unsafe`, fetched again when it was deleted, and read when its SHA-256 is the one scored;
4. every named file of part 3 that round 1 caught and Cigua now misses.

A file that only `cigua-r7` flags is read to see that nothing bad now passes. The report gives, for each of the four, how many
files there were and how many were read.

## Disk

Round 7's rule: the run stops cleanly, to go on with `--resume`, when less than **5 GB** would be left.

## Known limits

- Safe is an assumption: nobody checked these files, and only those listed under "Hand reading" are read. Round 7 held an attack
  that only the Hub flagged; one that no scanner flags would be counted as a safe file.
- The models are less popular than round 7's, by rank, and may differ from them in other ways. `cigua-r7` on the same files tells
  the changes from the files.
- Files over 10 MB are not in the natural stratum.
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
R7=$B/2026-12-29-fresh-model-files-round-7
OLD="seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv"
MID="$R5/safe-natural.tsv $R5/safe-quota.tsv"
NEW="$MID $R6/safe-natural.tsv $R6/safe-torchscript.tsv $R6/safe-sklearn.tsv"
LAST="$R7/safe-natural.tsv $R7/safe-sklearn.tsv"
SEEN="seen-repositories.txt $OLD $R1/malicious.tsv $R6/malicious.tsv $NEW $LAST"
TOOLS="--cigua BIN --cigua-r7 BIN-752598a6 --picklescan CMD --modelscan CMD"
python3 -I round8.py run FILES seen-templates.sha256 $SEEN -- $TOOLS
python3 -I round8.py tables FILES/round8.tsv $OLD $NEW $LAST \
  --against $R2/safe.tsv seen.sha256 $R1/safe.tsv --against $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv \
  --against $R5/safe-natural.tsv $OLD --against $R6/safe-natural.tsv $OLD $MID \
  --against $R7/safe-natural.tsv $OLD $NEW
python3 -I round8.py held FILES
uv run --no-project --isolated --with-requirements tools-round6.txt python -I round8.py refused FILES/readings.jsonl
python3 -I hf_status.py add FILES/round8.tsv > round8-hf.tsv
python3 -I round8.py malicious FILES-KNOWN seen.sha256 seen-repositories.txt --known $R1/malicious.tsv \
  -- --cigua BIN --cigua-r7 BIN-752598a6
python3 -I round8.py malicious-tables FILES-KNOWN/malicious.tsv seen.sha256 seen-repositories.txt --known $R1/malicious.tsv
```
