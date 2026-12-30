# Fresh-file test, ninth round: a template that walks a tool's own schema, and the limit of the false alarm rate

Written and committed before the scanner was changed for this round, and before any file of it was fetched. The eighth round
([rules](ROUND-8.md), [report](../../../bench/reports/2026-12-30-fresh-model-files-round-8.md)) found that Cigua flags 9 of 3,287
new files (0.27%, 0.14 to 0.52): the point estimate meets the release bar of **0.3%** by one file, the upper limit does not.
The 9 by cause: 2 attacks (right, kept), 4 chat templates that look up a table by a key the reader cannot follow (B682), 2 saved
`datasets.arrow_dataset.Dataset` objects, 1 part of a split zip, which cannot be read (kept: it fails closed).

What may be changed before the freeze, on development data only (the flagged files of rounds 3 to 8, all seen):

- **Chat templates (B682).** The reader already reads a lookup as a value of the conversation when it can show that the key holds
  no text of the template. The four templates fail because it cannot show it, and not because the template builds a name. A
  change is allowed only if the reader stays an over-approximation of what the template can reach: a key that may hold text of
  the template that the reader does not compute still fails closed.
- **`Dataset`.** The class goes on the safe list only if the library's source shows that loading it runs nothing but the building
  of data.

If no sound change is found, the flags stay, and no fresh set is drawn.

## The parts, each with its own number

| Part | Its number | Is it a rate? |
|---|---|---|
| 1. Natural stratum | files flagged | **Yes, the headline** |
| 2. Templates of part 1 that round 8's scanner cannot follow | how many this one still flags | No |
| 3. The 56 malicious repositories of round 1 and the 28 of round 6 again | attacks lost | No: a check on known files |
| 4. The abuse templates, written before the change | templates that pass the gate | No: a check on templates made for it |

None is quoted in the place of another, and none is added to another. Where this file says nothing, the rule of
[ROUND-8.md](ROUND-8.md) holds, unchanged, and where that says nothing, those it names.

## Rules

1. The scanner is frozen before any file is fetched. The commit and the SHA-256 of `plugins/pickle-scanner/scanner.py` are
   written here, in a commit that changes only this file:

   > Frozen: commit `6671a74fbdb5e624342e1793b0a377bbd62de936`, with `plugins/pickle-scanner/scanner.py` of SHA-256
   > `bb88e678d33fb2a50be5a24018c4ab3b64285a87ae7d08045fbb6202e5586055`, on 2026-12-30 13:52 UTC. No file of this round had
   > been fetched. `hack/safelist/generate.py check` passes at that commit, and all scanners ran on six made-up files first.

2. The files are scored once. A flagged file does not change the scanner and then the number. If the aim is missed, that is the
   result, and no files are drawn to replace these.
3. A run that stops goes on from where it stopped. If a script fails, the fix and what it touched are named in the report.

**Left out, as seen before:** gated models; every repository in `seen-repositories.txt` and in the tables of rounds 1 to 8; every
file whose SHA-256 is in `seen.sha256` or in those tables; every chat template whose digest is in `seen-templates.sha256`.

## 1. The natural stratum: the false alarm rate

Round 8's draw with the same counts, from new ranks. The highest rank of a model round 8 used was 308,885 in the general list;
its range of GGUF models was read to the end, 65,000. This round begins at the next.

| Kind | Taken from | At most |
|---|---|---|
| Files with the extension of a pickle, two of a model, 750 `training_args.bin` | models ranked 308,886 to 430,000 by downloads | 2,100 |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, one of a model | the same | 300 |
| `chat_template.jinja`, or else `tokenizer_config.json` with a template in it | the same | 600 |
| GGUF files, the first by name of a model | models ranked 65,001 to 95,000 among those that have one | 450 |

**The number:** files flagged, each content once, with a Wilson 95% interval, for Cigua, picklescan and modelscan on the same
files. The aim is **at most 3 in 1,000** for the point estimate, and the report gives the upper limit beside it and says whether
that is under 0.3% too (with 3,400 files, 3 flagged or fewer). "At most 0.3%" without a qualifier is said only when both are met.
Not counted, as in round 8: a template that Jinja itself refuses (medium), which the report lists with the number it would
give if counted.

**When a file holds an attack**, round 8's rule: the headline counts it, a second number leaves it out for every tool, and an
attack that Cigua does not flag is a miss, reported beside the headline.

**Beside earlier rounds:** rounds 2, 3, 5, 6, 7 and 8, each and pooled, with Fisher's exact test, two-sided. "Lower" is said only
when p < 0.05, else "may be chance". The number of this round is never pooled with an earlier one to meet the aim.

## 2. Templates that round 8's scanner cannot follow

`cigua-r8` shows on the same files which templates the change is about: those it reports high for a name built in a way it does
not compute. The report gives how many there are and how many of them this scanner still reports, and every one that now passes
is read by hand, to see that nothing bad passes. Fewer than 3 such templates of 3 publishers is reported as **not measured**.

## 3. No attack lost: a check on known files

The 56 malicious repositories of round 1 and the 28 of round 6 are fetched again and scored by Cigua and `cigua-r8`. The check
is passed when every repository of both sets is caught. **It is a check and never a new measurement.** Every attack in the
scanner's own tests must be found too.

## 4. The abuse templates

`ComputedNameAbuseTest` in `plugins/pickle-scanner/test_scanner.py`, committed with this file and before the change. Each
template tries to use a lookup shaped like a walk through a schema to read `__class__`: a built key in a table of the
conversation, a loop variable set again, shadowed or read outside its loop, a list or a dict the template made in the place of
the schema, a test that proves nothing about the lookup after it, a table the template sets again, a key kept in a namespace, a
name made of the conversation's text by a filter, a schema field named as a method. A second test renders each one with the real
Jinja and shows that it reads the attribute, so none is a harmless template. **Every one must stay high or critical.** Templates
may be added after the change, and none may be removed or weakened.

## Scanners

- `cigua`: built with `make build` at the freeze commit, with the frozen scanner beside it.
- **`cigua-r8`**: round 8's frozen build, commit `2e9d161a`, scanner SHA-256
  `63abbebff305c6d1e9234231a3b5db74d57d2578072adc08a4ee46bd3837a348`. It shows on the same files what the changes did, with
  an exact McNemar test.
- picklescan 1.0.5 (directory and file) and modelscan 0.8.8, as in round 8. Hugging Face's own verdict is read with
  `hf_status.py`.

## Hand reading

Round 8's four classes, with `cigua-r8` in the place of `cigua-r7`, and a fifth: every template of part 2 that now passes.

## Disk

Round 8's rule: the run stops cleanly, to go on with `--resume`, when less than **5 GB** would be left.

## Known limits

Those of round 8, with these ranks: the models are less popular again, `cigua-r8` on the same files tells the changes from the
files, and the person who runs the test also wrote the scanner and the abuse templates.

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
R8=$B/2026-12-30-fresh-model-files-round-8
OLD="seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv $R4/safe.tsv"
MID="$R5/safe-natural.tsv $R5/safe-quota.tsv"
NEW="$MID $R6/safe-natural.tsv $R6/safe-torchscript.tsv $R6/safe-sklearn.tsv"
LAST="$R7/safe-natural.tsv $R7/safe-sklearn.tsv"
SEEN="seen-repositories.txt $OLD $R1/malicious.tsv $R6/malicious.tsv $NEW $LAST $R8/safe-natural.tsv"
TOOLS="--cigua BIN --cigua-r8 BIN-2e9d161a --picklescan CMD --modelscan CMD"
python3 -I round9.py run FILES seen-templates.sha256 $SEEN -- $TOOLS
python3 -I round9.py tables FILES/round9.tsv $OLD $NEW $LAST $R8/safe-natural.tsv \
  --against $R2/safe.tsv seen.sha256 $R1/safe.tsv --against $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv \
  --against $R5/safe-natural.tsv $OLD --against $R6/safe-natural.tsv $OLD $MID \
  --against $R7/safe-natural.tsv $OLD $NEW --against $R8/safe-natural.tsv $OLD $NEW $LAST
python3 -I round9.py held FILES
uv run --no-project --isolated --with-requirements tools-round6.txt python -I round9.py refused FILES/readings.jsonl
python3 -I hf_status.py add FILES/round9.tsv > round9-hf.tsv
for K in $R1 $R6; do
  python3 -I round9.py malicious FILES-KNOWN seen.sha256 seen-repositories.txt --known $K/malicious.tsv \
    -- --cigua BIN --cigua-r8 BIN-2e9d161a
  python3 -I round9.py malicious-tables FILES-KNOWN/malicious.tsv seen.sha256 seen-repositories.txt --known $K/malicious.tsv
done
```
