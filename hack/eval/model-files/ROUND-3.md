# Fresh-file test, third round: safe files

Written before the files were downloaded. The second round
([rules](ROUND-2.md), [report](../../../bench/reports/2026-12-20-fresh-model-files-round-2.md))
found that Cigua flags 12 of 1,042 new safe files (1.2%), where picklescan
and modelscan flag 3. Three changes to the scanner were then made from those
files: names that are safe (PyTorch's quantization schemes and new dtype
constants, SciPy's `OptimizeResult`), enum members written with `getattr`,
and the code after the first NumPy array of a joblib file (B666). They were
written from those files, so those files cannot show whether they hold. This
round answers that, once, on files nobody has looked at. It holds no
malicious files, so it says nothing about what Cigua catches: that number
stays the one of the first round.

## The number to quote

**Safe files flagged**, of all safe files of this round, each content once.
`round3.py tables` prints it under HEADLINE, with a Wilson 95% interval,
beside picklescan 1.0.5, modelscan 0.8.8 and, on the files its answer is
about, Hugging Face's own verdict. The same for the files that hold a pickle
and for those that hold a chat template are given beside it. The target in
the backlog is at most 1 in 100.

Whether the false alarms went down is answered in two ways, both fixed now:

1. **Against round 2.** The share of this round beside round 2's 12 of 1,042,
   with Fisher's exact test, two-sided (`round3.py tables --against`). The
   report calls it lower only when p < 0.05; otherwise it says that the
   difference may be chance. The two sets are different files from models of
   other ranks, so this mixes the fixes with the change of set.
2. **On the same files.** The scanner of round 2 (commit `697b41bf`, scanner
   SHA-256 `a142dd99…`) is run on every file as a further column,
   `cigua-r2`, and compared with the frozen scanner by an exact McNemar test.
   That shows what the fixes changed on new files. It is not the number to
   quote.

## Rules

1. The scanner is frozen first: commit `0906060cff846191aadb23a20777a54ab64a9168`,
   `plugins/pickle-scanner/scanner.py` with SHA-256
   `ceacd39d1a3895b5b975c3cb9892c640974cc1eacfe3fdf2fb93e5c5592bfbf1`. The
   commits of this round after it change only `hack/eval/model-files/` and
   documents.
2. The files are scored one time, and the result is published whatever it is.
3. Nothing is changed in the scanner between the freeze and the report. A
   false alarm found here is fixed afterwards, and the report says so beside
   the unchanged number.
4. These files are then known files: their repositories go to
   `seen-repositories.txt`, their chat templates to `seen-templates.sha256`,
   and their table, with every SHA-256, to the report's data.

What may be repeated or corrected:

- A run that stops before any file is scored (the listing could not be read,
  a tool does not start) is begun again.
- A run that stops later for a reason outside the scanners (network, disk)
  goes on with `round3.py run --resume`. The batches already scored keep
  their score and are not scored again. The run goes on from the candidates
  not yet tried, in the same list (`jobs.json`). A file that was fetched but
  not yet scored when the run stopped is fetched again; a batch whose scoring
  did not finish is scored again, and the report says so.
- A fault in the scripts that stops a run or misreads a tool's answer may be
  corrected. The report names each case. The rules for which files are taken
  and how they are counted are not changed.

## Files

Files of models on Hugging Face in order of downloads, without gated models
and without every repository a file was taken from before: the first round
(its tables of safe and of malicious files), the second round, the
comparison of 2026-12-19, and `seen-repositories.txt`. Nothing is ever
loaded, and each file lies alone in a directory.

| Kind | Taken from | At most |
|---|---|---|
| Files with the extension of a pickle, two of a model, 250 `training_args.bin` | models ranked 40,001 to 100,000 | 700 |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, one of a model | the same | 100 |
| `chat_template.jinja`, or else `tokenizer_config.json` with a template in it | the same | 200 |
| GGUF files, the first by name of a model | the models ranked 5,001 to 10,000 among those that have one | 150 |

Round 2 listed the first 40,000 models (and the first 5,000 that have a GGUF
file), and its quotas were full before the end of those lists. The ranges of
this round start where round 2's ended, so no model of this round was in
round 2's ranges. Ranks move from day to day, so round 2's repositories are
also left out by name. The ranges are wider than round 2's (60,000 models,
against its 32,000 for pickles), because less popular models hold fewer
files. If a range runs out before its quota is full, the round has fewer
files of that kind, and the report says so; the range is not widened.

The counts are those of round 2. The disk on which this round runs is shared
with other work (about 6 GB were free when the round was planned), and the
downloads may take at most about 1.5 GB of it at one time. That limits the
files on disk at once, not their number: the files are fetched and scored in batches (below), and a file that
no scanner flags is deleted when its batch is scored. Round 2's files came to
2.0 GB, so this round's take about three batches. Keeping the counts keeps the
intervals as narrow as round 2's, so the two rounds can be compared.

Files are up to 10 MB. Of a GGUF file the first 10 MB are fetched, and what is
kept is its metadata and 1 MB after it; a file whose metadata is longer is
left out. The other rules are round 2's: a template or a GGUF file counts only
when it holds a chat template whose text was not seen before, and less popular
models are less sure to be safe.

**Templates seen before** (`seen-templates.sha256`) are those of round 2's
list, the scanner's tests at the frozen commit, and, added before this
round's files are fetched, the templates of round 2. Copies of round 2's 200 template
files are on this machine; each is used only when its SHA-256 is the one in
round 2's table. Its 150 GGUF files are not. `round3.py known-gguf` fetches
their first 10 MB again, at the revision round 2 scored, cuts them as round 2
did, and uses a file only when its SHA-256 is the one in round 2's table. This
is the only download before this round's files, and only the templates are
read from it. A GGUF file of round 2 that cannot be fetched again with the
same bytes is named in the report; a template of it can then count here.

## Batches

`round3.py run` fetches the files in the order of the rule. When the files on
disk reach 800 MB, `score.py` scores the files of the batch with every
scanner, the batch's table is written, and every file of the batch that no
scanner flagged is deleted. Its row keeps its revision and SHA-256. A flagged
file is kept for the reading. The free space is read before the first batch
and after each one; under 2 GiB the run stops, and goes on with `--resume`
when there is room again.

## Scanners

Cigua, built with `make build` at this round's branch, with the frozen scanner
beside it as `bin/cigua-pickle-scanner`; picklescan 1.0.5 and modelscan 0.8.8,
with the same extras and the same versions of every package as in the first
round (its `tools.txt`), in a virtual environment made by uv; and `cigua-r2`,
Cigua built at `697b41bf` with that commit's scanner. `score.py` runs them
with the commands and the meaning of "flagged" that the first protocol gives.
picklescan and modelscan do not read chat templates or GGUF files, so their
answer on those files is no measure of them.

## Hand reading

Every file that any scanner flags (Cigua, `cigua-r2`, picklescan or
modelscan) is read by hand: a pickle opcode by opcode with `pickletools`,
which runs nothing, a template as text. A file the Hub flags and no scanner
here flags is fetched again at its revision for the reading, and read only
when its SHA-256 is the one scored. When a file holds an attack, the report
says so and gives a second number without it. The first one stays the number
to quote.

## Hugging Face's own verdict

Read as in round 2 ([its rules](ROUND-2.md#hugging-faces-own-verdict)), with
`hf_status.py`, after every batch is scored: the columns `hf` (the level
`unsafe`, the one to quote) and `hf-any`, counted only where the file of the
current revision holds the scored bytes, and the tables made on every row
and on the rows with an answer. Its limits are the ones written there.

## Known limits

- Safe is an assumption: nobody checked these files, and only the flagged
  ones are read.
- These models are less popular than those of rounds 1 and 2, so their files
  are less sure to be safe, and less like the files Cigua's list of safe names
  was built from. A rate here may be higher than it would be on popular
  models.
- The set is not round 2's, so a change against round 2 is the fixes and the
  change of set together. The column `cigua-r2` separates them.
- A template is scanned without the tokenizer file that lies beside it, so the
  scanner does not know the special tokens. It is stricter then.
- Files over 10 MB are not in the set, GGUF files apart.
- A file no scanner flags is deleted after its batch. A later question about
  it needs it fetched again; its revision and SHA-256 are kept for that.
- The person who runs the test also wrote the scanner.

## Commands

```sh
R1=../../../bench/reports/2026-12-20-fresh-model-files
R2=../../../bench/reports/2026-12-20-fresh-model-files-round-2
python3 -I round3.py known-gguf $R2/safe.tsv > round2-gguf.sha256
python3 -I round2.py known ROUND-2-FILES > round2-known.sha256   # the template files of round 2, and the tests
sort -u seen-templates.sha256 round2-known.sha256 round2-gguf.sha256 > seen-templates.new
python3 -I round3.py run FILES seen-templates.sha256 $R1/safe.tsv $R1/malicious.tsv $R2/safe.tsv \
  ../../../bench/reports/2026-12-19-outside-files-popular.tsv seen-repositories.txt \
  -- --cigua BIN --cigua-r2 BIN-697b41bf --picklescan CMD --modelscan CMD
python3 -I round3.py tables FILES/round3.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv \
  --against $R2/safe.tsv seen.sha256 $R1/safe.tsv
python3 -I hf_status.py add FILES/round3.tsv > round3-hf.tsv
python3 -I hf_status.py same round3-hf.tsv > round3-same.tsv
python3 -I round3.py tables round3-hf.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv \
  --against $R2/safe-hf.tsv seen.sha256 $R1/safe.tsv
python3 -I round3.py tables round3-same.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv \
  --against $R2/safe-same.tsv seen.sha256 $R1/safe.tsv
```
