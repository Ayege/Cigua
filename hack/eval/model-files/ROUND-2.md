# Fresh-file test, second round: safe files

Written before the files were downloaded. The first round
([protocol](PROTOCOL.md), [report](../../../bench/reports/2026-12-20-fresh-model-files.md))
found that Cigua fails 8 of 245 safe pickles and 14 of 58 safe GGUF files.
Cigua was then changed on those files, so they cannot show whether it raises
fewer false alarms on others. This round answers that, once, on files nobody
has looked at. It holds no malicious files, so it says nothing about what
Cigua catches: that number stays the one of the first round.

## The number to quote

**Safe files flagged**, of all safe files of this round, each content once.
`round2.py tables` prints it under HEADLINE, with a Wilson 95% interval. The
same for the files that hold a pickle and for those that hold a chat template
are given beside it. The target in the backlog is at most 1 in 100.

## Rules

1. The scanner is frozen first: commit `697b41bf2b424d19c65e370f5fcc62958b8aa0a6`,
   `plugins/pickle-scanner/scanner.py` with SHA-256
   `a142dd9948e0ce1990fd5ac7a52151cb610d1be484d1feac37bb07ed1833eb6d`.
2. The files are scored one time, and the result is published whatever it is.
3. Nothing is changed in the scanner between the freeze and the report. A
   false alarm found here is fixed afterwards, and the report says so beside
   the unchanged number.
4. These files are then known files.

What may be repeated or corrected is what the first protocol allows: a run
that stops for a reason outside the scanners, and a fault in the scripts.

## Files

Files of models on Hugging Face in order of downloads, without gated models
and without every repository a file was taken from before (the first round and
the comparison of 2026-12-19). Nothing is ever loaded, and each file lies
alone in a directory.

| Kind | Taken from | At most |
|---|---|---|
| Files with the extension of a pickle, two of a model, 250 `training_args.bin` | models after the first 8,000, up to 40,000 | 700 |
| ONNX, HDF5, Keras, TensorFlow and TFLite files, one of a model | the same | 100 |
| `chat_template.jinja`, or else `tokenizer_config.json` with a template in it | the first 40,000 models | 200 |
| GGUF files, the first by name of a model | the first 5,000 models that have one | 150 |

The first round used up the small pickles of the first 8,000 models, so this
one goes on from there. Less popular models are less sure to be safe. Files
are up to 10 MB. Of a GGUF file the first 10 MB are fetched, and what is kept
is its metadata and 1 MB after it; a file whose metadata is longer is left
out.

Templates and GGUF files count only when they hold a chat template whose text
was not seen before: not in the first round, not in the scanner's tests, not
among the templates the reader was developed on (`seen-templates.sha256`), and
not in an earlier file of this round. Most models copy the template of
another, and a copy says nothing new.

Every flagged file is read by hand. When it holds an attack, the report says
so and gives a second number without it. The first one stays the number to
quote.

## Scanners

Cigua, picklescan 1.0.5 and modelscan 0.8.8, run by `score.py` with the
commands and the meaning of "flagged" that the first protocol gives.
picklescan and modelscan do not read chat templates or GGUF files, so their
answer on those files is no measure of them.

## Hugging Face's own verdict

Added after the download began and before any verdict of the Hub on a file of
this round was read. The same rule is applied to the first round. While
checking that the Hub answers, the author saw its answer for six repositories
of the first round: four malicious ones (mkiani/unsafe-saved-model,
m0kr4n3/model3, opendiffusion/sentimentcheck, Yash2998db/totally_safe_model)
and two safe ones (d0rj/rut5-base-summ, openai-community/gpt2).

The Hub scans the files of public repositories with
[ClamAV](https://huggingface.co/docs/hub/security-malware), its own
[pickle import scan](https://huggingface.co/docs/hub/security-pickle),
[Protect AI Guardian](https://huggingface.co/docs/hub/security-protectai) and
[JFrog](https://huggingface.co/docs/hub/security-jfrog), and lists, for the
current revision of a repository, the files with an issue, each with one
level. `hf_status.py` reads that list (`?securityStatus=true`) and adds two
columns to a table of `score.py`:

- `hf`: flagged when the file is listed as `unsafe`; another level is written
  as its name and is not counted as flagged. This is the column to quote.
- `hf-any`: flagged at any level.

The answer is about the scored file only when the file of the current revision
holds the same bytes: the same git blob as at the revision that was scored, or,
for a file of the first round's archive, the same SHA-256 or git blob as the
copy that was scored. Otherwise the row says `changed`; a repository that is
no longer public says `gone`; one with no list says `not scanned` (datasets
get none). The tables are made twice: on every row, and, with
`hf_status.py same`, on the rows with an answer, so that all four are compared
on the same files.

Limits: it is one combined answer of four scanners, not one per scanner; the
meaning of each level is not documented; it is the answer of the day it is
read, for the current revision; and the Hub scanned the whole GGUF file, while
the other scanners read its metadata.

## Known limits

- Safe is an assumption: these files are widely downloaded, and nobody checked
  them.
- A template is scanned without the tokenizer file that lies beside it, so the
  scanner does not know the special tokens. It is stricter then.
- Files over 10 MB are not in the set, GGUF files apart.
- The person who runs the test also wrote the scanner.

## Commands

```sh
python3 -I round2.py fetch FILES seen-templates.sha256 \
  ../../../bench/reports/2026-12-20-fresh-model-files/safe.tsv \
  ../../../bench/reports/2026-12-19-outside-files-popular.tsv seen-repositories.txt
python3 -I score.py FILES round2.tsv --cigua BIN --picklescan CMD --modelscan CMD
python3 -I round2.py tables round2.tsv seen.sha256 ../../../bench/reports/2026-12-20-fresh-model-files/safe.tsv
python3 -I hf_status.py add round2.tsv > round2-hf.tsv
python3 -I hf_status.py same round2-hf.tsv > round2-same.tsv
python3 -I round2.py tables round2-hf.tsv seen.sha256 ../../../bench/reports/2026-12-20-fresh-model-files/safe.tsv
python3 -I round2.py tables round2-same.tsv seen.sha256 ../../../bench/reports/2026-12-20-fresh-model-files/safe.tsv
```

The first round, with the copies of its malicious files in MALICIOUS-FILES:

```sh
R=../../../bench/reports/2026-12-20-fresh-model-files
python3 -I hf_status.py add $R/malicious.tsv MALICIOUS-FILES > malicious-hf.tsv
python3 -I hf_status.py add $R/safe.tsv > safe-hf.tsv
python3 -I tables.py seen.sha256 seen-repositories.txt malicious-hf.tsv safe-hf.tsv
python3 -I hf_status.py same malicious-hf.tsv > malicious-same.tsv
python3 -I hf_status.py same safe-hf.tsv > safe-same.tsv
python3 -I tables.py seen.sha256 seen-repositories.txt malicious-same.tsv safe-same.tsv
```
