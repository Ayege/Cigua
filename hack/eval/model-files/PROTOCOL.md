# Fresh-file test of the model-file scanners: protocol

Written before the files were downloaded, with one exception: one archive of
the malicious collection, a 42-byte Python script in a dataset repository
(`dataset/Aur0ra/test`), was fetched to try the download script. It was not
scanned. The earlier comparison
([report](../../../bench/reports/2026-12-19-outside-files.md)) scored files
that Cigua was then changed on, so its numbers say how well the fixes work,
not how well Cigua does on files nobody looked at. This test answers the
second question, once.

## Rules

1. The scanner is frozen first: commit `214f7f2e`,
   `plugins/pickle-scanner/scanner.py` with SHA-256
   `c1d4bcfb23077cec8436098b56cc88a80355fca8dd6a786db7def9c93470e14f`.
2. The files are scored one time. The result is published whatever it is, and
   it is the number quoted from then on.
3. Nothing is changed in the scanner between the freeze and the report. A
   miss or a false alarm found here is fixed afterwards, and the report says
   so beside the unchanged first score.
4. These files are then known files. A later claim about new files needs a
   new set.

A run that stops for a reason outside the scanners (disk, network, a tool
that does not start) may be repeated, and a fault in `fetch.py`, `score.py` or
`tables.py` that stops a run or misreads a tool's answer may be corrected. The
report names each case. The rules for which files are taken and how they are
counted are not changed.

## Files

`fetch.py` downloads them. Nothing is ever loaded: the files are read as
bytes, and each lies alone in a directory, so a neighbour changes no result.
The files are not in this repository; `manifest.tsv` lists their sources and
SHA-256 values.

**Malicious.** The archive of the MalHug study
([paper](https://arxiv.org/abs/2409.09368),
[data](https://zenodo.org/records/13850049), CC BY 4.0): 91 models and 9
datasets from Hugging Face that its authors confirmed by hand. The test takes
every repository whose archive is 50 MB or less, 70 of the 100. The other 30
are left out for size, which is the only reason. Their names and sizes were
seen before this was written, their content was not.

- *The main score* is by model repository: caught when at least one of its
  files is flagged. The study's table (`malhug_result_info.csv`) names the
  malicious files, and the score by file uses that list.
- Dataset repositories attack through a Python loading script, which no
  scanner here reads as a model file. They are scored, and shown in a row of
  their own.
- A file the study names that holds no code-running import when its opcodes
  are read stays in the score, and is named in the report.

**Safe.** Files of the most downloaded models on Hugging Face, in order of
downloads, without the models of the earlier comparison and without gated
ones: at most 700 pickles (at most 250 of them `training_args.bin`, at most 2
a model), 150 files in other formats and 150 `tokenizer_config.json`, up to
10 MB each. They are taken as safe because they are widely used, which is an
assumption. Every file that any tool flags is read by hand, opcode by opcode.
Its label changes only when the opcodes show an attack, and the report gives
the score before and after such a change.

**Files seen before, and copies.** `seen.sha256` lists the 365 model files the
scanner was developed on (configuration and text files are not on it, since
many repositories hold the same ones). A safe file on that list is left out,
and so is a malicious repository that holds one. A safe file whose content
appears again counts once. Malicious repositories are all counted, copies
included, because each is something a user could download; a few publishers own
many of them (one has ten), so the score is also given by publisher.
`tables.py` does the counting. It was written with this protocol.

## Scanners

| Tool | Command | Flagged means |
|---|---|---|
| Cigua, the frozen commit | `cigua scan DIR` | exit 1: the default gate fails |
| picklescan 1.0.5 | `picklescan -p DIR` | exit 1, or a dangerous import in its output |
| modelscan 0.8.8 (with the `h5py` and `tensorflow` extras) | `modelscan -p DIR` | exit 1, or an issue in its report |

Default options for all three, on the same machine. "Could not be read" and
"not supported" are counted apart from "clean". An error is not a catch. Cigua
fails the gate on a pickle it cannot read to the end; that counts as flagged,
as a catch in one set and as a false alarm in the other.

## What is reported

- Repositories and files caught, of all, per tool, with Wilson 95% intervals.
- Safe files flagged, of all, per tool, with Wilson 95% intervals: for
  pickles, for the other formats, for tokenizer files, and for pickles
  without `training_args.bin`.
- Cigua against each other tool on the same items: how many only one of them
  caught, with an exact McNemar test.
- Every miss of Cigua and every safe file it flags, by name.

## Known limits

- The malicious set was published in 2024. Its authors found it partly with
  scanners of that time, so it holds few attacks those tools cannot see.
- 30 repositories are missing for size. Large files are where a scanner runs
  into its own limits, so their absence favours every tool.
- A larger set, [PickleBall](https://zenodo.org/records/16974644), was not
  used: its malicious part alone is a 10 GB download.
- The person who runs the test also wrote the scanner.

## Commands

```sh
python3 -I fetch.py malicious FILES/malicious
python3 -I fetch.py safe FILES/safe ../../../bench/reports/2026-12-19-outside-files-popular.tsv
python3 -I score.py FILES/malicious malicious.tsv --cigua BIN --picklescan CMD --modelscan CMD
python3 -I score.py FILES/safe safe.tsv --cigua BIN --picklescan CMD --modelscan CMD
python3 -I tables.py seen.sha256 malicious.tsv safe.tsv
```
