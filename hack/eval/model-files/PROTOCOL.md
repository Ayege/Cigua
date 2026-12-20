# Fresh-file test of the model-file scanners: protocol

Written before the files were downloaded, with one exception: one archive of
the malicious collection, a 42-byte Python script in a dataset repository
(`dataset/Aur0ra/test`), was fetched to try the download script. It was not
scanned. The earlier comparison
([report](../../../bench/reports/2026-12-19-outside-files.md)) scored files
that Cigua was then changed on, so its numbers say how well the fixes work,
not how well Cigua does on files nobody looked at. This test answers the
second question, once.

Also read before the download, and after the scanner was frozen: the study's
table of results, because the score needs the names of the malicious files.
It names, for each repository, the files, the call they make and parts of
their code.

## The two numbers to quote

1. **Malicious model repositories caught**, of those the test keeps: at least
   one file that the study names as malicious is flagged. A repository in
   which only another file is flagged is a miss.
2. **Safe pickles flagged**, of the safe files that hold a pickle, each
   content once, with the labels as they were before anybody read the files.

`tables.py` prints them under HEADLINE. Every other table is detail, and is
not quoted in their place.

Number 1 covers every kind of model file. picklescan reads pickles only, and
the study's table shows that in 12 of the 57 repositories left after the known
ones are taken out it names only Keras or TensorFlow files. So wherever number
1 is given for picklescan, the same count over the repositories where a named
file holds a pickle is given beside it.

Known before the run: Cigua does not read `keras_metadata.pb`, the file that
four of those 12 repositories carry their attack in, and modelscan does (a
harmless file made for the audit of this protocol showed it). The scanner
stays frozen all the same.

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
The files are not in this repository. The report's data holds `manifest.tsv`
(sources and SHA-256 values), `skipped.tsv` and the answer of every tool.

**Malicious.** The archive of the MalHug study
([paper](https://arxiv.org/abs/2409.09368),
[data](https://zenodo.org/records/13850049), CC BY 4.0): 91 models and 9
datasets from Hugging Face that its authors confirmed by hand. The test takes
every repository whose archive is 50 MB or less: 70 of the 100, 61 models and
9 datasets. The other 30 are left out for size, which is the only reason.
`fetch.py` stops when it does not find 70, and a run in which one of them
could not be fetched does not count.

- The malicious files are those that the study's table names
  ([`malhug_result_info.csv`](https://github.com/security-pride/MalHug/blob/ac3cf0c0dbffb1c34fc32c322016da1fc9d8e265/malhug_result_info.csv),
  SHA-256 `a5eb5f30d7ce3e6ae029cc9519c484f54100bb6814a9dd25729ca778834a204c`).
  For an entry `file:member` that is the file. A name that is no file's path
  means the files whose path ends with it, or else the zip files that hold a
  member of that name (the table writes two repositories that way).
  `fetch.py` prints each such match and how many repositories have a named
  file. A fault in this matching may be corrected before any scanner runs,
  and the report says so.
- A repository with none of its named files in the archive cannot be scored.
  It is left out, and the report names it.
- The other files of these repositories have no label. They are scanned and
  shown in a row of their own.
- Dataset repositories attack through a Python loading script, which no
  scanner here reads as a model file. They are scored in a row of their own
  and are not in number 1.
- A named file that holds no code-running import when its opcodes are read
  stays in the score, and the report names it.
- A link in an archive is kept as the file it leads to. What could not be
  kept (a link to nothing, a damaged archive, an empty repository, a file over
  1 GB unpacked) is in `skipped.tsv`, and the report names it.

**Safe.** Files of the most downloaded models on Hugging Face, in order of
downloads, without the models of the earlier comparison and without gated
ones: at most 700 files with the extension of a pickle (at most 250 of them
`training_args.bin`; of one model the first two by name), 150 files in other
formats and 150 `tokenizer_config.json`, up to 10 MB each. They are taken as
safe because they are widely used, which is an assumption. The extension does
not make a file a pickle, so `fetch.py` looks: number 2 counts the files that
are a pickle or a zip with one inside. A compressed joblib file or a plain
array counts among the files that hold none. A file that could not be fetched
is skipped, and `skipped.tsv` has curl's exit code; `candidates.tsv` has the
whole list the files were taken from.

Every safe file that any tool flags is read by hand, opcode by opcode. When
the opcodes show an attack, the report says so and gives a second number 2
without that file. The first one stays the number to quote.

**Files seen before, and copies.** `seen.sha256` lists the 365 model files the
scanner was developed on (configuration and text files are not on it, since
many repositories hold the same ones), and `seen-repositories.txt` the
repositories that the earlier report names. A safe file on the first list is
left out. A malicious repository is left out when it holds such a file or is
on the second list, which names four of the 70. A safe file whose content appears
again counts once. Malicious repositories are all counted, copies included,
because each is something a user could download; a few publishers own many of
them (one has ten), so the score is also given by publisher and by content.
`tables.py` does the counting. It was written with this protocol.

## Scanners

| Tool | Command | Flagged means |
|---|---|---|
| Cigua, the frozen scanner | `cigua scan DIR` | exit 1: the default gate fails on a finding |
| picklescan 1.0.5 (with the `7z` extra), directory | `picklescan -p DIR` | exit 1, or a dangerous import in its output |
| picklescan, file | `picklescan -p FILE` | the same |
| modelscan 0.8.8 (with the `h5py` and `tensorflow` extras) | `modelscan -p DIR` | exit 1, or an issue in its report |

picklescan skips files by their extension when it is given a directory, and
reads any file that it is given by name. Both are run. Cigua is compared with
the second, which is the better one for picklescan.

Default options for all, on the same machine. The report gives the SHA-256 of
Cigua's two programs, which are built from a clean commit that holds the
frozen scanner, the Python version, and the versions of everything installed
with the other tools. `score.py` keeps the exit code and the whole output of
every run.

An error is not a catch: a tool that fails, or says that it could not read a
file, is counted apart from "clean" and "not supported". For most files that
Cigua cannot read it fails the gate on purpose. That counts as flagged, as a
catch in one set and as a false alarm in the other, and the report names every
item that was flagged for this reason only. A pickle that breaks off before
anything bad passes Cigua's gate with a warning; that is an error here. Cigua does not say when it skips a file
it has no reader for; such a file shows as "clean".

## What is reported

- The two numbers, per tool, with Wilson 95% intervals.
- The detail tables of `tables.py`, also with intervals: repositories by
  publisher, by content and by any file; datasets; safe pickles without
  `training_args.bin`; safe files that hold no pickle; each kind of file.
- Cigua against each other tool on the same items: how many only one of them
  caught, with an exact McNemar test.
- Every miss of Cigua and every safe file it flags, by name.

## Known limits

- The malicious set was published in 2024. Its authors found it partly with
  scanners of that time, so it holds few attacks those tools cannot see.
- Each file is scanned alone. Cigua also has a check for a model that ships
  the Python module its pickle imports, and that check is off here.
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
python3 -I tables.py seen.sha256 seen-repositories.txt malicious.tsv safe.tsv
```
