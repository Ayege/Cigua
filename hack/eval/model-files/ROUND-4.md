# Fresh-file test, fourth round: safe files, with a quota for each kind

Written before the scanner was changed for B681 and B682 and before any file
was downloaded. The third round
([rules](ROUND-3.md), [report](../../../bench/reports/2026-12-21-fresh-model-files-round-3.md))
found that Cigua flags 13 of 1,050 new safe files (1.2%), as many as the
second round. The report named the causes: TorchScript archives whose `code/`
members were read as pickles (3 files), three names missing from the safe list
(3 files), chat templates that look up a table by a computed key (6 files),
and one template that is Go text, not Jinja. B681 and B682 fix them from those
files, so those files cannot show whether the fixes hold. This round answers that, once, on files nobody has
looked at. It holds no malicious files, so it says nothing about what Cigua
catches: that number stays the one of the first round. That the fixes do not
let an attack through is tested by the scanner's own corpora and tests, not
here.

## The number to quote, and what it is not

**Safe files flagged**, of all safe files of this round, each content once.
`round4.py tables` prints it under HEADLINE, with a Wilson 95% interval,
beside picklescan 1.0.5, modelscan 0.8.8 and, on the files its answer is
about, Hugging Face's own verdict. The target in the backlog is at most 1 in
100.

This round has a quota for each kind of file, and the rare kinds are drawn
beyond their share, because only a file of the kind that failed can show that
its failure is fixed. So **the headline is not the rate on a typical set of
safe files, and it is not comparable with the 1.2% of rounds 2 and 3**: it
holds more TorchScript archives, joblib files, Keras files and templates with
a table than a random draw would. The report says this beside the number, and
does not quote it as the false alarm rate of Cigua. Three things are fixed now
to be read instead:

1. **Each kind, with its interval** (`round4.py tables`, "Files taken as ...").
   For each of TorchScript archives, joblib files, Keras files and templates
   that look up a table, the report gives flagged of kept. The fixes are said
   to hold for a kind only when the frozen scanner flags none of its files for
   the cause that was fixed. There are three causes, named here before any file
   is seen: (a) the `code/` source of a TorchScript archive read as a pickle
   (the finding is an import of `lass.X(...)`, or of a module named by the
   source); (b) one of the three names missing from the safe list
   (`sklearn.ensemble._hist_gradient_boosting.binning._BinMapper`, and
   `tensorflow.python.keras.metrics.CategoricalAccuracy` and `Mean`); (c) a
   chat template that looks up a table by a computed key (the finding says
   that the template builds an attribute name from its own text). A file
   flagged for another cause is read and reported under that cause, and does
   not count against these three. With 40 TorchScript archives and none flagged,
   the Wilson upper limit is 8.8%; with 80 templates that look up a table it
   is 4.6%. The report says that this is all those counts can show.
2. **The same files, the scanner of round 3 beside the frozen one.** Commit
   `0906060cff846191aadb23a20777a54ab64a9168` (its scanner has SHA-256
   `ceacd39d1a3895b5b975c3cb9892c640974cc1eacfe3fdf2fb93e5c5592bfbf1`) is run
   on every file as the column `cigua-r3`, and compared with the frozen
   scanner by an exact McNemar test, over all files and for each kind. It
   shows what the fixes changed on new files, and any new false alarm that a
   fix made.
3. **What is still flagged, read by hand.** Every file that any scanner flags
   is read, and the report names the cause of each. A cause that is a gap in
   the safe list or in the reader is reported as it is, and fixed after the
   report, not before.

## Rules

1. The scanner is frozen after B681 and B682 are fixed and audited, and
   before any file is fetched. The commit and the SHA-256 of
   `plugins/pickle-scanner/scanner.py` are written here, in a commit that
   changes only this file:

   > Frozen: commit `70663dbe4ce959f77b8ab23bf6b414f8ba90e4e8`, with `plugins/pickle-scanner/scanner.py` of SHA-256
   > `18718ff4245a9f21d7d8e875e1082684d0d3fd105ffd3ae7596f891662fe5344`, on 2026-12-22, after B681 and B682
   > were fixed and audited (an audit, its fixes, a regression audit and its fixes) and main
   > (with B673) was merged in. No file had been fetched.

   The commits of this round after it change only `hack/eval/model-files/`
   and documents.
2. The files are scored one time, and the result is published whatever it is.
3. Nothing is changed in the scanner between the freeze and the report. A
   false alarm found here is fixed afterwards, and the report says so beside
   the unchanged number.
4. These files are then known files: their repositories go to
   `seen-repositories.txt`, their chat templates to `seen-templates.sha256`,
   and their table, with every SHA-256, to the report's data.

Changes to these rules before the freeze, made while nothing was fetched and
no file seen: after the audit of B681 and B682, the kind `lookup` counts also a
dict kept in a namespace (round 3's `REFS.defs[_k]` would have fallen in
`template`, which has no quota for it), the check of skipped members reads the
raw central-directory names and flags members with two names, the TorchScript
classifier reads those names too, and the three causes that "flags none of its
files for the cause that was fixed" is judged on are named; `round4.py skipped` takes "two names" from the scanner's own `member_name`, so a name that differs only in its decoding is not one.

**Added on 2026-12-22 after the freeze (commit `c71aa7a9`, 13:16) and before any file was scored, at the maintainer's request:**
fickling and ModelAudit as two more comparison columns (above), with `score.py --fickling` and `--modelaudit` and
`tools-round4.txt`. The frozen scanner, the files, the quotas, the kinds and the counting rules are unchanged. A first run
of `round4.py run`, begun at 13:29:59 (the first file fetched at 13:35:16), was stopped at 14:00:17 with 586 files fetched
and none scored, to add the two tools; it was begun again, as ROUND-3.md says of a run that stops before any file is
scored: a new folder, a new listing, and none of the first run's files used.

**A fault in the scripts, found after the first batch was scored and corrected** (the rule of ROUND-3.md for a fault that
misreads a tool's answer): `score.py` read exit 1 of fickling as "flagged", and fickling also exits 1 when it dies on an
exception (on the pickle opcode PERSID of an old-format PyTorch pickle, `NotImplementedError`). 20 of the first 863 answers
were such crashes. An exit 1 with a traceback is now an error, for fickling and for ModelAudit, and `reanswer.py` makes
the answers of those two columns again from the output that `score.py` keeps, for every batch, so no file is run twice.
The report gives the count before and after. No other rule is changed.

What may be repeated or corrected is what ROUND-3.md says: a run that stops
before any file is scored is begun again; a run that stops later for a reason
outside the scanners goes on with `--resume`, from the candidates not yet
tried, in the same list (`jobs.json`); a fault in the scripts is corrected and
named in the report. The rules for which files are taken and how they are
counted are not changed.

## Files

Files of models on Hugging Face in order of downloads, without gated models.

**Excluded, all that was seen before:** every repository in
`seen-repositories.txt` and in the tables of rounds 1, 2 and 3; every file whose
SHA-256 is in `seen.sha256` or in those tables (such a file is left out when
it is fetched, and counts toward no quota); every chat template whose digest is
in `seen-templates.sha256`, which holds the templates of rounds 1 to 3, of the
scanner's tests and of the GGUF files of round 2.

A file is counted as the kind its bytes show, read without loading it, and
each file lies alone in a directory. The kinds, in the order they are tested:

| Kind | What it is | At most |
|---|---|---|
| `torchscript` | a zip with, under one directory, a `constants.pkl` and source members `code/**/*.py`: a `torch.jit.save` archive | 40 |
| `joblib` | a file named `*.joblib` | 100 |
| `keras` | a file named `*.keras` or `*.h5`, or a pickle (not a zip) that holds the word `keras` | 100 |
| `pickle` | any other file with the extension of a pickle, two of a model, 150 of them `training_args.bin` | 350 |
| `format` | ONNX, TensorFlow `.pb` and TFLite files, one of a model | 50 |
| `lookup` | a chat template (`chat_template.jinja`, or else the template of `tokenizer_config.json`) that defines a dict (`{% set T = {` or `dict(`) and later takes `T[`, or keeps one in a namespace (`namespace(T={...})`, `{% set N.T = {...} %}`) and later takes `N.T[` | 80 |
| `template` | any other chat template | 150 |
| `gguf` | the first GGUF file by name of a model, with a chat template | 150 |

Why a quota for each kind. In round 3, 3 of 442 files with a pickle were
TorchScript archives, 6 of 350 templates failed on a table lookup, and the
joblib and Keras files that failed were 3 of 442. A set drawn in rank order
holds too few of them to show a fix: 700 pickles hold about 5 TorchScript
archives. The quotas make the kinds large enough for the intervals above. The
pickle quota falls from 700 to 350 (150 `training_args.bin` instead of 250),
so that the set stays about as large as before: up to 1,020 files, fewer after
repeats.

Where each kind is drawn:

- **The general draw**, as round 3's, from models ranked 40,001 to 160,000 by
  downloads. Round 3 used up to rank 100,000 and tried less than half of its
  candidates; the repositories it kept are excluded by name. A file is fetched
  while any kind it may turn into has room, and kept when its kind has room.
- **The tags.** TorchScript, joblib and Keras files are rare in a draw by rank.
  After the general draw, a kind that has not reached its quota is filled, in
  order of downloads, from the first 10,000 models with the Hub tag
  `torchscript`; `joblib`, then `sklearn`; `keras`, then `tf-keras`. A file from
  a tag list counts only toward its own kind: a TorchScript archive found
  through the `joblib` tag is left out. These models are chosen by their
  authors' tags, so they are likely more careful than the general draw. The
  report says how many files of each kind came from which list
  (`candidates.tsv` names the list of every candidate).
- **Chat templates and GGUF files:** templates from the same ranks as the
  general draw; GGUF files from the models ranked 10,001 to 15,000 among those
  that have one (round 3 used 5,001 to 10,000).

Files are up to 10 MB. Of a GGUF file the first 10 MB are fetched, and what is
kept is its metadata and 1 MB after it; a file whose metadata is longer is
left out. A template or a GGUF file counts only when it holds a chat template
whose text was not seen before. If a range or a tag list runs out before its
quota is full, the round has fewer files of that kind, and the report says so;
the range is not widened. A kind found short is a finding, not a reason to
change the rule.

How a file is told apart, and the limits: `torchscript` by the member names of
a zip, `joblib` by the extension only, `keras` by the extension or by the word
in the bytes of a file that is not a zip (a pickle inside a zip hides it), and
`lookup` by the text of the template (a dict in the template or in a
namespace, and a subscript of it later). The names of a zip are those of its
central directory, which PyTorch reads: Python's `zipfile` shows the name of a
0x7075 field instead, and a member may have both. A file may be of a kind and
not be found as it; a TorchScript archive that is not a zip is not found. The
classification sends a file to a quota. It never judges it.

The disk on which this round runs is shared with other work: the files are
fetched and scored in batches of 800 MB, so at most about 1.5 GB are on disk at
one time, a file that no scanner flags is deleted when its batch is scored,
and the run stops under 2 GiB free, as round 3's did.

## Scanners

Cigua, built with `make build` at the commit that freezes the scanner, with
the frozen scanner beside it as `bin/cigua-pickle-scanner`; picklescan 1.0.5
and modelscan 0.8.8 with the packages of the first round's `tools.txt`, in a
virtual environment made by uv; and `cigua-r3`, Cigua built at `0906060c` with
that commit's scanner. `score.py` runs them with the commands and the meaning
of "flagged" that the first protocol gives (`--cigua-r3` names the column).
picklescan and modelscan do not read chat templates or GGUF files, so their
answer on those files is no measure of them.

**Added after the freeze, before any file was scored, for comparison only** (see the note below the rules): fickling
0.1.13 (Trail of Bits) and ModelAudit 0.3.3 (promptfoo), in a second uv virtual environment, pinned with their hashes
in [`tools-round4.txt`](tools-round4.txt). Columns `fickling` and `modelaudit` of `score.py` (`--fickling CMD`,
`--modelaudit CMD`):

| Tool | Command (given the file; the answer is its exit code) | Flagged | Error (no verdict, not counted as flagged) |
|---|---|---|---|
| fickling | `fickling --check-safety FILE` | exit 1: its safety check says the pickle is not likely safe | exit 2, and any other: a scan error, which includes a file it cannot parse as a pickle |
| ModelAudit | `modelaudit scan --no-cache --no-triage -f json FILE` | exit 1: warning or critical findings | exit 2: a scan error (even with findings) or an empty or incomplete scan, and any other |

Both run under `sandbox-exec` with the network denied, ModelAudit also with its telemetry off
(`PROMPTFOO_DISABLE_TELEMETRY=1`, `NO_ANALYTICS=1`: it reports its usage to PostHog otherwise); no triage service
(`--no-triage`) is used. Neither loads a file: fickling's `--check-safety` builds an abstract syntax tree of the
pickle with its own interpreter and analyses it, and runs nothing (`--trace` and `--inject` are not used); ModelAudit's
scanners read the bytes, and the one that calls `torch.load` (its weight-distribution scanner) and the one that calls
`xgboost`'s loader do not run, because torch and xgboost are not installed in its environment. An error is reported
apart from a flag; the files on which ModelAudit exits 2 with a warning or critical finding in its JSON are counted and
read by hand as well, as every file that any scanner flags.

What each tool reads, from its CLI and its list of scanners, and tried on made-up files before any file was fetched:

- **fickling** reads one raw pickle stream. A zip (PyTorch, TorchScript, `.keras`), a GGUF header and a text template, tried, answer
  "No pickle files detected", exit 2: an error; HDF5, ONNX, TensorFlow and TFLite files are no pickles either, and the report
  gives what it answered on them. Only a pickle that is not inside a
  zip (an old-format `.bin` or `.pkl`, perhaps a joblib file) can get a verdict. Its library reads a PyTorch zip, but the
  command line does not, and the command line is what is run. So its column says nothing of the kinds that it answers
  as an error, and the report gives the answers by kind.
- **ModelAudit** has a scanner for pickle, PyTorch zip and legacy binary, TorchScript (as a zip), joblib, Keras HDF5 and
  Keras zip, ONNX, TensorFlow `.pb`, TFLite and GGUF (its header, metadata and chat template), and for Jinja chat
  templates (`.jinja`, and `.json` such as `tokenizer_config.json`).

As for picklescan and modelscan on templates, a tool's answer on a kind it does not read is no measure of it.

## Hand reading, and the Hub's verdict

As in round 3 ([hand reading](ROUND-3.md#hand-reading),
[the Hub](ROUND-3.md#hugging-faces-own-verdict)): every file that any scanner
flags is read, a pickle opcode by opcode with `pickletools`, a template as
text, a TorchScript member as text. A file the Hub flags and no scanner here
flags is fetched again at its revision, and read only when its SHA-256 is the
one scored. When a file holds an attack, the report says so and gives a second
number without it.

The TorchScript fix makes the scanner stop reading some `code/` members as
pickles. A file that is wrongly skipped is not a false alarm, so the flagged
count cannot show it. So for every TorchScript archive of the round, whether
flagged or not, `round4.py skipped FILE...` lists the members that the frozen
scanner did not walk as pickles, from the raw names of the central directory
(not `zipfile`'s own, which a 0x7075 field replaces), and checks each one to be
UTF-8 text that Python parses and that is not a pickle. A skipped member that
is not, and a member whose two names differ (which the scanner reports and
never skips), are findings that the report gives first.

## Known limits

- Safe is an assumption: nobody checked these files, and only the flagged
  ones are read.
- The headline is stratified (above), and the models of the tag lists are
  more careful than those of the draw. The rates here are not rates of the
  Hub.
- These models are less popular than those of rounds 1 and 2, so their files
  are less sure to be safe, and less like the files the safe list was built
  from.
- A template is scanned without the tokenizer file that lies beside it.
- Files over 10 MB are not in the set, GGUF files apart.
- A file no scanner flags is deleted after its batch; its revision and
  SHA-256 are kept.
- The person who runs the test also wrote the scanner.

## Commands

```sh
R1=../../../bench/reports/2026-12-20-fresh-model-files
R2=../../../bench/reports/2026-12-20-fresh-model-files-round-2
R3=../../../bench/reports/2026-12-21-fresh-model-files-round-3
SEEN="seen-repositories.txt seen.sha256 $R1/safe.tsv $R1/malicious.tsv $R2/safe.tsv $R3/safe.tsv"
python3 -I round4.py run FILES seen-templates.sha256 $SEEN \
  -- --cigua BIN --cigua-r3 BIN-0906060c --picklescan CMD --modelscan CMD --fickling CMD --modelaudit CMD
# fickling and modelaudit: the executables of the environment of tools-round4.txt; score.py adds the sandbox and the options
python3 -I round4.py tables FILES/round4.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv $R3/safe.tsv \
  --against $R3/safe.tsv seen.sha256 $R1/safe.tsv $R2/safe.tsv
python3 -I hf_status.py add FILES/round4.tsv > round4-hf.tsv
python3 -I hf_status.py same round4-hf.tsv > round4-same.tsv
```

`--against` gives the share of each tool beside round 3's, with Fisher's exact
test. Read it with the stratification in mind: a different mix of kinds
changes a share without any fix. The column `cigua-r3` is the comparison that
holds the files constant.
