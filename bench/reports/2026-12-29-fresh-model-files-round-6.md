# Model-file scanning, sixth round: fewer false alarms, the TorchScript fix, scikit-learn's functions and the malicious files (2026-12-29)

The [fifth round](2026-12-28-fresh-model-files-round-5.md) flagged 12 of
1,094 new safe files, met no TorchScript archive (B685), no file that names
one of scikit-learn's 12 functions (B689), and left the malicious files out.
The scanner was then changed from its false alarms. This round measures all
of it once, on files nobody had looked at. The rules were written first
([ROUND-6.md](../../hack/eval/model-files/ROUND-6.md)), and the scanner was
frozen at commit `b45109de` (`scanner.py` SHA-256 `53acc13b…`) on 2026-12-29
at 07:26, before any file was fetched. The hash was the same after the run.

## Result

| Question | Answer |
|---|---|
| **False alarm rate:** safe files flagged, of 1,126 | **5 (0.4%, 0.2 to 1.0)**. The point estimate meets the aim of 1 in 100. The upper limit just misses it: the rule asked for 4 or fewer |
| Against rounds 2, 3 and 5 together (37 of 3,186, 1.2%) | **Lower** (Fisher's exact test, p = 0.034). Against each round alone it may be chance (p = 0.086, 0.056, 0.091) |
| Did the changes since round 5 do it? | **Only in part.** On the same files the scanner of round 5 flags 7 (0.6%), and the difference of 2 may be chance (exact McNemar test, p = 0.5). The rest of the gap to round 5 comes from the files or from chance |
| Against the others on the same files | picklescan 0, modelscan 1 (0.1%). Cigua still flags more (p = 0.06 and 0.13, so chance is not ruled out). Each of those two gave a verdict on fewer than half of the files |
| **Malicious repositories caught**, of 28 new to every round | **28** (87.9% to 100%); modelscan 28, ModelAudit 27, picklescan 25, fickling 6. The criterion, at least as many as modelscan, is met. **It is a tie, not a win** |
| Round 1's 56 malicious repositories again, a check and not a measurement | All 56 caught, none lost (52 in round 1) |
| **B685**, the type tag of TorchScript archives | **Held.** 24 archives of 18 publishers hold the call and none is flagged for it. 3 of the 37 archives are flagged for other causes |
| **B686**, library classes | Its last condition, that no known attack is lost, is met |
| **B689**, scikit-learn's own functions | **Not held.** 1 of 12 files is flagged for a call the fix was meant to allow |

In brackets: the 95% interval (Wilson). Each content counts once.

## The natural stratum: the false alarm rate

Drawn as in round 5, from new ranks: models 160,046 to 183,413 by downloads
(median 167,901), GGUF models 22,012 to 26,345. They are less popular than
any earlier round's, so less sure to be safe.

| | Cigua | `cigua-r5` | picklescan | modelscan | fickling | ModelAudit |
|---|---|---|---|---|---|---|
| **HEADLINE: all files, of 1,126** | **5** (0.4%, 0.2 to 1.0) | 7 (0.6%) | 0 (0 to 0.3%) | 1 (0.1%, 0 to 0.5) | 212 (18.8%) | 702 (62.3%) |
| that hold a pickle, of 523 | 3 (0.6%, 0.2 to 1.7) | 3 | 0 | 0 | 20 | 505 |
| that hold a chat template, of 350 | 0 (0 to 1.1%) | 2 | not read | not read | 150 | 150 |

**Where the gain is.** Chat templates: 0 of 350, against 16 of 1,050 in the
three rounds before (p = 0.017). On pickles, 3 of 523 against 20 of 1,337 may
be chance (p = 0.16).

**The 5 files, read by hand. None looks like an attack.**

| File | Cause |
|---|---|
| `aliasrobotics/alias3-micro-1026` `head.pt` | Damaged: a zip that ends without its directory. Cigua fails a file it cannot read; picklescan answers an error too |
| `sudarshanharithas/BRACE` `resolved_configs_inference.pt` | Names functions of the author's own packages (`protomotions`, `tasks`), which are on no safe list |
| `obann001/ema_kanna_nishitani_flux_lora` `random_states_0.pkl` | Written with dill: `dill._dill._create_array` around numpy's `_reconstruct` |
| `mfranzon/fire-smoke-yolov8` `fire_smoke_yolov8.pt` | Written with dill: `dill._dill._load_type('set')` |
| `akhaliq/frame-interpolation-film-style` `keras_metadata.pb` | Google's FILM model, with real Keras Lambda layers that hold marshalled code. Cigua reports every such layer by design; modelscan flags it too |

**Templates that Jinja refuses: 2**, reported medium, below the gate, and so
not counted above: `nguyenthilaitrieulong/gpt-oss-120b-Derestricted-GGUF` and
`mradermacher/MemGPT-Nemo-i1-GGUF`. Both are Go templates (`{{ .System }}`).
Jinja 3.1.6 refuses both, so none was refused wrongly. **If they were
counted, the number would be 7 of 1,126**, as many as the scanner of round 5
flags: the gain over it on these files is the lower severity of these two and
not a better reader.

## Files read by each scanner

A scanner that cannot read a file cannot raise a false alarm on it.

| Natural stratum, of 1,126 | Verdict | Not supported | Unread | Error | Flagged, of the files with a verdict |
|---|---|---|---|---|---|
| Cigua | 1,124 | see below | 1 | 1 | 4 of 1,124 (0.4%, 0.1 to 0.9) |
| picklescan, directory | 549 | 486 | 0 | 91 | 0 of 549 (0 to 0.7%) |
| picklescan, file | 583 | 1 | 0 | 542 | 0 of 583 (0 to 0.7%) |
| modelscan | 514 | 533 | 0 | 79 | 1 of 514 (0.2%, 0 to 1.1) |
| fickling | 212 | 0 | 0 | 914 | 212 of 212 |
| ModelAudit | 1,118 | 0 | 0 | 8 | 702 of 1,118 (62.8%) |

**Cigua's 1,124 is an upper limit.** It answers "clean" for a file that no
scanner of its own reads and names it in a low finding (`CG-SC-011`): 31 here,
copies included. Its one error is `sshleifer/t5-tinier-random`
`pytorch_model.bin`, an old PyTorch pickle it could not fully read; it says so
and passes the gate. The split by kind of file is in `tables.txt`.

## B685, the type tag of a TorchScript archive: held

37 archives from 26 publishers, 10 to 300 MB. In 24 of them, from 18
publishers, `data.pkl`, `constants.pkl` or `traced_inputs.pkl` calls
`restore_type_tag`; the rule asked for 10 and 5. **None is flagged for it**
(the upper limit for 0 of 24 is 13.8%), and no other member holds the call.
The type strings: `List[Any]` and `Dict[str, List[Any]]` in 22 archives each,
`Dict[str, int]` and `List[str]` in 2 each. Before the fix, round 4 flagged 16
of 20 archives. The scanner left only `.py` source members unwalked; all of
them parse as Python and none has two names.

**3 of the 37 are flagged, for two causes that are faults of the scanner:**

- `samuelr3/hear-magic-clean` `mossformer2-hear-d.ts.pt` and
  `SugerWu/OFIQ_Pytorch` `ADNet.pt`: a source member is read as a pickle.
  Its text begins with `class`, and `c` is a pickle opcode. Cigua leaves out
  source it has parsed as Python, but parses at most 128 KiB of a member and
  1 MiB of an archive: one member here has 193 KB, and the other archive has
  1.1 MB of source.
- `kindwise/router.tiny` `model.traced.pt`: the archive's own source file
  `malus/classification/torch.py` is taken for a module that replaces `torch`.

picklescan and modelscan flag none of the 37.

## B689, scikit-learn's own functions: not held

12 files from 10 publishers name one of the 12 functions; the rule asked for
10 and 5. They were found among 3,000 candidates (723 over 10 MB, 2,265 that
name none). They were picked for what they hold, so 4 flagged of 12 is no
rate.

- **For the cause the fix is about: 1.** `pcoloc/autotrain-dragino-7-7-1860763606`
  `model.joblib` calls `sklearn.metrics._dist_metrics.newObj` with
  `EuclideanDistance`. The safe list was made from scikit-learn 1.3.2 and
  later, where the class has another name.
- For other causes: 3. `Louzii/ift712` holds a `FunctionTransformer` with no
  function; `gabcares/RandomForestClassifier-Sepsis` and
  `gabcares/XGBClassifier-Sepsis` hold one with numpy's `log1p` and the
  author's own functions. That class is left out of the list on purpose.

Exercised: the three `newObj` (8, 2 and 6 files), `mutual_info_classif` (3)
and `f_classif` (1). The other 7 functions are named by no file, so nothing
is said of them.

## Malicious files

**The 28 repositories** of the MalHug set that round 1 left out for size (21
publishers; 32 files that the study names, 26 different contents). Cigua and
modelscan flag every named file. picklescan does not support the 5 that are
no pickles and so misses 3 repositories. ModelAudit answered an error on one
file (`anigma21/bsidesSF-gordon-ramsey`). The scanner of round 5 also catches
all 28. The files are of 2024 and before and many are copies: this says that
Cigua catches known kinds of attack, not new ones.

**Round 1's 56, a check on known files.** Every file had the bytes of round
1. Cigua catches all 56. The four it missed then (`m0kr4n3/model3`,
`mastersplinter/infected_test`, `mkiani/unsafe-saved-model`,
`opendiffusion/sentimentcheck`) are caught now, but the scanner was improved
on them, so **the number measured on new files stays round 1's 52 of 56**.
It is not added to the 28.

## Hugging Face's own verdict

The Hub scans public files with its own scanners and gives each one level;
"flagged" is the level `unsafe`, read for the same bytes (rules in
[ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict)).
It has no answer for 214 of the 1,199 files.

| On the files the Hub's answer is about | Cigua | picklescan | modelscan | Hugging Face |
|---|---|---|---|---|
| **Natural stratum**, of 939 | 4 (0.4%, 0.2 to 1.1) | 0 | 1 | **24** (2.6%, 1.7 to 3.8) |
| Of them, files that hold a pickle, of 488 | 3 | 0 | 0 | 24 |
| Of them, chat templates, of 235 | 0 | not read | not read | 0 |
| TorchScript archives (not a rate), of 13 | 1 | 0 | 0 | 0 |
| scikit-learn files (not a rate), of 11 | 4 | 0 | 0 | 2 |

In the natural stratum both flag 2 files (the two written with dill), Cigua
alone 2 and the Hub alone 22 (exact McNemar test, p = 0.00004). Of its 29
flagged files, copies included, 20 are `training_args.bin` that name a class
of the author's own script, most of them `__main__.Args`. None of the 29 is an
attack. The levels `caution` (102 files) and `suspicious` (15) are not
counted.

## Hand reading

"Read" means: every name each pickle imports, from its opcodes with
`pickletools` (nothing was loaded); templates as text; arrays by their header.

| Class (ROUND-6.md) | Files | Read |
|---|---|---|
| 1. Flagged by Cigua, `cigua-r5`, picklescan or modelscan, in any part | 14 | 14 |
| 2. Templates that Jinja refuses (both also in class 1) | 2 | 2 |
| 3. Files the Hub calls `unsafe` | 29 | 29 |
| 4. Named malicious files that Cigua misses | 0 | 0 |
| 5. Flagged only by fickling or ModelAudit, with a marked import | 38 | 38 |
| 6. The same, with a critical finding of ModelAudit, not GGUF | 112 | 112 |
| 7. The same, the sample of one in 20 | 35 | 35 |

Two files of class 3 had been deleted; they were fetched again by their
SHA-256. Classes 5 to 7 overlap: 173 files. **The other 626 that only
fickling or ModelAudit flags were not read by hand**, but for those two; the
script listed their imports and marked none. (These counts are of files,
copies included.)

No file read holds an attack. Nearly all marks of class 5 are arrays of numbers,
which hold no pickle. ModelAudit's critical findings are mostly web addresses
in text (two pickles of Reddit comments), nested pickles it suspects in raw
array bytes (the opcodes hold none), the author's own `__main__.Args`, and
source code of TorchScript archives. Two files that are no models are not
attacks either: a `distutils-precedence.pth` that setuptools installs, and a
compiler test program of CMake with the extension `.bin`.

## How it was done

- 1,199 safe files from 1,048 repositories, fetched and scored in 9 batches
  from 07:31 to 10:14, then the malicious repositories one at a time, until
  13:31. Natural: 1,150 files, every count full, 24 left out as repeats.
- Left out of the draw: 4,390 candidates over the size limit, 4,023 templates
  seen before, 2,530 with no template, 995 GGUF files with metadata over
  10 MB.
- Nothing was changed in the scanner between the freeze and this report, and
  no file was scored twice.
- Nothing was loaded. Python on fetched data ran with `-I` from another
  directory; templates were parsed and never rendered.

## Limits

- Safe is an assumption: only the files under "Hand reading" were read.
- 0.4% is a point estimate. With 5 flagged of 1,126 the true rate may be up
  to 1.0%, and a set of this size cannot show a rate of 0.3%.
- The parts for B685 and B689 are not rates.
- A template is scanned without its tokenizer file; natural files are up to
  10 MB and archives up to 300 MB.
- The person who runs the test also wrote the scanner.

## What follows

Any fix made from these files is not measured by them, and the numbers above
stay as they are.

**Fixed after the round, each with a test:** TorchScript source over the
parser's limits (now 256 KiB a member and 4 MiB an archive), a source member
named `torch.py`, scikit-learn's older class names (the list is now also made
from releases 1.0.2, 1.1.3 and 1.2.2), and dill's lookup of a built-in type.
Fetched again and scanned, 5 of the 12 files that Cigua flags in all parts
pass: 1 of the 5 natural ones, the 3 archives and the file of B689's cause.
That is a check of the fixes and no new rate.

Left, by design or as limits: `dill._dill._create_array`, Lambda layers with code, damaged files, an author's own functions,
`FunctionTransformer`.

## Data

In [2026-12-29-fresh-model-files-round-6](2026-12-29-fresh-model-files-round-6/):
`safe-natural.tsv`, `safe-torchscript.tsv`, `safe-sklearn.tsv` (source,
revision, path, SHA-256 and every tool's answer), `safe-hf.tsv` (the same with
the Hub's level), `malicious.tsv` and `known.tsv` (the malicious
repositories), `flagged.tsv` (every flagged safe content, with its cause where
Cigua flags it and whether it was read), `sklearn-read.tsv` (every candidate
of B689), `skipped.tsv`, `ranks.tsv`, and the tables as printed: `tables.txt`,
`held.txt`, `malicious.txt`, `known.txt`, `refused.txt`. The files themselves
are not kept. The commands are in
[ROUND-6.md](../../hack/eval/model-files/ROUND-6.md#commands).
