# Model-file scanning on files nobody had looked at (2026-12-20)

Cigua's scanner, [picklescan](https://github.com/mmaitre314/picklescan) 1.0.5
and [modelscan](https://github.com/protectai/modelscan) 0.8.8 on files that
none of Cigua's rules were written against. The rules of the test were fixed
first ([protocol](../../hack/eval/model-files/PROTOCOL.md)), the scanner was
frozen before the files were downloaded, and every file was scored once. The
[report of 19 December](2026-12-19-outside-files.md) used files that Cigua was
then fixed on; these are the numbers to quote instead.

## Result

| | Cigua | picklescan | modelscan |
|---|---|---|---|
| **1. Malicious model repositories caught, of 56** | 52 (92.9%, 83.0 to 97.2) | 44 (78.6%, 66.2 to 87.3) | **55** (98.2%, 90.6 to 99.7) |
| The same, where the attack is in a pickle, of 44 | 44 | 44 | 43 |
| **2. Safe pickles flagged, of 245** | 8 (3.3%, 1.7 to 6.3) | **0** (0 to 1.5) | **0** (0 to 1.5) |

In brackets: the 95% interval (Wilson). picklescan reads pickles only, which
is why its first number has the second line beside it. Its numbers here are
those of `picklescan -p FILE`; given a directory, as most people run it, it
caught 43 of the 56.

In plain words:

- **Cigua catches what the others catch in pickles, and is not better than
  they are at it.** These are attacks of 2024 and earlier that mostly call
  `exec`, `eval` or `os.system` by name, and every tool knows those.
- **modelscan caught three more repositories than Cigua.** All four
  repositories that Cigua missed carry a Keras Lambda layer in
  `keras_metadata.pb`, a file that Cigua does not read. The protocol named
  this gap before the run.
- **Cigua raises more false alarms than both**: 8 safe pickles against none.
  The fixes of 19 December brought the number from 11.7% to 0.4% on the files
  they were made for. On new files it is 3.3%. On GGUF files, which the other
  two do not read, it is worse: 14 of 58.
- **On this set Cigua is not the best of the three by either number.** For a
  check of pickles alone, picklescan caught the same and cried wolf less.

## What Cigua missed

| Repository | File | Why |
|---|---|---|
| `m0kr4n3/model3` | `keras_metadata.pb` | Cigua has no reader for this file |
| `mastersplinter/infected_test` | `keras_metadata.pb` | the same |
| `mkiani/unsafe-saved-model` | `keras_metadata.pb` | the same |
| `opendiffusion/sentimentcheck` | `model_opendiffusion/keras_metadata.pb` | the same |

`keras_metadata.pb` lies beside a TensorFlow SavedModel and holds the Keras
configuration, with the code of any Lambda layer. Cigua reads the same layer
in `.h5` and `.keras` files, and caught all 8 repositories that carry it
there. It said nothing about the file it cannot read, so the four passed as
clean.

modelscan missed one, `Yash2998db/totally_safe_model` (`python_model.pkl`),
which the other two flagged. Its opcodes call nothing that runs code while the
file is loaded. It brings a function, as compiled Python, that shows a picture
when the model is used. Cigua flagged it for importing a class of IPython, not
for that function. The study names the file, so it stays in the score, but
passing it is hardly a mistake. Every other named pickle calls a function that
runs code or a command, or opens a web page.

The nine dataset repositories of the study attack through a Python loading
script. No tool here reads a script as a model file, and none caught one (0 of
9 each). They are not in number 1.

## What Cigua flagged without reason

All files that a tool flagged were read opcode by opcode with `pickletools`,
which loads nothing. None of the 8 safe pickles holds an attack.

| File | What Cigua said | What it is |
|---|---|---|
| `optimum-intel-internal-testing/tiny-stable-diffusion-torch` `unet/diffusion_pytorch_model.bin` | an unknown import, `<extension>.530726190` | Raw weights. Cigua looks at each tensor in the archive, and the first bytes of this one happen to be pickle codes |
| `timm/mobilenetv3_small_050.lamb_in1k` `pytorch_model.bin` | `<extension>.15895` | the same |
| `d0rj/rut5-base-summ` `optimizer.pt` | `<extension>.18992` | the same |
| `zenosai/MonkeyOCRv2-B-Parsing` `preprocessor1.pth` | `<extension>.48` | the same |
| `optimum-intel-internal-testing/tiny-random-ibert` `pytorch_model.bin` | `<unknown>.<unknown>` | the same |
| `Anzhc/Anzhcs_YOLOs` `Anzhc Breasts Seg v1 1024n.pt` | `ultralytics.utils.loss.v8SegmentationLoss` is not on the safe list | A class. Its name starts with a small letter, so Cigua took it for a function |
| `Aryant050/Stock_Market` `branch-b/branch_b_15m.ckpt` | five metric classes of `pytorch_forecasting` are called with text that could be a command, `(` | The classes are stored with the letters of their own name (`M`, `A`, `E`, `(`, `)`) as arguments. Two functions of `torchmetrics` and one block of raw weights are flagged as well |
| `Aryant050/Stock_Market` `branch-b/probe_15m_v2.ckpt` | the same, without the weights | the same |

Five of the eight have one cause, and it is the worst of them: whether it
strikes depends on chance, and a model with more tensors has more chances. It
struck 6 of the 147 PyTorch archives with weights in this set, the first
`Stock_Market` file included.

Cigua also flagged 14 of the 358 safe files that hold no pickle (3.9%). All 14
are GGUF files, of 58 in the set (24%), and all for their chat template: for 13
it says that they build an attribute name in a way the reader does not
compute, and one is too long for the reader. Every computed lookup in these
templates was read: each takes a label from a small table that the template
defines itself, or walks through a text by position. None reaches for a Python
internal.

- DeepSeek V4.1 Flash, nine builds: `ggml-org` (1), `unsloth` (2),
  `AtomicChat` (2), `Abiray` (2), `ISTA-DASLab` (1), `rSalone` (1)
- `ggml-org/GLM-5.3-Flash-GGUF`
- `unsloth/Kimi-K3-GGUF`, the one that is too long
- three small test models of `ggml-org-dev`: `tiny-granite-switch-4.1-8b`,
  `tiny-lev` and `tiny-Bespoke-Nimble-9B-v3`

A further 20 safe files, 13 of them pickles, pass the gate with a warning that
they "could not be fully parsed". Most are small old-format checkpoints in
which raw weights follow the pickle. They count as errors here, not as
flagged. picklescan and modelscan could not read 5 of the 245 safe pickles
each.

## The same data, counted in other ways

| | Cigua | picklescan, file | picklescan, directory | modelscan |
|---|---|---|---|---|
| Publishers with a malicious repository caught, of 35 | 32 | 28 | 27 | 34 |
| Malicious files, each content once, of 51 | 47 | 35 | 34 | 50 |
| Malicious repositories with any file flagged, of 56 | 52 | 44 | 44 | 55 |
| Safe pickles flagged without `training_args.bin`, of 168 | 8 | 0 | 0 | 0 |
| Safe files that hold no pickle, flagged of 358 | 14 | 0 | 0 | 0 |

On the same 56 repositories Cigua caught 8 that picklescan did not and missed
none that it caught (exact McNemar test, p = 0.008; all 8 are Keras files).
Against modelscan it caught 1 that modelscan missed and missed 4 that it
caught (p = 0.38), so this set does not show which of the two is better. On
the safe pickles the difference from each of the two is 8 to 0 (p = 0.008).

## How it was done, and what went differently

- **Malicious files.** The collection of the
  [MalHug study](https://arxiv.org/abs/2409.09368)
  ([data](https://zenodo.org/records/13850049), CC BY 4.0): 70 of its 100
  repositories, those whose archive is 50 MB or less. 61 are models. Five
  were taken out because Cigua had been developed on them or on a file they
  hold: four that the protocol expected, and `ScanMe/Models`, which the list of
  known files caught. 56 are left.
- **Safe files.** 713 files of widely used Hugging Face models; 603 after
  those seen before and repeated contents were taken out. 245 of them hold a
  pickle. The protocol allowed 700 files with a pickle extension, and the
  8,000 most downloaded models gave only 413.
- **Files that were skipped.** `safe-skipped.tsv` gives "curl exit 56" for
  5,397 files. They were not network faults: the curl of this computer (8.7.1)
  answers 56 when a file is larger than the limit of 10 MB. 150 of them,
  drawn at random, were looked up, and each exists and is larger.
- **modelscan and numpy.** modelscan 0.8.8 cannot read `.npy` and `.npz` files
  with the numpy that its installation brought (2.5.5). 30 safe files are
  counted as errors for that reason. No malicious file is one.
- **The scanner did not change** between the freeze and this report, the
  scripts and the rules did not change after the download, and no file was
  scored twice. No item was flagged only because Cigua could not read it.

Frozen scanner: `plugins/pickle-scanner/scanner.py`, SHA-256
`c1d4bcfb23077cec8436098b56cc88a80355fca8dd6a786db7def9c93470e14f`; `cigua`,
SHA-256 `fde15ae8a5a4dc66e1b0fa9474c31c1573484e92cf0f3e5dfe23aa9ba7dd0343`,
built from the second commit of the protocol (`27ff9f1f` at the time; its hash
changed when the branch was put on a newer `main`). Python
3.13.1 for the scripts and Cigua, 3.12.13 for the other tools, with
tensorflow 2.20.0, h5py 3.16.0 and py7zr 1.1.4; macOS on arm64.

## Limits

- The attacks are old and simple, and the study found them partly with
  scanners of its time. The set says little about attacks that are made to
  get past a scanner; on those, see picklescan's own advisories in the
  [earlier report](2026-12-19-outside-files.md).
- 30 repositories are missing for size, which favours every tool.
- "Safe" rests on how widely a model is used. Only the flagged files were read
  by hand.
- The person who ran the test also wrote the scanner.
- These files are known now. A better number for Cigua needs a new set.

## What follows

The missing reader is row B662 of the [backlog](../../docs/backlog.md). The
false alarms are B663 (raw weights), B664 (chat templates) and B665 (class
names). Fixes come after this report, and the numbers above stay as they are.

## Data

In [2026-12-20-fresh-model-files](2026-12-20-fresh-model-files/): `malicious.tsv`
and `safe.tsv` (source, revision, path, SHA-256 and every tool's answer),
`safe-skipped.tsv`, and `tools.txt` with the versions of everything installed.
The files themselves are not in the repository: the malicious ones are
attacks. `fetch.py` downloads them again. The full output of every run and the
list that the safe files were taken from are kept outside the repository
(archive with SHA-256
`0ff73eebf8ffc23d33bc6f443dc498c38fc8e65a8a8bbe069d4e2acf06f63a29`).

```sh
cd hack/eval/model-files
python3 -I tables.py seen.sha256 seen-repositories.txt \
  ../../../bench/reports/2026-12-20-fresh-model-files/malicious.tsv \
  ../../../bench/reports/2026-12-20-fresh-model-files/safe.tsv
```
