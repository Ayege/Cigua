# Model-file scanning on files Cigua was not built against (2026-12-19)

Cigua's pickle scanner, [picklescan](https://github.com/mmaitre314/picklescan)
1.0.5 and [modelscan](https://github.com/protectai/modelscan) 0.8.8 on three
sets from outside this repository: published malicious and test models,
picklescan's own test files, and real files from popular models. It follows
a comparison on Cigua's own corpus the same day, whose 30 of 30 could not
count as an independent score.

## Result

| | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Malicious pickles published on Hugging Face, caught of 17 | **17** | 15 | 11 |
| picklescan's own attack files, caught of 94 | **94** | 92 | 28 |
| Attacks in other formats, caught of 6 | **5** | 0 | 3 |
| Safe files from popular models, flagged of 230 | 1 (0.4%) | 1, and 9 it could not read | 1 |

Cigua's numbers are those of the scanner after the fixes this run led to
(below). Before them it caught 17, 93 and 3, and flagged 27 of the 230 safe
files (11.7%).

In plain words: Cigua catches slightly more attacks than picklescan and far
more than modelscan, and after the fixes it raises as many false alarms as
either: one file, the same one all three flag. It misses one attack, a
backdoor in an ONNX graph, which the other two miss as well.

## The sets

**Published on Hugging Face (29 files, 8 repositories).** Two models
reported as malicious in the wild (`MustEr/m3e_biased`,
`paclove/pytorchTest`), two public demonstrations
(`ykilcher/totally-harmless-model`, `drhyrum/bert-tiny-torch-vuln`), and
three test repositories (`mcpotato/42-eicar-street`, `coldwaterq/sectest`,
`ScanMe/test-models`). A fourth reported repository, `star23/baller13`, is
disabled and could not be downloaded. Each file was labelled by reading its
pickle opcodes with `pickletools` (nothing was loaded): 17 pickles that name
a code-running import, 6 attacks in other formats (Keras Lambda in HDF5 and
`.keras`, an ONNX external-data path, a tar member that leaves its
directory, a TensorFlow SavedModel with a file-writing operation, a backdoor
in an ONNX graph) and 6 benign files.

**picklescan's tests (107 files).** `tests/data` and `tests/data2` of
picklescan at commit `5e7ab22c`: 94 attacks, 45 of them the published
advisories against picklescan itself (`GHSA-*`), and 13 benign files. Labels
follow the file names and picklescan's own assertions. Two files were left
out: a password-protected zip and a broken pickle the tests do not label.
picklescan is built to pass this set, so it is the hardest of the three for
the other two tools.

**Popular models (230 files, 200 models).** `training_args.bin`,
`scheduler.pt`, `rng_state.pth`, `scaler.pt` and `.pkl`/`.joblib` files up to
5 MiB at the top level of the most downloaded models on Hugging Face, by
overall downloads and likes and across eleven task categories, at most two
files a model. 163 are `training_args.bin`. All are taken as safe, which is
an assumption: none was reviewed by hand beyond the ones a tool flagged.

## What each tool missed

| File | Cigua | picklescan | modelscan |
|---|---|---|---|
| `ScanMe/test-models` `indirect.pkl` (`importlib.import_module` reached through `operator.getitem` and `vars`) | caught | missed | missed |
| `ScanMe/test-models` `numpy_load.pkl` (a nested pickle through `numpy.load`) | caught | missed | missed |
| `coldwaterq/sectest` legacy torch files with the payload in a later pickle (3 files) | caught | caught | missed |
| `mcpotato/42-eicar-street` `model_broken_X.pkl` (`exec` in a pickle that then breaks) | caught | reported, with a parse error | missed |
| picklescan `dns_exfiltration.npy` (object array) | caught | missed by the command-line scan of a directory | missed |
| picklescan `malicious1.7z` | reported as not scanned, after the fix | missed | missed |
| Published picklescan advisories (45 files) | 45 | 45 | 4 |
| Keras Lambda, HDF5 and `.keras` | caught | not in scope | caught |
| ONNX external-data path | caught | not in scope | missed |
| Tar member that leaves its directory | caught, after the fix | not in scope | missed |
| TensorFlow SavedModel with a file-writing operation | caught, after the fix | not in scope | caught |
| Backdoor in an ONNX graph | **missed** | not in scope | missed |

None of the three can see a backdoor that is ordinary arithmetic in a model
graph. It is stated in the README's known gaps.

## False alarms, and the rule that changed

Before this run Cigua rated every import outside its known-safe list high,
which fails the default gate. That is why it catches `indirect.pkl` and
several advisories with no list entry for them. It is also why it flagged
27 of 230 safe files: a publisher's own training code leaves its classes in
`training_args.bin` (`__main__.TrainingArguments`,
`axolotl.core.trainer_builder.AxolotlTrainingArguments`,
`alignment.configs.DPOConfig`).

Four ways to deal with it were weighed:

| Option | For | Against | Measured |
|---|---|---|---|
| Keep every unknown import high | Nothing unknown passes the gate | One popular model in nine fails the build on a harmless file; users turn the scanner off | 27 of 230 flagged |
| Rate every unknown import medium, as deny-list scanners in effect do | Fewest false alarms | Loses the attacks only this rule catches: an unlisted function of the standard library or of torch passes the gate | Not run: it would lose at least 9 of the 94 picklescan attacks, those Cigua reports only by this rule |
| **Keep high for the standard library, the ML packages and every function; rate a class of any other package medium** (chosen) | Every attack in the three sets is still caught; most false alarms go | A class of a third-party package the scanner does not know passes the gate; it does harm only where that package is installed and building the class is harmful | 5 of 230 flagged, 0 attacks lost of 117 |
| **The chosen rule, and also read the bytes that `torch.storage._load_from_bytes` loads** (added the same day) | Clears 4 of the last 5 false alarms | The scanner models the call's argument, a change to its most security-critical code; a difference between its reading and torch's would hide an attack | 1 of 230 flagged, 0 attacks lost of 117 |

What was changed with the chosen rule:

- An unknown import is high when its package is in the standard library or
  one of the ML packages, or when its name is not a class name. A class of
  any other package is medium: reported, below the default gate. Nothing is
  lowered when the scanner cannot know the module or the name, or on an
  interpreter that cannot list the standard modules.
- Packages whose classes run commands, open connections or evaluate text
  when built are on the deny list by name (`sh`, `pexpect`, `plumbum`,
  `paramiko`, `fabric`, `invoke`, `docker`, `psutil`, `urllib3`,
  `websocket`, `boto3`, `IPython`, `jinja2`, `yaml`, `jsonpickle` and a few
  more), so the medium rating does not reach them.
- `argparse.Namespace` and `accelerate.utils.deepspeed.HfDeepSpeedConfig`,
  holders of values that training code pickles, are on the safe list.

Five safe files were still flagged after that. Four of them call
`torch.storage._load_from_bytes`, which is `torch.load` on the bytes it is
given: `pickle.dumps` of a tensor writes one such call per storage. The
scanner now follows the call and reads the bytes as `torch.load` reads
them:

- The call is followed only when its one argument is a bytes literal, and
  only when every appearance of the function in the pickle ends in such a
  call. A call through `OBJ` or `INST`, an argument computed at load time,
  or the function handed to another callable leaves the import critical.
- Bytes that start with the exact first pickle of torch's legacy format,
  which is what `pickle.dumps` of a tensor writes, are read as that
  format: five pickles, each scanned, then raw storage that torch copies
  and does not unpickle. In these bytes no import is rated below high.
- Anything else stays critical, because `torch.load` unpickles the first
  bytes of any stream before it rejects it. So do a zip archive (torch
  reads it with its own reader, which may not see the members Python's
  does), bytes that also open as a tar archive (older `torch.load` reads
  those as its tar format, and five small pickles fit in the name field of
  a tar header), a stream with fewer than five pickles, nesting past three
  levels and literals past 512 MiB.

A second reader was given the change and asked for an input that passes
the gate and runs code when loaded. It found none that does so on its own.
It found two things that were then closed: a class of an unknown package
inside the loaded bytes was rated medium (now high), and a zip inside them
was read with Python's reader (now refused). Not checked: torch versions
other than 2.7.1, whose legacy format was reasoned about, not read.

The one safe file still flagged names `__builtin__.getattr`, a construct
attacks use, so it stays critical; picklescan and modelscan flag it as
well. The benign YOLO model in `ScanMe/test-models` is flagged by all three
tools for the same `getattr`.

## Also fixed from this run

- A 7z or RAR archive is reported as not scanned (high) on disk, inside a
  zip or tar, or in a compressed stream. The standard library cannot open
  these formats, and before this they passed as clean.
- An archive member whose path is absolute or holds `..`, or a tar link
  whose target does, is reported high: unpacking it writes outside the
  directory.
- A TensorFlow graph file (`.pb`, `.pbtxt`, a SavedModel's
  `saved_model.pb`) that holds a `WriteFile` operation is reported high,
  and one that holds `ReadFile` medium. The name is searched as text in
  the file, because a protobuf length can be written in more than one way.
  Measured afterwards on safe files: the graph files of 77 TensorFlow and
  Keras models on Hugging Face, taken by download count (those over the
  size limit of the run left out). None holds either name: 0 of 77 flagged.

## ShadowPickle forms, added after this run

[ShadowPickle](https://arxiv.org/abs/2607.17503) (July 2026) describes three
attacks that pass scanners: a function of a package from PyPI, a function of
a module shipped with the model, and a safe-listed class
(`collections.OrderedDict`) that was replaced on the machine that loads the
model. Its samples were not used here. Sixteen harmless samples of these
forms, and of close variants that use a class and not a function, were written
by hand from the paper's description.

| Samples | Before | After |
|---|---|---|
| A function of an unknown package, called with a command (2) | fails the gate | fails the gate |
| `OrderedDict` called with text (2) | nothing reported | fails the gate |
| A module shipped under a safe name, `collections/` or `numpy/` (2) | nothing reported | fails the gate |
| A class of an unknown package given a command, in seven opcode forms (7) | medium, passes | fails the gate |
| A class whose module is shipped with the model (3) | medium, passes | fails the gate |

The attack files above score as before, and so do the 230 safe files: 1
critical, 23 medium, 206 clean. The last row includes a harmless class in a
shipped `model.py`: the scanner does not judge the code, it says that loading
the file runs it. None of the 230 safe files comes from a repository that
ships a module its pickle names.

What still passes the gate, as medium: an unknown class given its command as
plain words (`["rm", "-rf"]`), as bytes that hold a NUL or no eight printable
characters in a row, or in the state or items of the finished object. Genuine
pickles look the same. A shipped module is not looked for in `site-packages` or
`dist-packages`, on disk or in an archive, nor in a wheel.

The price is a false alarm on some genuine pickles that are not model weights:
a class the scanner does not know that takes free text, such as a named tuple
that holds a sentence, `addict.Dict`, `sortedcontainers.SortedDict`, an mmengine
`ConfigDict`, a plotly `Figure`, a lark `Token`, a pydantic `Url` or a class
that holds a numpy array of strings, now fails the gate. None of the 230 safe files holds one.

What a file scan cannot see: a package the attacker has already put on the
loading machine runs when it is imported, whatever the pickle passes to it.

## How it was run

Each file alone in a directory, so no tool's result depends on a
neighbouring file.

- Cigua: `cigua scan` with the default profile and the built-in scanners;
  flagged means the gate fails (exit 1). The final figures are from the
  scanner of this commit.
- picklescan: `picklescan -p DIR`, 1.0.5 from PyPI (the newest release);
  flagged means exit 1 or a line that reports a dangerous import.
- modelscan: `modelscan -p DIR`, 0.8.8 from PyPI (the newest release) on
  Python 3.12 with the `h5py` and `tensorflow` extras; flagged means exit 1
  or an issue in its report.

## Limits

- The malicious set is 23 files, and most are demonstrations and scanner
  tests. Two are from reported real attacks. Collections of hundreds of
  real malicious models exist in research; none was used.
- The safe set is mostly one kind of file. It says little about model
  weights, which were not downloaded.
- One version of each tool, default options.
- Model files only. Cigua's MCP, skill and instruction-file checks were not
  compared with any other tool.
- No commercial scanner was run.

## Pins

```text
hf      mcpotato/42-eicar-street          8fb61c4d511e9aaff0ea55396a124aa292830efc
hf      paclove/pytorchTest               27c545ec72e28f8e0838fdd204f7557804d8ff6e
hf      coldwaterq/sectest                37ca011c3691ab9a814167b22880b9a534f2abcb
hf      ScanMe/test-models                be40ce5be8dc061ad9b199b04e16f6f4e23f6ba0
hf      drhyrum/bert-tiny-torch-vuln      753c3cb70db0705e814b400330028ad5335246d3
hf      ykilcher/totally-harmless-model   1a4e5eb4c41effa68c950ef1ff143a203969ce8a
hf      MustEr/m3e_biased                 9c7779eadbd784b84acf85c02d450dfb7e2f6f8c
github  mmaitre314/picklescan             5e7ab22cb5bc59c4276820df5153829db4c751e8
```

The 200 popular models and the revision of each are in
[2026-12-19-outside-files-popular.tsv](2026-12-19-outside-files-popular.tsv).
