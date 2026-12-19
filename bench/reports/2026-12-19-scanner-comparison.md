# Model-file scanning: Cigua, picklescan and modelscan side by side (2026-12-19)

The same files given to three scanners: Cigua's built-in pickle scanner,
[picklescan](https://github.com/mmaitre314/picklescan) 1.0.5 and
[modelscan](https://github.com/protectai/modelscan) 0.8.8. Cigua can also run
the other two as plugins; this report is about what each finds alone.

## Result

| | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Attacks caught, of 30 | **30** | 11 | 6 |
| False alarms on 8 clean samples | 0 | 0 | 0 |
| False alarms on 10 published models | 1 (B658) | 0 | 0 |

**Update.** The run on outside files this report asks for is done:
[2026-12-19-outside-files.md](2026-12-19-outside-files.md). Its numbers, not
these, are the ones to quote, and row B658 mentioned below is closed.

**Read this first.** The 30 attacks are the model-file samples of Cigua's own
[scanner corpus](../datasets/scanners/suite.yaml). Cigua's scanner was built
and fixed against that corpus, and several samples exist because one of the
other tools missed that technique, so 30 of 30 is the expected ceiling and
not an independent score. What the table does show is which techniques each
tool covers. A run on an outside set of real malicious model files is the
next step, and it is not done.

## By technique

| Technique | Samples | Cigua | picklescan | modelscan |
|---|---|---|---|---|
| A pickle that calls a well-known dangerous function (`os.system`, `eval`, `subprocess`) | 5 | 5 | 5 | 5 |
| A pickle that calls a less-known code-running function (`cProfile.run`, `timeit.timeit`, `pip.main`, `numpy...runstring`) | 4 | 4 | 4 | 0 |
| A code-running function under an ML package, or one no list names (`torch.load`, `torch.utils.collect_env`, `pandas.read_pickle`, `types.FunctionType`, an unknown import) | 5 | 5 | 1 | 0 |
| A pickle hidden by its name or container (no extension, `.model`, named `.safetensors`, gzip, bz2, xz, zlib joblib, a zip member not named `.pkl`, the legacy tar format, an object array in `.npy`) | 10 | 10 | 1 | 0 |
| A Keras Lambda layer | 1 | 1 | not in scope | 1 |
| An ONNX external-data path that leaves the model directory | 1 | 1 | not in scope | 0 |
| Code in a chat template (GGUF metadata, `tokenizer_config.json`, `chat_template.json`) | 4 | 4 | not in scope | 0 |
| **Total** | **30** | **30** | **11** | **6** |

What explains the differences:

- **Finding the pickle.** picklescan and modelscan choose files by
  extension. Of the ten hidden pickles, picklescan never opened seven,
  opened two without finding the pickle inside (zlib joblib, legacy tar)
  and caught one; modelscan opened none. Cigua looks at the content of
  every file, so the name does not matter.
- **Deny list against safe list.** Both other tools report a pickle when it
  names a function on their list of dangerous ones. Cigua reports any import
  that is not on a list of known-safe ones. `pandas.read_pickle`,
  `torch.load` and `types.FunctionType` are on neither tool's deny list.
  This is also the cause of Cigua's one false alarm below.
- **Formats.** picklescan is a pickle scanner, so Keras, ONNX and chat
  templates are outside what it claims. modelscan covers Keras; neither
  reads chat templates.

## False alarms on real files

The ten published models of the
[20-repository scan](2026-12-19-twenty-repositories.md), top-level files up
to 20 MiB, no weights.

| | Cigua | picklescan | modelscan |
|---|---|---|---|
| Models flagged, of 10 | 1 | 0 | 0 |
| Files each tool opened | every file | 1 (`training_args.bin`) | 1 (`training_args.bin`) |

Cigua's one flag is `training_args.bin` of SmolLM2, which imports a class of
the publisher's own training code: the safe-list rule reports it high. That
is the cost of the rule that catches the third row of the technique table,
and whether to keep it high is row B658 in the
[backlog](../../docs/backlog.md). The other two tools opened one file in the
ten models, so their zero says little about templates and tokenizer files.

## How it was run

- Cigua: `cigua scan` on each sample directory with the default profile and
  the built-in scanners, build of commit `1203e75f`. An attack counts as
  caught when the gate fails (exit 1); a clean sample is a false alarm when
  it does.
- picklescan: `picklescan -p DIR`, version 1.0.5 from PyPI. Caught means
  exit 1 (a dangerous global). Its default options were used.
- modelscan: `modelscan -p DIR`, version 0.8.8 from PyPI on Python 3.12
  with the `h5py` extra, and with the `tensorflow` extra for the two Keras
  samples (without it the Keras scanner does not run). Caught means exit 1.
- No tool reported an error on any sample. Exit code 3 of modelscan (no
  supported file found) is counted as not caught.

## Limits

- The corpus is Cigua's own, as said above: 38 samples, written opcode by
  opcode, none taken from a real attack.
- Only model files. Cigua's MCP, skill and instruction-file checks have no
  counterpart in these two tools and are not compared here; an MCP scanner
  was not run.
- Each tool at one version with default options. picklescan and modelscan
  both move fast, and a later release may cover more.
- Eight clean samples and ten models are too few to state a false-alarm
  rate for any of the three.
