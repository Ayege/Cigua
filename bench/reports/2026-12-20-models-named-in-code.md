# Models named in code: the inventory on six repositories nobody had looked at (2026-12-20)

`cigua inventory --path` reads code, container files, configuration and CI for
the models they name. Its reader was written on ten repositories, where it
finds 51 of 52 models. This is the test the
[protocol](../../hack/eval/model-names/PROTOCOL.md) fixed before the reader
existed: six repositories chosen by a rule, fetched after the reader was
frozen (commit `c411aee0`, `modelnames.go` SHA-256 `70e5778f…6499f`), labelled
by a labeller that had seen neither the reader nor its output, and scored
once.

## Result

| Repository | Models in main code, listed | Listed names without a label |
|---|---|---|
| CaviraOSS/LongMemory | 26 of 30 | 0 of 26 |
| microsoft/poml | 4 of 6 | 1 of 5 |
| OpenMOSS/MOSS-TTS | 3 of 55 | 1 of 4 |
| open-compass/VLMEvalKit | 170 of 431 | 100 of 270 |
| aoci-spec/aoci-code | none labelled | none listed |
| postgres-ai/database-lab-engine | none labelled | none listed |
| **All** | **203 of 522 (39%)** | **102 of 305 (33%)** |

In plain words:

- **The reader finds 39% of the models that new code names, against 98% on
  the repositories it was written on.** It was fitted to those ten, and the
  fit does not carry over. On one repository of the six it does well
  (LongMemory, 26 of 30). On the two research code bases it does badly.
- **A third of what it lists has no label.** 36 of the 102 lie in files the
  labeller set aside as catalogues, which the protocol does not count, leaving
  66 of 269. Of those, 53 are Hugging Face *datasets*, given as
  `repo_id='lmms-lab/Video-MME'` to download functions: the reader takes any
  `org/name` it is given for a model. 6 are models the labeller did not label
  (five timm SigLIP names such as `siglip_so400m_patch14_384`, and
  `Spatial-MLLM`). The other 7 are wrong: dataset and component names
  (`MVBench_MP4`, `Video-MME-v2`, `dit2`), a class name, a chat-template name,
  the name of an environment variable that holds a key (`InternVL2_PRO_KEY`)
  and `o1` from a substring test.
- **It names no secret.** None of the names it lists is a key or a token.

## What it misses, and why

The misses by the shape of the line, counted roughly by a script and then
checked by hand on a sample of 40:

| Misses | The name is | Example |
|---|---|---|
| about 160 | the default of a parameter, keyword, constant, environment variable or flag whose name says `path` | `def __init__(self, model_path='openbmb/MiniCPM-Llama3-V-2_5')`, `MODEL_PATH="${MODEL_PATH:-OpenMOSS-Team/MOSS-TTS-v1.5}"`, `add_argument("--model-path", default=...)` |
| 74 | a key of a table: VLMEvalKit's own model keys (`'GPT4o_HIGH': (1, 1)`) and command lines in `package.json` | `--answerer=openai:gpt-4.1-mini` |
| 22 | one entry of a list or table | a score table in a workflow file |
| 12 | a weight file or its URL | `backbone_gguf: weights/MOSS-TTS-GGUF/MOSS_TTS_Q4_K_M.gguf` |
| about 40 | other | local weight paths in YAML |

The first row is one gap: the reader treats a value under a `path` name as a
file path. A Hub address under `model_path` is a model, and that is the most
common way research code names one. The second row depends partly on the
labeller's calls: VLMEvalKit's own short keys for models (`GPT4o`,
`InternVL3-8B`) are labelled as models, which the labeller noted as a call the
scorer may want to reverse. The score above keeps them, as the protocol says.

## How it was done

- The six repositories came from GitHub's repository search by the protocol's
  rule (two each for Python, TypeScript and Go; every repository looked at, and
  why each was taken or not, is in `repositories.tsv`).
- The inventory ran on each before any label existed. Its outputs were stored
  and not opened until the labels were done.
- One labeller (an AI agent) wrote the rules of labelling and labelled four
  repositories itself. Copies of it, given the same written rules, did parts
  of the two largest. It then read every part and checked them with a script
  that lists every quoted string with a model family's shape that has no
  label. One copy handed part of its share to a helper whose brief the
  labeller did not see. Its notes, with every judgement call, are in
  `notes.md`.
- Names are compared as written. A prefix such as `openai/` or `ollama:` is
  part of the name on both sides; one miss differs only by such a prefix.
- 372 labels in prose and 34 in tests are not counted, as the protocol says:
  the reader reads neither.
- The reader reads code for model names in 0.9 s on 2,300 files and 1.7 s on
  3,900, where the inventory took about 0.1 s before.

## Limits

- One labeller, and it is an AI agent; no second labeller checked its rows.
- VLMEvalKit holds 431 of the 522 labels, so the total is mostly one code base.
  The numbers by repository matter more than the total.
- The author of the reader saw about 20 development labels while writing it.
- Cisco's AI BOM, which reads code with a language model, could not be run
  beside it: version 1.10.1 refuses to run without a model.
- These six repositories are known now.

## What follows

Defaults under `path` names, and datasets taken for models, are fixed next:
a Hub address under a `model_path`-like name is listed, and a `repo_id` given
to a dataset download (`repo_type="dataset"`, `load_dataset`, a function or
file about datasets) is not. Both are fitted on these six repositories, so the
numbers above stay, and a third set is needed to measure the fixes.

## Data

In [2026-12-20-models-named-in-code](2026-12-20-models-named-in-code/):
`labels.tsv` and `notes.md` (the labeller's), `repositories.tsv` (the search
and the commits), `out/` (the inventory's output for each repository) and
`score.txt` (every miss and every name without a label).

```sh
python3 -I hack/eval/model-names/score.py \
  bench/reports/2026-12-20-models-named-in-code/labels.tsv \
  bench/reports/2026-12-20-models-named-in-code/out --show
```
