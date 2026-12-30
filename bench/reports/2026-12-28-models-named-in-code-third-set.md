# Models named in code: the inventory on a third set of repositories (2026-12-28)

Two faults of the inventory's reader were fixed after the
[test of 2026-12-20](2026-12-20-models-named-in-code.md): a Hub address given
as the default of a `path`-like setting was not listed (B670), and a Hugging
Face dataset was listed as a model (B671). The
[protocol](../../hack/eval/model-names/PROTOCOL.md) ("Third set") fixed this
test before the reader was changed: six repositories picked by the same rule,
the reader frozen, both readers run before any label existed, the labels made by
a labeller that had seen neither, one score.

## Result

**The set cannot say whether the two fixes work.** No file of the six
repositories gives a Hub address as the default of a `path`-like setting, and
none downloads a dataset, so there was nothing for either fix to change. The
reader before the fixes (`0906060c`) and the one after them (`36b6f03d`) list
the same models, name for name; their outputs differ only in the time of
discovery. What it does show is that the fixes cost nothing here, and how the
reader does on six more repositories it had not seen.

| Repository | Models in main code, listed | Listed names without a label |
|---|---|---|
| haris-musa/excel-mcp-server | none labelled | none listed |
| yifanfeng97/Hyper-Extract | 123 of 138 | 0 of 123 |
| CopilotKit/OpenIntelligentUI | 7 of 9 | 0 of 7 |
| simonlin1212/Vibe-Research | 19 of 19 | 1 of 20 |
| theagentrouter/agent-router | 16 of 43 | 1 of 34 |
| voocel/ainovel-cli | 18 of 19 | 0 of 18 |
| **All** | **183 of 228 (80%)** | **2 of 202 (1%)** |
| All without Hyper-Extract, which holds more than half of the labels | 60 of 90 (67%) | 2 of 79 (3%) |

- **80% here against 39% on the set before is a difference between the
  repositories, not an improvement of the reader:** the reader before the
  fixes scores the same 80% here. The set before was dominated by a research
  code base (VLMEvalKit, 431 of 522 labels) that names models in ways these six
  do not.
- **The numbers the protocol asks beside these:** of the 45 misses, none is a
  Hub address under a `path`-like name; of the 2 wrong names, none is a dataset;
  no name is listed by one reader and not by the other. In main code 1 of 18
  computed names is listed as unresolved, and 2 of 3 model servers. Of the 744
  models named in tests 17 are listed, all in one repository's file of real
  provider models: the reader does not read tests.

## What it misses

| Misses | The name is | Example |
|---|---|---|
| 24 | the value of a header match in a Kubernetes example, beside a header name that says model | `value: us.amazon.nova-micro-v1:0` (agent-router, `examples/`) |
| 10 | the default of a setting that names a role, not a model | `"default_embedder": "text-embedding-v4"`, `"default_llm": "orcarouter/auto"` (Hyper-Extract) |
| 5 | an argument with the provider in front | `embedder="openai:text-embedding-3-small"`, `llm="vllm:Qwen3.5-9B@http://localhost:8000/v1"` |
| 3 | the example of a prompt in a command line tool | `example: "gpt-5-mini"` |
| 3 | a constant of an API feature, a comparison in code, a URL | `/v1beta/models/gemini-2.5-flash:generateContent` |

The first row counts the two environment values of OpenIntelligentUI's
`render.yaml` too (`value: chat-latest`): the key that says what they are is on
another line. The two wrong names are `claude-code`, a program, and
`converse-stream`, an action of an API path.

## Limits

- Six repositories, one labeller. The labeller read every row of main code and
  sampled documentation and the tests of agent-router; the numbers above rest on
  the main rows.
- The labeller was a language model given only the repositories, the label
  rules and the conventions of the earlier labels, without the reader, its
  output or the fixes. It saw general notes about this project in its context
  and reports that it used none.
- The rule asks for active repositories about language models of 1,000 to 5,000
  stars. Model research code, where both faults were found, is rare in that
  search, which is why neither fault appears.

## Data

[labels.tsv](2026-12-28-models-named-in-code-third-set/labels.tsv),
[notes.md](2026-12-28-models-named-in-code-third-set/notes.md) (the labeller's
decisions), `out/` (the frozen reader) and `out-before/` (the reader before the
fixes), `score.txt`, and `missed-and-extra.tsv`. The repositories and their
commits are in [third.tsv](../../hack/eval/model-names/third.tsv).
