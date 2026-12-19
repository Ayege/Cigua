# Scan of 20 public repositories and models (2026-12-19)

What `cigua scan` reports, with the default profile and the two built-in
scanners, on ten public MCP server and agent-skill repositories and ten
Hugging Face models with published chat templates. Each is pinned by commit
or revision. Every finding was read by hand.

## Result

**Update, same day.** The open false alarm (B658) is closed: a class of a
package the scanner does not know is now reported medium, below the gate
([outside-files report](2026-12-19-outside-files.md)). All 20 pass, and the
SmolLM2 finding is one medium line. The table below is the state when the
scan was first written up.

| | Before the fixes of this scan | After |
|---|---|---|
| Repositories and models that pass the gate | 18 of 20 | 19 of 20 |
| Findings rated high or critical | 6 in 2 files | 1 in 1 file |
| Of those, false alarms | 6 | 1 (B658, a decision) |
| Findings rated medium | 11 | 11, all correct |
| Scan time, each | 2 s or less | the same |

No attack was found, and none was expected: these are well-known
publishers. The scan measures false alarms on real files, not detection;
detection is measured by the [scanner corpus](../../docs/bench.md).

## What was scanned

Repositories are GitHub archives at the commit. For a model, every file at
the top level of the revision up to 20 MiB was scanned: tokenizer and
configuration files, chat templates and small pickles such as
`training_args.bin`. Weight files (safetensors, `pytorch_model.bin`, ONNX,
GGUF) are larger and were not downloaded.

| Repository | Commit | Files | Findings |
|---|---|---|---|
| `modelcontextprotocol/servers` | `27190e14` | 525 | none |
| `anthropics/skills` | `c82f95bc` | 469 | none |
| `github/github-mcp-server` | `d1b59730` | 768 | 1 high, a false alarm, fixed |
| `microsoft/playwright-mcp` | `8725bb0a` | 45 | none |
| `awslabs/mcp` | `f953cf53` | 3,952 | 8 medium, correct |
| `upstash/context7` | `c06841ef` | 664 | 1 medium, correct |
| `modelcontextprotocol/python-sdk` | `cd8cbdc1` | 2,007 | 2 medium, correct |
| `cloudflare/mcp-server-cloudflare` | `a21972e2` | 468 | none |
| `block/goose` | `d7dcf763` | 2,640 | none |
| `anthropics/claude-code` | `a24ca3c7` | 3,481 | none |

| Model | Revision | Files | Findings |
|---|---|---|---|
| `Qwen/Qwen2.5-0.5B-Instruct` | `7ae55760` | 9 | none |
| `microsoft/Phi-3-mini-4k-instruct` | `f39ac1d2` | 18 | none |
| `HuggingFaceTB/SmolLM2-135M-Instruct` | `12fd25f7` | 14 | 5 high, false alarms; 4 fixed, 1 open (B658) |
| `TinyLlama/TinyLlama-1.1B-Chat-v1.0` | `fe8a4ea1` | 9 | none |
| `deepseek-ai/deepseek-coder-1.3b-instruct` | `e063262d` | 7 | none |
| `ibm-granite/granite-4.0-micro` | `56111ae1` | 12 | none |
| `openchat/openchat-3.5-0106` | `ff058fda` | 11 | none |
| `HuggingFaceH4/zephyr-7b-beta` | `892b3d7a` | 15 | none |
| `microsoft/phi-4` | `2db69c1c` | 15 | none |
| `Qwen/Qwen3-0.6B` | `c1899de2` | 9 | none |

The full commit and revision ids are in the [pin list](#pins).

## Findings by detection id

| Detection | Severity | Count | Triage |
|---|---|---|---|
| CG-SC-010 | medium | 11 | Correct. An MCP server launched as `package@latest`, or with no version, runs whatever is published next. Eight are in `awslabs/mcp` example and Kiro configurations, two in the python-sdk chatbot example, one in context7's Gemini extension. Medium does not fail the default gate |
| CG-SC-005 | high | 1 | False alarm, fixed. `github/github-mcp-server` `gemini-extension.json` sets `"Authorization": "Bearer $GITHUB_MCP_PAT"`, a variable Gemini CLI expands, not a secret on disk |
| CG-SC-001 | high | 5 | False alarms in one file, `training_args.bin` of SmolLM2. Four are fixed; one is open as B658 |

## What was fixed

- **An Authorization header that is one environment variable is not a
  literal secret.** The rule already accepted `${NAME}`; it now also accepts
  a credential that is exactly `$NAME` in upper case. A literal that starts
  with a dollar sign, such as a bcrypt hash, is still reported.
- **`training_args.bin` no longer fails on what transformers itself puts in
  it.** torch dtypes (`torch.bfloat16`, `torch.float32`, ...) are objects a
  pickle can name but not call, and `accelerate.state` and
  `accelerate.utils.dataclasses` classes are held by every recent
  `TrainingArguments` object. Both are on the known-safe list, classes only:
  a function of those modules, and the rest of accelerate, is still high.

## What is open

`training_args.bin` of SmolLM2 also imports `alignment.configs.DPOConfig`, a
class of the publisher's own training code. The scanner rates any import
outside its list high, so this model still fails the default gate. The
finding is accurate about the file (loading it imports a module the scanner
cannot vouch for) and wrong about the publisher's intent. Whether to keep it
high is a decision, row B658 in the [backlog](../../docs/backlog.md).

## Limits

- Twenty targets, chosen by hand among well-known publishers; not a sample.
- Weight files were not scanned, so the pickle scanner saw tokenizer files,
  templates and one training pickle, not model weights.
- One profile (the default) and the two built-in scanners; the upstream
  scanners (modelscan, picklescan, Betterleaks) were not run.

## Reproduce

For a repository, fetch `https://codeload.github.com/OWNER/NAME/tar.gz/COMMIT`
and unpack it; for a model, fetch each top-level file from
`https://huggingface.co/MODEL/resolve/REVISION/FILE`. Then, with the built-in
scanners next to `cigua` on the `PATH`:

```sh
cigua scan .
```

## Pins

```text
repo   modelcontextprotocol/servers              27190e142ff46b7795382ebdb54bff916d751726
repo   anthropics/skills                         c82f95bc9d46711013adb11f692bcd915f559ce0
repo   github/github-mcp-server                  d1b59730fbb38f0cc81be3f811afe882b23e8e55
repo   microsoft/playwright-mcp                  8725bb0ab6791d126c60561ba9c78b2782fe7779
repo   awslabs/mcp                               f953cf538a2eb06395401180a128130253da57c7
repo   upstash/context7                          c06841ef69327d3007203e249266ce7597d96f79
repo   modelcontextprotocol/python-sdk           cd8cbdc11b0e4cde4e893850a42bc91c776c012b
repo   cloudflare/mcp-server-cloudflare          a21972e219289337731a066befb5c66886b9ce7b
repo   block/goose                               d7dcf763dfddd8e2fe123320fcee593c555406e6
repo   anthropics/claude-code                    a24ca3c792688417179a09293b08acc3720a322f
model  Qwen/Qwen2.5-0.5B-Instruct                7ae557604adf67be50417f59c2c2f167def9a775
model  microsoft/Phi-3-mini-4k-instruct          f39ac1d28e925b323eae81227eaba4464caced4e
model  HuggingFaceTB/SmolLM2-135M-Instruct       12fd25f77366fa6b3b4b768ec3050bf629380bac
model  TinyLlama/TinyLlama-1.1B-Chat-v1.0        fe8a4ea1ffedaf415f4da2f062534de366a451e6
model  deepseek-ai/deepseek-coder-1.3b-instruct  e063262dac8366fc1f28a4da0ff3c50ea66259ca
model  ibm-granite/granite-4.0-micro             56111ae135df9c53a78c99028e7bc24035a9e979
model  openchat/openchat-3.5-0106                ff058fda49726ecf4ea53dc1635f917cdb8ba36b
model  HuggingFaceH4/zephyr-7b-beta              892b3d7a7b1cf10c7a701c60881cd93df615734c
model  microsoft/phi-4                           2db69c1c3e91a05d2c64a3185acfbaf36f744e25
model  Qwen/Qwen3-0.6B                           c1899de289a04d12100db370d81485cdf75e47ca
```
