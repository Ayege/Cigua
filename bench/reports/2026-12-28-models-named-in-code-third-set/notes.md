# Labelling notes, six repositories

`labels.tsv`: 2,485 rows. `work/check.py` (python3 -I) confirms that every name occurs on its stated line, that
kinds and places are valid, and that no (repository, file, name) repeats.

## How I searched
- `rg --hidden` over all text files for model families, values of model keys (`model`, `modelName`, `default_model`,
  `modelNameOverride`, `value:` in routes), environment and CLI reads, provider clients, and serving commands and images.
- From those hits I chose the names by hand, one list per repository with a kind for each name. `work/build.py` then
  located each listed name in every file (longest match, place from the path, comment/docstring detection) and
  `work/final.py` applied corrections and hand-added rows.
- I read every `main` row with its line. For `docs` and `test` I read one sample line for each name and place in
  agent-router and for `docs` elsewhere, and every `test` row in the other repositories. I did not read all
  agent-router docs/test rows (versioned docs, cassettes) one by one.
- A last pass (`work/cross.py`) listed family-like tokens with no label; `site/versioned_docs/version-0*` was left out
  of that pass only.
- `line` is the first use as a name. An earlier occurrence only inside a URL path or a longer id is not counted, unless
  it is the file's only one.

## Catalogues left out
- `voocel_ainovel-cli/internal/models/models_generated.go`, whole file: generated OpenRouter snapshot of 2026-05-31,
  about 206 models.

## Labelled although they could be seen as catalogues
- Hyper-Extract `docs/{en,zh}/concepts/provider-system.md` lines ~15-37 and the model table in `README.md`/`README_ZH.md`
  (lines ~248-255): compatibility tables.
- Hyper-Extract `hyperextract/utils/client.py` lines 31-265: provider presets, one default for each provider.
- Vibe-Research `desktop/src/verticals/finance/lib/ai-models.ts` lines 70-83: the UI's preset list.
- agent-router `internal/apischema/openai/openai.go` lines 43-68 and 9119-9122: named constants.

## Doubtful cases and decisions
Kinds
- `BAAI/bge-m3` in Hyper-Extract is `hosted` where the file's first use is the Runcrate API (client.py, test_config.py,
  test_client.py, cli/commands/config.md, en provider-configuration.md), `open` elsewhere (vLLM).
  provider-system.md and cli/commands/config.md use it both ways.
- Open-weight models served by Bedrock, Groq, SambaNova, DeepInfra, BitDeer, Cerebras and similar are `hosted`; those in
  inference pools, Ollama and vLLM are `open`.
- GPT-3 is `hosted`, BERT is `open`; both occur only as subject matter in sample documents. "BERT series" is a family
  and is left out.
Names
- `vllm:Qwen3.5-9B`, `vllm:bge-m3`, `ollama:qwen3:8b`: the `@http...` part of the spec is dropped.
- Router aliases `orcarouter/auto` and `trustedrouter/auto`, and moving aliases `chat-latest`, `jev-latest`,
  `jev-preview`, are labelled. NeMo Switchyard's `coding-auto` is not.
- Versioned families in prose (`Gemini 3`, `GPT-5`, `Claude 3`) are labelled; wildcards (`GPT-5.x`, `glm-5.x`,
  `zai-org/GLM-5.x`, `gemini-3-pro*`) are not.
- A display label beside its id on the same entry (ai-models.ts) has no row. Other spellings in one file do.
- Test names with a release form are labelled even if doubtful as releases (`gpt-4.7`, `gpt-4-mini`, `gemini-10-pro`,
  `gemini-2.5-flash-pro`, `gpt-5-nano-mini`, `text-embedding-3`). Server-returned ids (`babbage:2023-07-21-v2`) too.
- Left out as invented or placeholder: `claude-100.1`, `babbage-002-wrong`, `gpt-4.1-nano-wrong`,
  `claude-3-sonnet-override`, `gpt-4o-override`, `gpt4.4444`, `llama3.3333`, `text-embedding-4-ultra`, `gpu-o4`,
  `prod-gpt4`, `claude-x`, `gemini-x`, `gpt-x`, `claude-test`, `gemini-example`, and unversioned `claude-sonnet`,
  `gemini-flash`.
- Left out as substring tests: `opus-4-5`, `sonnet-5-5` and the like in agent-router `anthropic_helper.go`, and
  `gemini-3-pro` at `gemini_helper.go:661`. The model names in their comments are `docs`. `sonnet-5-5`/`haiku-5-5` in
  the release notes are left out as well.
- Left out: `/path/to/qwen3.5-9b-gptq-marlin` (placeholder path); URL anchors and documentation URLs; `V4.1-Flash`
  shorthand in Vibe-Research; `claude-code-20250219` (beta header); product and CLI versions; run names such as
  `gpt56-full-1` and `claude-opus5-full`.
- Inference-pool resource names `vllm-llama3-8b-instruct...` are not models, except in agent-router
  `docs/proposals/003-epp-integration-proposal/proposal.md:249`, where it is the `x-ai-eg-model` value.
Places
- agent-router `internal/testing/*` is `test`; `site/**`, `docs/**` and `release-notes/**` are `docs`, including JSON and
  TypeScript there. Go doc comments are `docs`.
- Vibe-Research `providers/*.json`: `default_model` is `main`; names in the notes strings are `docs`.
- Names in prompts, error messages and commented-out config keys are `docs` (ainovel `setup.go:146`, Hyper-Extract
  client.py messages). The example models in agent-router `cmd/aigw/interactive.go` are `main`, because the program
  prints them into a request for the user.
Computed and server
- agent-router's translators pass the request's model through and get no row; the `modelNameOverride` setting has three.
- Vibe-Research UI/browser settings (llmStore.ts, Settings.tsx) have no row. `batch.ts` and `provider_matrix.ts` read
  `--model` and hand it on; they are labelled because they read it.
- Settings with a literal default in the same file (CopilotKit `LLM_MODEL`, `JEV_MODEL`; Hyper-Extract
  `HE_TEST_LLM_MODEL`, `HE_TEST_EMBED_MODEL`) have no computed row.
- No server row: `ghcr.io/llm-d/llm-d-inference-sim:v0.4.0` (agent-router `examples/inference-pool/base.yaml:495`, a
  simulator), the llm-d endpoint picker, and `ollama pull`.
- `alpine/ollama` has four server rows by the image rule, although these compose files run it only to pull models (entrypoint `sh`).

## Nothing to label
- `haris-musa_excel-mcp-server`: 0 rows. It names only products (Claude, Cursor, Codex, Gemini CLI).

## Not read
- Lock files (go.sum, package-lock, pnpm-lock, uv.lock), binaries, `formula_golden.json`, and lines over 20,000
  characters in the last pass. Files without any pattern hit were not opened.
