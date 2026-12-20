# Fresh set: labelling notes

`labels.tsv` has 1,051 rows over the six repositories. Each row was decided by reading the code
around the mention, and every row was checked by script: the file exists, the name is on the
stated line, and no (repository, file, name) pair appears twice. The check flagged 8 rows, all
`computed` rows whose name is an expression and not a literal on that line: `--answerer`,
`--judge`, `ai.model`, `runtime.model`, `params["model"]`, and three `model_path`-style rows
where the loader call spans several lines.

| repository | rows | hosted+open in main (headline) |
|---|---:|---:|
| open-compass_VLMEvalKit | 688 | 431 |
| OpenMOSS_MOSS-TTS | 243 | 55 |
| CaviraOSS_LongMemory | 59 | 30 |
| microsoft_poml | 45 | 6 |
| aoci-spec_aoci-code | 16 | 0 |
| postgres-ai_database-lab-engine | 0 | 0 |

| kind/place | main | test | docs |
|---|---:|---:|---:|
| hosted | 226 | 33 | 92 |
| open | 296 | 1 | 280 |
| computed | 114 | 2 | 3 |
| server | 0 | 0 | 4 |

## Who labelled what

One labeller, working from one written set of rules (the conventions below), with no access to
Cigua or its output. To keep pace on the two largest trees, the work was split into five parts.
Four parts were done by copies of the same labeller, briefed with the same conventions:

- VLMEvalKit `vlmeval/vlm/`;
- VLMEvalKit `vlmeval/dataset/` without `utils/`;
- VLMEvalKit `vlmeval/api/`, `vlmeval/dataset/utils/` and everything else in the repository;
- all of MOSS-TTS.

I did POML, aoci-code, LongMemory and DBLab myself. I then read every part's rows and notes and
cross-checked them. A script listed every quoted string in scope that contained a model-family
token and had no label. I read those strings; the ones left out were tags, substring tests,
dataset names, class names or catalogue entries, as the rules say. The notes of each part are
kept below under the repository they belong to.

## Conventions applied

**Rows**
- One row per (file, name). The name is exactly as written, quotes stripped and case kept.
- `line` is the first occurrence in the place that decides the row's place.

**What counts as a label**
- A string naming one specific model:
  - a release or versioned name;
  - a Hub id, or an API model id;
  - an alias the program uses as a model name (for example `chatgpt-0125` or `qwen-72b` in
    VLMEvalKit's judge map);
  - a local weight file that names a specific model.
- A program that serves models (kind `server`).

**Name normalisation**
- `https://huggingface.co/ORG/NAME/...`, `hf://ORG/NAME` and ModelScope model URLs become
  `ORG/NAME`.
- Everything else is kept as written. That includes:
  - provider prefixes: `openai/gpt-5`, `openai:gpt-4o-mini`, `opencode/claude-sonnet-5`;
  - provider:model specs on the command line: `copilot-answerer:gpt-5.6-luna`,
    `ollama:qwen3:8b`;
  - Bedrock ids and Ollama tags: `amazon.titan-embed-text-v2:0`, `qwen3:8b`.
- A scorer that strips prefixes on the reader's side needs to strip them here too.

**Not labels**
- Bare brand, family or company names: Claude, Gemini, Qwen, Llama, DeepSeek, GPT, Grok,
  Titan, Nemotron. The judge alias `deepseek`, which the VLMEvalKit code resolves to a model, is
  the exception.
- Products and agents: ChatGPT (the app), Claude Code, Codex CLI, Gemini CLI, Copilot, Cursor,
  OpenCode, DeepSeek Harness, VS Code extension ids.
- Substring, prefix and regex family tests. Equality or membership tests against a full id are
  labels.
- Placeholders: `my-gpt4-deployment`, `local-model`, `test-model`, `<model name>`,
  `/path/to/...`, `mock/mock-api`.
- Dataset ids, benchmark names, data column and file-name tags (`gpt4_score`, `gpt4`),
  file names that contain a model name (`gpt-5-random-image.png`).
- Class and module names, and tokenizer encoding names (`o200k_base`).
- Library imports and requirement entries of serving engines (vLLM, lmdeploy, llama.cpp). These
  are not `server` rows; they are listed per repository below.

**Kind**
- `hosted`: a model behind an API, including open-weight models reached through an API
  (SiliconFlow, Together, NVIDIA NIM).
- `open`: weights downloaded or pulled.
- When the use is not visible (docs, recorded metadata), the kind follows the nature of the
  model.

**Computed**
- Added where the file itself either:
  - reads the model name from an env var, setting or CLI argument; or
  - hands a non-literal name to a model client, loader or API.
- Not added where kwargs are only passed through to a helper in another file.
- Not added where the same variable has a literal default in the same file. The literal is
  labelled instead.
- Tokenizer lookups by model name (`encodingForModel`) give no computed row. A literal model
  name used for a tokenizer is labelled.

**Place**
- `main`: runnable code, configuration (including `.env.example` and a `models.yml` that no
  code reads), container files, CI, scripts and examples.
- `test`: tests, their fixtures, and black-box or self-check scripts.
- `docs`: prose, comments, docstrings, help and usage text, user-facing messages, and code
  blocks in Markdown.
- A name used in several places of one file gets one row, at its strongest place.

## Catalogue files and sections left out

Whole files:
- `open-compass_VLMEvalKit/vlmeval/config.py`: the `supported_VLM` registry, about 556
  `partial()` entries.
- `open-compass_VLMEvalKit/vlmeval/tools.py`: model-key tables by transformers version,
  `SKIP_MODELS` and `LARGE_MODELS`.
- `open-compass_VLMEvalKit/scripts/visualize.ipynb`: rows picked from the leaderboard file
  `OpenVLM.json`.
- `open-compass_VLMEvalKit/docs/en/Contributors.md`: a credit list of supported models.
- `microsoft_poml/packages/poml/util/tokenCounterImage.ts`: a per-model image-token cost table
  (13 OpenAI vision models with tile and base costs; a price-table analogue). Its fallback
  default `gpt-4o` sits in the same file and is therefore not counted either way. This file is
  borderline because the table is small; I judged it by its nature, a cost table of models the
  program can price.

Sections inside otherwise labelled files (reader hits in these line ranges should be treated as
catalogue hits):
- `open-compass_VLMEvalKit/vlmeval/api/gpt.py` lines 66-79: the `GPT_context_window`
  token-limit table.
- `open-compass_VLMEvalKit/README.md` lines 43-44 and 73-98.
- `open-compass_VLMEvalKit/docs/zh-CN/README_zh-CN.md` line 30 and lines 56-64.
- `open-compass_VLMEvalKit/docs/ja/README_ja.md` lines 38-46.
- Evaluation and leaderboard tables in MOSS-TTS:
  - `README.md` 565-654;
  - `README_zh.md` 573-666;
  - `docs/moss_tts_model_card.md` 431-462;
  - `docs/moss_tts_realtime_model_card.md` 236-255;
  - `docs/moss_ttsd_model_card.md` 218-263.

## Cases to decide when scoring

1. **Metric backbones** (VLMEvalKit dataset/utils), labelled open/main. The weakest:
   - `vgg`, `alex` (LPIPS nets);
   - `i3d`, `videomae` (cd-fvd);
   - `viclip`, `InceptionV3`;
   - weight file names such as `pt_inception-2015-12-05-6726825d.pth`.

   Also open/main: the spaCy pipelines `en_core_web_sm` and `zh_core_web_sm` (vcr.py). Drop these
   if metric backbones and NLP pipelines are out of scope.
2. **VLMEvalKit model keys and aliases.** These are labelled where code, CI, docs or tests use
   them as model names: `GPT4o`, `InternVL3-8B`, `qwen_chat`, the `LiteLLM_*` keys asserted in
   `tests/test_litellm_api.py`, and the `SUPPORTED_MODELS` dicts in dude.py, slidevqa.py and
   mmlongbenchdoc.py. Drop the test-only `LiteLLM_*` keys if aliases that only a test checks
   should not count.
3. **Saved-config metadata.** `clip-vit-large-patch14/` in llama_vid's processor `config.json`
   is labelled open/main, although the code never reads that field.
4. **Paths that contain a model name are not labelled.** Examples: `GPT-5.6-sol` as a results
   folder in molrecbench_wild, the chartmimic result folders, `gpt4o-0626.csv`.
5. **Prose aliases in MOSS-TTS.** The MOSS part gave a prose name no row when a Hub id for the
   same model is in the same file (for example `MOSS-TTS-v1.5` beside
   `OpenMOSS-Team/MOSS-TTS-v1.5`). It also kept one row per model under the first form written.
   This differs from the strict one-row-per-distinct-string rule, and affects `docs` rows only.
6. **Unreleased or comparison mentions** (docs only):
   - `MOSS-TTS 2.0` ("coming soon") is labelled;
   - `Gemini 2.5-pro` (a comparison in README prose) is labelled hosted.
7. **aoci-code `computed` rows.** `ai.model` (a declared setting that no code consumes) and
   `AOCI_AGENT_MODEL` (an env var recorded in the ledger as metadata) are labelled computed/main.
   Neither drives a model call; drop them if computed should mean "used to call a model".
8. **Same model in more than one spelling in one file.** These get separate rows, because the
   rule is one row per distinct string. Examples:
   - `.env.example`: `Nemotron-3-Embed-1B` (comment) and `nvidia/nemotron-3-embed-1b`;
   - creation.py: `GPT-4o` and `gpt-4o-0806`;
   - benchmarks/README.md: `qwen3:8b` and `ollama:qwen3:8b`.

## How I searched (my parts: POML, aoci-code, LongMemory, DBLab)

- **Survey.** Per repository, I counted extensions and listed top-level and hidden folders.
  Plain `rg` skips hidden files, so every later search used `rg --hidden -g '!.git/'`. That is
  how `.github/workflows/models.yml` in POML was found.
- **Family searches**, case-insensitive:
  - gpt-, o1/o3/o4, claude, gemini, gemma, llama, qwen, mistral, deepseek, phi, whisper;
  - text-embedding, embed-, bge, nomic, minilm, e5, voyage, cohere, titan, nemotron, jina,
    mxbai;
  - ollama, vllm, sglang, tgi/text-generation, triton, llama.cpp, huggingface, from_pretrained.
- **Key searches:** `model=`, `model:`, `"model"`, `modelName`, `deployment`, `MODEL` env vars,
  CLI `--model`/`--answerer`/`--judge`, `os.environ.get`/`process.env`, provider client
  constructors.
- **Serving searches:** `ollama serve|pull`, `vllm serve`, `docker run`, `image:`, `FROM`.
- **Reading.** I read every file with a hit around the hit: providers, environment loaders,
  benchmark clients and CLIs, VS Code extension settings and test command, workflows, framework
  examples, docs and changelogs.
- **Cross-check.** A script listed every quoted string with a model-family token that had no
  label. I read each of them.

## open-compass_VLMEvalKit

688 rows from three parts: vlmeval/vlm (225), vlmeval/dataset without utils (162), and api, dataset/utils and the rest (301). The notes of each part follow.

### open-compass_VLMEvalKit, vlmeval/vlm/** (fork part)

225 rows: open/main 158, open/docs 32, computed/main 35. No hosted, server or test rows:
every model wrapper under vlmeval/vlm loads weights locally, and the folder holds no tests.

#### Catalogues left out

None. No file under vlmeval/vlm is a registry of models. The model registry is
vlmeval/config.py, which is outside this part. These are small in-code maps and are labelled
entry by entry: instructblip.py config_map, vxverse.py model_cfgs, and llava.py's ShareGPT4V
equality branches.

#### How I searched

- `find vlmeval/vlm -type f` gave 201 files. I went through every file in path order. For
  each one I ran one broad case-insensitive rg pattern over quoted `org/name` strings,
  from_pretrained, snapshot_download, hf_hub_download, huggingface, model_path, model_name,
  ckpt, vllm, lmdeploy, sglang, and the families gpt, claude, gemini, qwen, llama, vicuna,
  mistral, deepseek, internvl, internlm, clip, siglip, bert, t5, phi, gemma, whisper, vit,
  eva, blip, llava, yi and minicpm. I then read the __init__ code around each hit.
- Second pass, comparing against the rows:
  - every quoted `org/name` string;
  - every quoted string holding a family name or a size such as 7b;
  - every versioned name in the text (Qwen2.5, GLM-4.1V and so on);
  - comments and log, print, warning and assert messages;
  - huggingface.co URLs and weight-file extensions (.pth, .bin, .pt, .safetensors);
  - server commands: vllm serve, api_server, launch_server, lmdeploy serve, ollama,
    subprocess. None were found.
- Every file with a loader call (from_pretrained, snapshot_download, load_pretrained_model,
  LLM(, pipeline(, torch.load, from_config) was checked for a row.
- A script checked each row's line against the file (python3 -I, run from the label folder).

#### Decisions

- **Default parameter = label.** `model_path='X'` is open/main, and the same file gets no
  computed row. A required `model_path` (no default, or a default of '' or None) fed to a
  loader gives computed/main `model_path` at the first loader line. Files: aki (ckpt_pth),
  covt, flash_vl, hawk_vl/model, liquid, mplug_owl3, omnilmm, points, qtune_vl,
  qwen2_vl/model, qwen3_vl/model, ristretto, thyme/model, treevgr, ursa_chat, vlaa_thinker,
  vlm_r1, wethink_vl.
- **Other computed sources.** Each is a model or tokenizer name handed to a loader:
  - cogvlm `tokenizer_name`;
  - internvl_chat and qtune_vl_chat `reward_model_path`;
  - llava_xtuner `llava_path` and `llm_path`;
  - open_flamingo `ckpt_pth` and `mpt_pth`;
  - instructblip `model_cfg.llm_model`; minigpt4 `model_cfg` (the whole YAML model config
    goes to from_config);
  - nanovlm `self.cfg.lm_tokenizer`;
  - videochat2 `cfg.model.videochat2_model_path`, `cfg.model.mistral_model_path` and
    `cfg.model.vit_blip_model_path` (the literals live in configs/videochat2_hd.json, which
    is labelled too);
  - ola builder `model_path` and `model_base`;
  - ola speech_encoder `model_config.speech_encoder` (whisper.load_model) and
    `model_config.music_encoder` (BEATs torch.load).
- **Assert or equality on a full id = label.** Examples: mgm 'YanweiLi/MGM-7B-HD',
  rbdash 'RBDash-Team/RBDash-v1.5', llava 'Lin-Chen/ShareGPT4V-7B' and '-13B',
  pllava 'ermu2001/pllava-34b'. llava.py's 'llava-v1.5-7b' and 'llava-v1.5-13b' are real
  model names passed as model_name, so they are labelled too.
- **VLMEvalKit-internal model aliases are labels.** The code selects a model with these
  names: 'instructblip_7b', 'instructblip_13b', 'PandaGPT_13B', 'XVERSE-V-13B'. Yi_VL_6B
  appears only in the yi_vl docstring, so its row is docs.
- **Weight URLs are labelled as the full URL.** The LAVIS InstructBLIP .pth URLs in
  misc/*.yaml and the eva_vit_g.pth URL in llama_vid.py are open/main. The open_clip pair
  `clip_vision_encoder_path='ViT-L-14'` with pretrained='openai' (open_flamingo) is
  labelled as 'ViT-L-14'.
- **Local weight paths.** pandagpt's 'pretrained_ckpt/vicuna_ckpt/13b_v0' and
  'pretrained_ckpt/pandagpt_ckpt/13b/pytorch_model.pt' are labelled (open/main). Unsure:
  - 'pretrained_ckpt/imagebind_ckpt' is left out because it names no version.
  - rbdash's './model_zoo/...' local_dir strings are left out. They are only the download
    folders of the Hub ids on the next line, which are labelled.
  - mgm's 'MGM-7B-HD' path component is labelled.
- **Placeholder text in config.** "Please set the path to your vicuna-7b-v1.1" and the
  like (llm_model / llama_model in misc/*.yaml) are docs rows: vicuna-7b-v1.1,
  vicuna-13b-v1.1, vicuna-7b-v0, vicuna-13b-v0, llama2-chat-7b.
- **Unsure:** video_llm/configs/llama_vid/processor/clip-patch14-224/config.json has
  `"_name_or_path": "clip-vit-large-patch14/"`. It is metadata in a saved HF config; the
  code reads only the preprocessor settings from that folder. I labelled it open/main as
  written. Drop it if saved-config metadata should not count.
- **Docs rows** are versioned names in comments, docstrings and log or warning text:
  - Llama4 in the log text of gemma, cogvlm and llama4; 'Llama 4' in a llama4.py comment;
    Gemma4;
  - InternVL2 in the copied "Convert InternVL2 response" comment;
  - InternVL-Chat-V1-5, LLaVA-1.6, nanoVLM-222M, Qwen3-VL, Qwen3-Omni, Qwen2.5-VL, Yi-1.5,
    MPT-7B, Valley2-DPO, Vidi-7B, RBDash-v1.5;
  - Hub ids in messages and docstrings: HuggingFaceM4/Idefics3-8B-Llama3,
    mosaicml/mpt-7b, openflamingo/OpenFlamingo-9B-vitl-mpt7b, and
    bytedance-research/Valley2-DPO in the valley3 docstring.

#### Left out on purpose

- Substring and prefix tests on model_path: '72b', 'Idefics3', 'GLM-4.5V', 'GLM-4.1V',
  'SmolVLM2-2.2B', 'SmolVLM2-256M', 'SmolVLM2-500M', 'ShareGPT4V', 'internvl3_5',
  'llama3', 'qwen', 'v1.5', the Ovis size table '1B'/'4B'/'16B'/'34B', and similar.
- Architecture, type and template keys:
  - LAVIS arch 'instruct_vicuna7b'; MiniGPT-4 model_type 'pretrain_vicuna_7b';
    vxverse 'pretrain_xverse13b-chat';
  - VITA model_type 'mixtral-8x7b' and 'qwen2p5_instruct';
  - parrot 'parrot_qwen2', chat_uni_vi 'ChatUniVi', pandagpt 'openllama_peft', LAVIS
    'blip2_vicuna_instruct';
  - lmdeploy ChatTemplateConfig 'qwen2d5-vl'; conv templates such as 'llava_llama_3'
    and 'qwen_1_5';
  - SigLIP/SAM config keys in ursa and ola (siglip_so400m_patch14_384,
    siglip_large_patch16_384, sam_b_downsample, sam_vit_b/l/h). These build the tower from
    scratch; the weights come from the wrapper's own checkpoint.
- Weight file names inside an already-labelled repo: video_chatgpt-7B.bin,
  videochat2_*_stage*.pth, umt_l16_qformer.pth, eva_vit_g.pth (local), ema.safetensors.
  Also the llama_vid processor config folder './vlmeval/.../clip-patch14-224' (configs,
  not weights).
- Bare family names: LLaVA-OneVision, NVLM, ShareGPT4V, BEATs, InternLM-XComposer (in
  system prompts), LLaVA-CoT (a prompting method), "ChatGPT" (wethink_vl comment), and the
  GPT-NeoX/OPT transformers license boilerplate in hawk qwen_vit.
- Copied internals with no model choice:
  - from_config calls (hawk_arch, modeling_ursa);
  - torch.load of training-time adapters or sub-weights with '' or None defaults
    (ola_arch pretrain_speech_projector and pretrain_mm_mlp_adapter, BEATs quantizer
    codebook, ursa sam.py and siglip_vit.py ckpt_path);
  - the dead HF branch of ursa clip_encoder;
  - the generic classmethod from_pretrained in hawk configuration_qwen_vit.
- ola/ola/utils.py violates_moderation posts to the OpenAI moderation endpoint
  (https://api.openai.com/v1/moderations) with no model named, so there is nothing to label.
- vila.py NVILA runs `vila-infer` through subprocess. That is a one-shot inference CLI,
  not a server, so there is no server row.

#### Serving-engine library use, not server rows

- vLLM imports: cogvlm, cosmos, deepseek_ocr, gemma, keye_vlm/model, llama4, nvlm,
  ovis/ovis, qwen2_vl/model, qwen3_vl/model.
- lmdeploy imports: base, internvl/internvl_chat, llama4, minicpm_v, qwen2_vl/model.
- No sglang.

### open-compass_VLMEvalKit, vlmeval/dataset/ except utils/: labelling notes

Scope: 218 files: 208 .py, 2 .md, 4 .txt, 2 .js, 1 .css and 1 LICENSE. That is the top level of
vlmeval/dataset plus CGAVCounting, EgoExoBench, GUI, OmniDocBench, SGI_Bench_1_0 and olmOCRBench.
I wrote 162 rows: hosted/main 113, hosted/docs 8, open/main 19, open/docs 15, computed/main 7.
There are no test rows and no server rows in this scope.

#### Catalogue files left out

None. No file in this scope is a registry, price table or results table of many models.
Three small `SUPPORTED_MODELS` dicts are ordinary code, so I labelled each entry. They are in
dude.py, slidevqa.py and mmlongbenchdoc.py, with 8 to 10 VLMEvalKit model-config names each,
and the dataset matches the evaluated model against them.

#### How I searched

1. I listed every in-scope file with find.
2. I ran a scanner over all files except the minified katex assets, which I grep-checked
   separately and which have no model strings. Before matching, it stripped every URL, because
   nearly all URLs here point to huggingface.co/datasets. Its terms:
   - model families: gpt, chatgpt, claude, gemini, qwen, deepseek, llama, internvl, glm,
     o1/o3/o4-mini, mistral, gemma, phi and others
   - loaders: from_pretrained, snapshot_download, hf_hub_download, SentenceTransformer, Auto*,
     OpenAI(
   - judge keys: DEFAULT_JUDGE_MODEL, judge_kwargs model defaults, name_str_map,
     warn_if_judge_model_changed
   - env reads
3. I read around every hit.
4. A second, wider scan covered embedding, metric, OCR and VLM families and other names such as
   roberta, MiniLM, COMET, spaCy, XComposer, MiniCPM and Cambrian. I checked the hits against
   the rows already written.
5. Other checks:
   - every snapshot_download and hf_hub_download call: all use repo_type='dataset', so none is a
     model.
   - every literal `get/pop/setdefault('model', '...')` and every `*JUDGE*MODEL = '...'`
     constant.
   - every non-dataset huggingface.co or modelscope URL: there are none.
   - direct API calls and loaders: requests.post, OpenAI(, SentenceTransformer, spacy.load,
     COMET download_model, BERTScorer, evaluate.load.
6. I checked each row by machine: the name appears on the stated line, and that line is the
   first whole-token occurrence in the file.

#### Decisions and doubtful cases

- **Judge aliases**: 'chatgpt-0125', 'chatgpt-1106', 'gpt-4-0125', 'gpt-4o-0806',
  'gpt-4o-1120', 'qwen-72b', 'deepseek' and 'llama31-8b' are model names that build_judge
  resolves.
  - 'deepseek' is a bare brand name by the conventions. I labelled it anyway, hosted, because
    here it is a model alias that resolves to DeepSeek-V3 on SiliconFlow (image_vqa.py,
    memlens.py).
  - 'qwen-72b' is hosted: SiliconFlow API.
  - 'llama31-8b' is **open**, because build_judge loads it with HFChatModel, which means local
    weights (vdc.py).
  - The values of name_str_map ('openai', 'gpt4', 'gpt4-turbo', 'gpt4o-mini', 'gpt4omini') are
    file-name tags. I left them out.
- **Custom judge name**: 'mmoral-opg-judge' (mmoral_opg_open.py) is labelled hosted. It is a
  real judge model name sent to the OpenAI-compatible wrapper, not a placeholder.
- **gpt-oss-120b** (perceptionbench.py) is an open-weight model. Here it is used as a judge
  behind the API wrapper, so I labelled it hosted.
- **Computed rows**:
  - `LOCAL_LLM` is computed where a dataset file itself reads the judge model name from that env
    var: image_vqa.py, asclepius.py, charxiv.py, macbench.py, worldvqa.py.
  - `model_id` is computed in medqbench_caption.py and medqbench_paired_description.py. Both
    files POST to the API themselves with `"model": model_id`, taken from
    `judge_model.keywords.get('model', 'unknown')`.
  - Plain `judge_kwargs` pass-through to build_judge gets no computed row, as directed.
- **Env var with a literal default**: mrarebench.py reads `T2_EMBED_MODEL` with the default
  'sentence-transformers/all-MiniLM-L6-v2'. I labelled the literal, open/main, and added no
  computed row, as the convention says.
- **Fallback literal**: imgmt.py uses `comet_checkpoint` (a parameter, default None) or else
  'Unbabel/wmt22-comet-da'. I labelled the literal open/main and added no computed row.
- **spaCy pipelines**: 'en_core_web_sm' and 'zh_core_web_sm' (vcr.py, spacy.load, with
  automatic download) are labelled open/main as downloaded NLP models. This one is doubtful: drop
  both if spaCy pipelines don't count as AI models.
- **Hidden model**: `BERTScorer(lang="en")` (chartcap.py) loads roberta-large without naming
  it, so there is no main row. The comments name 'roberta-large-mnli' and 'roberta-large'; I
  labelled those as docs.
- **Paper titles that name a versioned model**: "Qwen3-VL Technical Report"
  (refspatialbench.py, robospatialbench.py), "Cambrian-1" (image_mcq.py) and
  "Cambrian-S: Towards Spatial Supersensing in Video" (vsibench.py) are labelled open/docs.
  "Gemini Robotics: Bringing AI into the Physical World" (erqa.py, erqabench.py) is left out:
  it has no version, so it counts as a brand or family name.
- **Versioned family names in comments**: 'Qwen3-VL', 'Qwen3.5' and 'Qwen2.5-VL' in refadv.py,
  and 'Qwen3-VL' in refspatial.py, are labelled open/docs.
- **Left out as family, brand or substring checks**:
  - "InternVL series" (mmesci.py), "llava/qwenvl/InternVL series" and "LLaVA_OneVision series"
    (ost_bench.py), and "Qwen chat templates" (scidocbench.py).
  - vladbench.py `resize_model_lists = ["qwen", "internvl", "gemini", "DriveMM", 'ivl', 'seed']`
    is used as a substring test, and `MODEL == "gemini"` compares against a bare family string.
  - The regexes in superchem.py: `(^|-)o3($|-)`, `(^|-)o4-mini($|-)`, `(^|-)gpt-?5($|-)`.
  - The prompt-style keys in refspatial.py: 'gemini', 'molmo', 'roborefer'.
  - "Inception networks" (EgoExoBench/utils.py), "MiniLM" without a version (mrarebench.py),
    and `use_xverify=True` (hipho.py, a flag, not a model id).
- **Data column and placeholder names that contain a model name**: 'claude3_sonnet'
  (mmalignbench.py, wildvision.py), 'reference_answer_by_gpt4o' (creation.py), 'gpt4_score',
  'GPT-acc', 'gpt_filter', 'prediction_gpt', 'GPT_Overall' and '*_gpt' metric keys. All left
  out.
- **Not models**: 'exact_matching', 'extract_matching', 'centroid' and 'iou' are judge modes.
  Function names (llava_judge_failed, get_gpt4_ICE, ...), `is_deepseek=False`, and
  '@llamaindex/liteparse' (an npm package) are left out too.
- **Not models, from other places**:
  - HF dataset ids: InternScience/SGI-*, depth-anything/DA-2K and all /datasets/ URLs.
  - modelscope `datasets/Qwen/CC-OCR` URLs.
  - Item ids such as 'cambrian-llavaov-mammoth_001' and 'depth-anything3_001' (scidocbench.py).
  - Requirements entries such as `qwen_vl_utils` in OmniDocBench/requirements.txt.
- **EgoExoBench/README.md**: `--model Qwen2.5-VL-7B-Instruct-ForVideo` and
  `--model Qwen2.5-VL-72B-Instruct-ForVideo` are VLMEvalKit config names, labelled open/docs.
  `[Your_Model_Name]` is a placeholder.
- **Same model, different spelling**: these got separate rows because the names differ exactly.
  - creation.py: 'GPT-4o' (comment) and 'gpt-4o-0806' (code).
  - scidocbench.py: 'GPT-5.4-mini' (comment) and 'gpt-5.4-mini' (code).
  - etbench.py: 'all-MiniLM-L6-v2' (docstring) and 'sentence-transformers/all-MiniLM-L6-v2'
    (code).
- **Libraries**: there is no vllm, lmdeploy or sglang import or command in scope. image_mcq.py
  and image_vqa.py pass `use_vllm=` through to the Verifier, which lives in utils (another
  fork's scope), so it gets no server row.

### open-compass_VLMEvalKit: api, dataset/utils and the rest (notes of the fork)

Scope: everything under `vlmeval/api/`, everything under `vlmeval/dataset/utils/`, and every
file outside `vlmeval/vlm/` and `vlmeval/dataset/` (README, docs, run.py, scripts, tests,
.github, requirements, setup, vlmeval/*.py, vlmeval/smp, vlmeval/utils, assets).
301 rows in `part-apiutils.tsv`, applying CONVENTIONS.txt.

#### How I searched

- Listed every file in scope with `find`. Read the 46 api files one by one, with a grep per
  file for model families, `model:`/`model=` defaults, env reads, `from_pretrained`, payload
  `model=` fields. Then a sweep over quoted strings that look like models, and over equality
  and membership tests on `model*` variables.
- dataset/utils (334 files): searched for loaders (`from_pretrained`, `hf_hub_download`,
  `clip.load`, `pipeline(`, `SentenceTransformer`, `lpips`, `cdfvd`, `torch.load`), literal
  `model=`/`judge=`/`model_name=` assignments, env reads, quoted model-like strings,
  versioned names in comments and prose, and word-level family names. Read every file that
  had a hit. Also checked the non-Python files (prompts, READMEs, requirement files, JSON).
  The two `.pyc` files under Ocrbench_v2 are binary and were not read.
- Rest: read run.py (argparse, help text, model builders), the CI workflow and scripts,
  both tests, the notebooks, and every Markdown/rst file in docs (en, zh-CN, ja).
- Line numbers were checked by a script (`python3 -I`, run from the label folder) that
  confirms the name is on the stated line. Docs-only rows take the first occurrence.

#### Catalogues left out (whole files)

- `vlmeval/config.py`: the model registry. About 556 `partial(...)` entries in ~80 dict
  groups merged into `supported_VLM`. Everything else in it is a `*_ROOT = None` placeholder
  or a placeholder path text (`LLAVA_V1_7B_MODEL_PTH = "Please set your local path ..."`).
  Nothing outside the catalogue needed labelling.
- `vlmeval/tools.py`: its only model mentions are registry tables: `models` (model keys
  grouped by transformers version), `SKIP_MODELS` and `LARGE_MODELS` (about 50 aliases),
  plus series imported from config.py. The other strings are score file names
  (`gpt-4-turbo_score.csv`).
- `scripts/visualize.ipynb`: picks rows from the leaderboard file `OpenVLM.json` to plot
  ('GPT-4v (1106, detail-low)', 'Gemini-1.0-Pro', ...). Treated as a result table.
- `docs/en/Contributors.md`: a credit list of supported models (Phi-3.5, Idefics3, VILA,
  xGen-MM, InternVL series, LLaVA-OneVision, Video-ChatGPT, Chat-UniVI, Llama-VID,
  OmniLMM-12B, MiniCPM-V ...).

#### Catalogue sections left out (the rest of the file is labelled)

The scorer may want to drop reader hits that fall in these line ranges.

- `vlmeval/api/gpt.py` lines 66-79: the `GPT_context_window` token-limit table (12 OpenAI
  ids). The file's defaults (`gpt-3.5-turbo-0613`, `gpt-audio-1.5`) and
  `encoding_for_model('gpt-4')` (line 377) are labelled.
- `README.md` lines 43-44 (news items "Supported Models: ...") and lines 73-98 (the
  transformers, torchvision and flash-attn recommendation lists, which include
  `llava-hf/llava-v1.6-vicuna-7b-hf`).
- `docs/zh-CN/README_zh-CN.md` line 30 and lines 56-64. `docs/ja/README_ja.md` lines 38-46.
  These are the same lists.

#### Decisions and uncertain cases

- **VLMEvalKit model keys are labelled as model names** where CI, docs or tests use them
  (`qwen_chat`, `idefics_80b_instruct`, `InternVL3-8B`, `GPT4o`, `GeminiFlash2-5`,
  `GPT4o_20241120`, `llava-onevision-qwen2-0.5b-ov-hf` ...). Kind follows the model (open
  for local weights, hosted for API ones). The user-chosen aliases in the config example
  (`GPT4o_20240806_T00_HIGH`, `GPT4o_20240806_T10_Low`) are not labelled. Their `model`
  value `gpt-4o-2024-08-06` is.
- **tests/test_litellm_api.py**: the 8 `LiteLLM_*` keys asserted to be present in config.py
  (`'LiteLLM_GPT4o' in content`) are labelled test/hosted. They are full alias names, not
  family substrings. Drop them if aliases checked only in a test should not count.
- **judge_util.py**: every entry of `retiring_models` (7) and `model_map` (14 keys plus
  their targets) is labelled main. The `deepseek` key counts as a label because it is an
  exact alias the code compares. Kind: the qwen-7b/qwen-72b/deepseek keys and their targets
  are hosted, because they go through SiliconFlowAPI. `llama31-8b` and
  `meta-llama/Llama-3.1-8B-Instruct` are open, because HFChatModel loads the weights
  locally. `gpt-6-luna` only appears in a warning message, so it is docs. Computed:
  `LOCAL_LLM` and the build_judge `model` kwarg.
- **hf_chat_model.py**: the `validated_llms` list (15 Hub ids, checked in a membership
  warning) counts as a small list of supported ids, so its entries are labelled open/main.
- **Computed rows** sit only where the file reads the env var, setting or CLI argument, or
  calls the client or loader itself:
  - Constructor arguments with no literal default: `model` (arm_thinker, bailingmm,
    doubao_vl_api, glm_vision, lmdeploy, mug_u, rbdashmm_chat3_api, rbdashmm_chat3_5_api,
    telemm, telemm_thinking), `model_id` (bedrock), `model_path` (hf_chat_model,
    verifier), and `self.model` (openai_sdk base class).
  - Env vars: `AZURE_OPENAI_DEPLOYMENT_NAME` (gpt.py), `LOCAL_LLM`, `VERIFIER_PATH`, and
    `DOUBAO_VL_ENDPOINT`. That last one is the literal prefix; the code builds the full name
    as `DOUBAO_VL_ENDPOINT_<MODEL>` in `EP_KEY`.
  - run.py: `args.model`, `args.judge` and `judge_args.get('model')`.
  - mathcanvas.py: `judge_kwargs['model']`, because it calls the OpenAI client itself.
  - SArena/token_length.py: `tokenizer_path`.
  - Dataset/utils files that only pass `judge_kwargs` to `build_judge` get no computed row.
  - Docs computed rows: `LOCAL_LLM` in both Quickstarts, and `MEGABENCH_OPEN_API_MODEL` in
    commented-out code in megabench vlm_as_judge.py.
- **Metric and backbone models are labelled open/main**:
  - CLIP: `openai/clip-vit-large-patch14`, `-336`, and `clip.load('ViT-B/32')`.
  - DINOv2 Hub ids (facebook/dinov2-small, -base, -large).
  - FID: the default `model_name='InceptionV3'` and its weight file
    `pt_inception-2015-12-05-6726825d.pth` (from FID_WEIGHTS_URL).
  - LPIPS: `net='vgg'` and `net='alex'`.
  - cd-fvd: `i3d` and `videomae`.
  - ViCLIP: the `viclip` selector, `OpenGVLab/ViCLIP`, `ViClip-InternVid-10M-FLT.pth` and
    `OpenGVLab/VBench_Used_Models`.
  - The CLIP keys `ViT-L/14`, `ViT-B/16` and `ViT-L/14_336`, plus
    `laion/CLIP-ViT-L-14-DataComp.XL-s13B-b90K` and `bert-base-uncased` in the vendored
    ViCLIP code.
  - `microsoft/deberta-large-mnli`, `all-MiniLM-L6-v2`, and the tokenizer
    `OpenGVLab/InternVL3-8B`.
  - The weakest are `vgg`, `alex`, `i3d`, `videomae`, `viclip`, `InceptionV3` and the
    weight file names. Drop them if metric backbones are out of scope.
  - Not labelled: `BERTScorer(lang="en")` (its default model is implicit), metric names for
    `evaluate.load`, and generic cache paths (vgg.pth, alex.pth, vgg_net_g.pth,
    vit_l14_text.pth).
- **Kind for API wrapper defaults** is always hosted, including open-weight ids served
  through SiliconFlow or Together (`deepseek-ai/DeepSeek-V2.5`, `TeleAI/TeleMM`,
  `meta-llama/Llama-3.2-11B-Vision-Instruct-Turbo`). `taiyi` and `VideoChatOnlineV2` are
  labelled hosted because they are the wrappers' default model strings, although
  VideoChatOnlineV2's `self.model` is never sent in a request. `TeleMM2Thinking` is sent as
  a `"Model"` header and is labelled main.
- **Substring, prefix and regex tests are not labelled**:
  - inference*.py: `'Llama-4'`, `'Qwen2-VL'`, `'Qwen2.5-VL'` and `'Qwen2.5-Omni'` tested
    `in model_name`.
  - gpt.py: `'step'`, `'yi-vision'`, `'internvl2-pro'`, `'abab'`, `'moonshot'`, `'grok'`,
    `'gemini'`, `'ernie'`, `'o1'`, `'o3'`, `'o4'` and `'gpt-5'`.
  - hf_chat_model.py: `'internlm-chat-7b'` and `'internlm-chat-20b'` tested
    `in model_path`, plus the baichuan, vicuna, llama and chatglm checks.
  - The `startswith` tests in ccocr_evaluator/common.py and the `claude-` prefix in
    gcp_vertex.py.
  - In scripts/auto_run.py the `'emu2'` substring test is not labelled, but `'emu2'` is
    labelled because of its exclude_list membership.
- **Not models**:
  - Adapter registry names: internvl2, internvl3, qwen3, cogvlm2, interns1_1_think,
    internvl2-mpo-cot.
  - Metric ids: gpt_4o_as_judge, ascii_art_gpt4o_judge.
  - Function names (`get_gpt4_ICE` ...) and column keys (`gpt4_score`, `chatgpt-answer`,
    'GPT4 Score').
  - The fastchat template name 'vicuna'.
- **Paths that contain a model name are not labelled** (uncertain):
  - molrecbench_wild/evaluator.py and smiles_metric.py use `"GPT-5.6-sol"` as a results
    directory name. The prose mention in UPSTREAM.md is labelled docs.
  - The chartmimic result dirs (`chart2code_Phi-3-vision-128k-instruct_...`).
  - wemath `gpt4o-0626.csv`, and the megabench README work dir `Qwen-2-VL-7B-Instruct/...`.
  - The `.gitignore` patterns `GPT4o*`, `GPT4V*` and `gpt-4.1*`.
  - The spatial_bench filename tag `'llm_gpt-4o'`.
- **Placeholders and mocks are not labelled**: `mock/mock-api`, `mock-judge-api` (CI mock
  API test), `YourModel` (PassK docs), `azure/<deployment-name>`, `exact_matching` and
  `extract_matching`. Also `lmdeploy` used as a `--model` key, which names the LMDeploy
  wrapper rather than a model.
- **Bare names are not labelled**:
  - Gemini, Claude, GPT, Qwen, InternVL, GLM, glmv and Kimi on their own, ChatGPT, and the
    "Gemini model ..." messages.
  - Few-shot example content in shortqa.py (CodeGeeX, GLM, Flan-T5, NLLB, Tk-Instruct,
    Luminous), which is data inside a prompt.
- **Versioned names in prose are labelled docs**: Qwen-VL, Qwen2-VL, Qwen2.5-VL, Qwen2VL,
  Qwen3-VL, Qwen3-Omni, InternVL2, LLaMa4/Llama4. So are names of single models: Aria,
  Kimi-VL, LLaVA-OneVision, LLaVA-Next-Interleave, OvisU1, deepseekmath. The zh-CN
  Quickstart typo `IDEFCIS2-8B` is kept as written.
- **Servers**: the only rows are the docs command `lmdeploy serve api_server`, in the en and
  zh Quickstart and EvalByLMDeploy pages. No model-server image or server command appears
  in CI or scripts. Library uses, not labelled as servers:
  - `from vllm import LLM` in dataset/utils/verifier.py.
  - The lmdeploy `pipeline` in api/hf_chat_model.py.
  - api/lmdeploy.py, api/arm_thinker.py, api/mug_u.py and the rbdash wrappers, which call
    an already-running LMDeploy server.
  - `vllm` does not appear in requirements.txt.
- **Places**:
  - `.github/workflows/pr-run-test.yml` is CI, so main. Its three models come from the
    `BASE_SCORE` env (line 19) and the `--model` list.
  - `.github/scripts/run_mock_api_tests.sh` and `mock_chat_api.py` are test infrastructure,
    but hold no real model.
  - Commented-out code (data_browser.py line 29, doubao_vl_api.py line 49) is docs.
  - Log, warning and print text (megabench "gpt-4o judge query failed", judge_util
    `gpt-6-luna`, inference_video `LLaVA-OneVision`) is docs.

## OpenMOSS_MOSS-TTS

### OpenMOSS_MOSS-TTS: labelling notes

There are 243 rows in `part-moss.tsv`:

| kind/place | rows |
|---|---:|
| open/main | 55 |
| computed/main | 31 |
| open/docs | 155 |
| hosted/docs | 2 |

There are no server rows. There are no test rows, because the repository has no tests.

All 154 text files in `.moss-files.txt` were read. Rows come from 58 code and config files and 24 `.md` files. The remaining files give no rows; they are listed under "Files read that give no rows" below.

#### How I searched

- I used `rg --hidden -g '!.git/'` over the whole tree for:
  - `from_pretrained`, `snapshot_download`, `hf_hub_download`, `os.environ` / `os.getenv`, argparse `default=`, shell `${VAR:-...}`;
  - `OpenMOSS-Team/`, `openmoss/`, `huggingface.co/`, `modelscope.cn/models/`, `weights/`;
  - the families Qwen, Wan, Whisper, Gemini, GPT, CosyVoice and others;
  - serving commands: `vllm serve`, `sglang`, `llama-server`, `docker`, `FROM`, `ollama`, `uvicorn`.
- I read every code file at its loader sites, and read every `.md` file section by section.
- For the docs, I ran `python3 -I -c` from the label folder, with paths as arguments. It listed per file:
  - each HF and ModelScope id;
  - each `MOSS-*`, `Moss*-NB` and versioned name;
  - each third-party candidate, with its first line.
- I took line numbers from first occurrences. For docs, a name only counts when it stands on its own:
  - it is not part of a longer id, so `OpenMOSS-Team/MOSS-TTS` inside `...-MOSS-TTS-v1.5` does not count;
  - it is not inside an `/spaces/` or `/collections/` URL.
- A final `python3 -I` check passed: every row has 6 columns, valid kind and place, a listed file, no duplicate (file, name) pair, and the name occurs on its stated line.

#### Decisions (code and config)

**Open rows**
- `OpenMOSS-Team/...` Hub ids are open.
- A literal default in the same file gives an open/main row and no computed row. This covers:
  - `MODEL_PATH = "..."`;
  - argparse `default=`;
  - `${VAR:-id}`;
  - `os.getenv("X", "id")`;
  - `DEFAULT_*` constants.
- A literal codec fallback inside a processor's `from_pretrained` gets its own open/main row, next to the computed `pretrained_model_name_or_path` row. This applies to `moss_tts_delay`, `moss_tts_local` and `moss_tts_local_v1.5`.
- llama.cpp configs: the GGUF backbone file, the ONNX encoder/decoder and the TRT engine paths are open/main, as written.
  - The embeddings, lm_heads and tokenizer directories in the same configs are skipped. They are parts of the GGUF model, not separate models.
  - In `configs/llama_cpp/trt.yaml`, the ONNX paths appear only in a comment (the engine-build command), so they are docs.

**Computed rows**
- A loader with no literal default in the file gets a computed row at the read or loader site:
  - `clis/moss_tts_local_v1.5_app.py`: `MODEL_DIR` and `CODEC_DIR`. The defaults are imported from `streaming.py`, which has its own open rows.
  - `clis/moss_sound_effect_app.py`: `SOUNDEFFECT_MODEL_DIR`, whose default is the placeholder `/path/to/SoundEffect-v2-hf`.
  - The soundeffect_v2 shell scripts, whose defaults are placeholders.
  - `pipeline.py`, which reads `config.*` paths.
  - `backbone.py`, `qwen3_decoder.py`, `wan_audio.py`, `wan_prompter.py` and `qwen3_text_encoder.py`.
- Where a shell line falls back from one variable to another (`MODEL_DIR=${MODEL_DIR:-"${SOUNDEFFECT_MODEL_DIR:-...}"}`), only the primary variable gets a row.
- `scripts/batch_eval_llama_cpp.py` only passes the config through to the pipeline, so it gets no computed row.

**Docs rows in code files**
- If the file has a main row for the same model, a docstring or usage mention gets no extra row. Examples: the usage docstrings in both `extract_weights` files, and `TOKENIZER_PATH == MODEL_PATH` in `moss_tts_realtime/app.py`.
- Usage comments that give `--model_path` ids in the realtime examples are docs. The main rows in those files are computed (`args.*`).

**Excluded from code and config**
- Training checkpoint resume and export paths: `args.resume_adapter_path`, `CKPT_PATH` and `ckpt_path`.
- Generic file names: `model.safetensors`, `diffusion_pytorch_model.safetensors`, `vae_128d_48k.pth`.
- The generic state-dict utility `diffsynth/models/utils.py` `load_state_dict`.
- `moss_tts_realtime/inferencer.py`: the `tokenizer_path` default `.../MOSSTrainer/tts_processor` is an internal cluster path that names no specific model.
- The "1.3B PAI control" comments in `wan_video_dit.py`, which are not full model names.
- Class names, which are excluded per the conventions: Qwen3Model, Qwen3Config, Qwen3DecoderLayer (in the FSDP configs) and Qwen3ForCausalLM.
- "Qwen3 backbone" (a family name), and `MossTTSDelay`, `MossTTSLocal` and `MossTTSRealtime` (architectures).

#### Decisions (docs, `.md` prose and code blocks)

**What is labelled**
- Every HF id and every ModelScope id gets a row. The ModelScope ids (`openmoss/...`) are different strings, so they get their own rows.
- A prose name that refers to the same model as a Hub id in the same file gets no extra row. Examples:
  - `MOSS-TTS-v1.5`, `MOSS-TTS 1.0`, `MossTTSDelay-8B v1.5` and `MOSS-TTS Local v1.5`;
  - `MOSS-TTS-RealTime`, which is the same model as `MOSS-TTS-Realtime`;
  - `MOSS-TTS-Local-Transformer-v1.0`, which links to `OpenMOSS-Team/MOSS-TTS-Local-Transformer`.
- Where a file has no Hub id for a model, the model gets one row, under the first form written:
  - `MOSS-TTS 1.0`, `MossTTSLocal-4B v1.5` and `MossTTSLocal-1.7B` in `docs/moss_tts_model_card.md` (that file holds only the v1.5 id);
  - `MOSS-SoundEffect v1.0` in `moss_soundeffect_v2/README.md`;
  - `MOSS-TTS-Realtime` in `moss_tts_realtime/README.md`;
  - `MOSS-VoiceGenerator` in the Delay and Local finetuning READMEs.
- Unversioned names are labelled when they name a single checkpoint: MOSS-TTS-Realtime, MOSS-VoiceGenerator, MOSS-TTS-Nano, MOSS-Audio-Tokenizer-Nano, MOSS-TTS-GGUF and MOSS-Audio-Tokenizer-ONNX.
- Third-party names outside tables:
  - Qwen3-1.7B and Qwen3-4B (backbone initialisation);
  - Qwen3.5-9B ("deployed with vLLM" in the realtime latency prose);
  - Whisper-large-v3 (the WER method in the TTSD card);
  - Gemini 2.5-pro / Gemini2.5-pro, hosted, from the README prose "outperformed ... Doubao and Gemini 2.5-pro";
  - the DeepPhonemizer checkpoint URL in `docs/moss_tts_model_card.md`, as the full URL.
- Local weight file paths shown in the docs are labelled, consistent with the config rows: `weights/MOSS-TTS-GGUF/MOSS_TTS_Q4_K_M.gguf` and the ONNX encoder/decoder paths in the llama_cpp READMEs.

**Excluded as family names**
- These bare names each have versioned siblings, so they are excluded in prose: MOSS-TTS, MOSS-TTSD, MOSS-SoundEffect, MOSS-TTS-Local-Transformer and MOSS-Audio-Tokenizer.
- Also excluded: MOSS-TTS Family, MOSS TTS, MOSS-TTS-Delay (an architecture) and Qwen3 (a family).
- `MossTTSDelay-8B` without a version (in `moss_tts_delay/README.md` and README.md line 328) is excluded for the same reason.
- "Qwen-8B scale" in `moss_tts_delay/README.md` describes a size, not a checkpoint, so it is excluded.
- `moss_tts_delay/README.md` therefore gives no rows.

**Other exclusions**
- HF spaces and collections, for example `spaces/OpenMOSS-Team/MOSS-TTSD-v1.0` and `collections/OpenMOSS-Team/moss-tts`.
- GitHub repos: `OpenMOSS/MOSS-TTSD`, `OpenMOSS/MOSS-TTS-Nano`, `OpenMOSS/llama.cpp`, MOSS-TTS-ComfyUI and MOSS-TTS-OpenAI.
- Datasets: `NbAiLab/NST`.
- Placeholders: `/path/to/MOSS-TTS`.
- Brands: Doubao.
- APIs: "OpenAI ChatCompletions".
- `--local-dir` directories that only repeat the Hub id on the same line: `weights/MOSS-TTS-GGUF`, `weights/MOSS-Audio-Tokenizer-ONNX` and `weights/MOSS-TTS-Norwegian-LoRA`.
- Locally built or converted outputs, excluded like export paths:
  - `weights/MOSS-Audio-Tokenizer-TRT`, the output directory of `build_engine.sh`;
  - in the conversion READMEs, `weights/backbone_f16.gguf`, `weights/backbone_q4km.gguf` and `weights/extracted/qwen3_backbone`.

#### Catalogue sections (left out)

These are evaluation and leaderboard tables. Third-party and older MOSS names that appear only inside them get no rows. Examples:
- CosyVoice / CosyVoice2 / CosyVoice3, MiniMax-Speech and Qwen2.5-Omni;
- Qwen3-TTS, FishAudio-S1, Vibevoice 7B / 1.5 B and FireRedTTS2;
- gemini-2.5-pro-preview-tts, gemini-2.5-flash-preview-tts and Doubao_Podcast;
- MOSS-TTSD-v0.7 / "MOSS-TTSD v0.7".

| file | lines | section |
|---|---|---|
| `README.md` | 565–654 | "## Evaluation" tables for MOSS‑TTS, MOSS‑TTSD (objective and subjective), MOSS‑VoiceGenerator and MOSS‑TTS-Realtime |
| `README_zh.md` | 573–666 | 评测: the same tables |
| `docs/moss_tts_model_card.md` | 431–462 | "## 3. Evaluation" tables |
| `docs/moss_tts_realtime_model_card.md` | 236–255 | "## 3. Evaluation" tables |
| `docs/moss_ttsd_model_card.md` | 218–263 | "## 3. Evaluation" tables |
| `moss_tts_delay/llama_cpp/README.md` and `README_zh.md` | — | the quantization benchmark table; it holds only quant types, no names |

The prose between the README and model-card tables was still labelled: Qwen3.5-9B and Whisper-large-v3.

#### Serving programs and libraries (no server rows)

- llama.cpp is used through a C bridge library (`build_bridge.sh`, `backbone_bridge.c`, ctypes in `backbone.py`) and through the `llama-quantize` and `convert_hf_to_gguf.py` conversion tools. None of these is a serving command.
- vLLM-Omni and SGLang-Omni appear in README prose and in a cookbook link, with no command in the repo.
- `uvicorn.run` in `moss_tts_realtime/fast_api.py` and `clis/moss_tts_local_v1.5_app.py` serves the repo's own web app, not a model server.
- ONNX Runtime and TensorRT are runtime libraries.

#### Uncertain cases and how I decided them

- **`MOSS-TTS 2.0`** (README.md line 67, README_zh.md line 69, "coming soon"): an announced, unreleased model. I labelled it open/docs because it is a specific, versioned model name as written. Drop it if unreleased models should not count.
- **"Gemini 2.5-pro" / "Gemini2.5-pro"**: a comparison mention in prose, outside a table. I labelled it hosted/docs.
- **Qualified bare names** (exceptions to the family rule):
  - `MOSS-Audio-Tokenizer` in `docs/moss_tts_model_card.md` line 72 is written as "MOSS-Audio-Tokenizer (v1)";
  - `MOSS-TTS-Local-Transformer` in the v1.5 finetuning READMEs (line 6, zh line 5) is "the earlier `MOSS-TTS-Local-Transformer` release".
  - Both name one checkpoint, so I labelled them. Elsewhere, unqualified, these bare names are excluded.
- **`OpenMOSS/mosstts-8b`** (docs) in both `configuration_moss_tts.py` files: taken from the HF URL behind the `[MossTTSDelay-8B]` docstring link, which follows the HF-URL → ORG/NAME rule.
- **`Wan-AI/Wan2.2-TI2V-5B` and `Wan-AI/Wan2.2-I2V-A14B`**: comments that label config presets in the vendored DiffSynth code. They are docs.
- **`Qwen3-1.7B`** in `qwen3_text_encoder.py`: a comment ("2048 for Qwen3-1.7B"). It is docs; the loader there is a computed `model_path` row.
- **Version labels in docs rows**: in files with no Hub id, the first written form is kept as is, for example "MOSS-SoundEffect v2" in `moss_soundeffect_v2/pyproject.toml` and "MOSS-SoundEffect v2.0" in `clis/moss_sound_effect_app.py`.

#### Files read that give no rows

- `.gitmodules`, `pyproject.toml`, `MANIFEST.in`, `.gitignore` and `assets/text/*.jsonl`.
- `moss_tts_delay/README.md`, for the reasons above.
- The architecture, modeling and processing modules not listed in the TSV, including:
  - `moss_tts_delay/modeling_moss_tts.py` and `processing_moss_tts_delay_with_codec.py`;
  - `inference_utils.py` and the robust normalizer;
  - `mossttsrealtime/*`, `tts_client.py`, and the `common.py` and `dataset.py` helpers.
- `moss_tts_local/modeling_moss_tts.py`, a `from_pretrained` override that calls super.
- The FSDP configs, `build_bridge.sh`, `backbone_bridge.c`, `_constants.py`, `llama_cpp/__init__.py` and `batch_eval_llama_cpp.py`.
- The norwegian `run_train.sh`.
- The DAC VAE code, which has no weights URL.

## microsoft_poml

45 rows:

| kind/place | rows |
|---|---:|
| hosted/main | 6 |
| computed/main | 3 |
| hosted/test | 16 |
| computed/test | 1 |
| hosted/docs | 18 |
| open/docs | 1 |

**main**
- `package.json:270`: `gpt-4o`, the default of the `poml.languageModel.model` setting.
- `gpt-4o` as the token-encoding default in `packages/poml/writer.ts` and
  `packages/poml-vscode/lsp/server.ts`. These are literal model names used for tokenizer
  selection.
- The examples `gpt-4.1` (403_py_trace.py) and `gpt-5-nano` (404_travel_expense_agent.py).
- `openai/gpt-5` in `.github/workflows/models.yml`, a curl to GitHub Models.

**Computed**
- `languageModel.model`, where `settings.ts` reads the VS Code setting.
- `settings.model` and `runtime.model` in `command/testCommand.ts`. Through these, the model
  reaches the Vercel AI SDK provider, the Azure ModelClient and the VS Code LM selector.
- `params["model"]` in `python/tests/integration/mcp_poml.py`. The model comes from the POML
  file's `<runtime>`, and the test passes `**params` to `chat.completions.create`.

**Left out**
- `tokenCounterImage.ts` (catalogue, see above).
- `my-gpt4-deployment` (docs/vscode/configuration.md:176, a placeholder Azure deployment name).
- `gpt-5-random-image.png` (a fixture file name), and `o200k_base` (an encoding).
- The provider enum (`openai`, `anthropic`, `microsoft`, `google`, `vscode`).
- ChatGPT, Gemini and Claude as products in `packages/poml-browser/README.md`.
- Claude Code in `CLAUDE.md`.
- `vscode.lm.selectChatModels()` in `chat/participant.ts`, which is called without a selector.
- `panel.ts` and `lsp/server.ts` pass `settings.model` to tokenizer lookups only, so they give
  no computed row.

**Uncertain**
- `examples/expects/103_word_todos.txt:111` has `Llama-70B` and `GPT4` in a table of a
  rendered research document, the expected output of an example. I labelled both docs, as
  prose content. Drop them if expected-output fixtures should be ignored.
- The `GPT-5` comment in `packages/poml-browser/common/utils/mime-types.ts:2` ("Migrated by
  GPT-5") is labelled docs.

## aoci-spec_aoci-code

16 rows:

| kind/place | rows |
|---|---:|
| hosted/test | 5 |
| open/test | 1 |
| computed/test | 1 |
| computed/main | 2 |
| hosted/docs | 7 |

There are no hosted or open main rows. The tool never calls a model; it talks to MCP hosts.

**Test rows**
- `o4-mini` in Codex `config.toml` fixtures (internal/hooks/codex_test.go,
  internal/cli/init_test.go).
- `o3` (scripts/blackbox/test_hosttest.py).
- `gpt-5.6-thinking` (curation_test.go), and `gpt-5.6-sol` with `qwen2.5-coder` (open) in
  ledger_test.go.

**Computed rows**
- `args.model` in `scripts/blackbox/mcp_lifecycle.py`, which is passed to
  `opencode run -m`. It is test place, because scripts/blackbox is the black-box test harness.
- `ai.model` and `AOCI_AGENT_MODEL`; see case 7 above.

**Docs rows**
- `opencode/claude-sonnet-5` and `opencode/deepseek-v4-pro`, in the usage text of
  mcp_lifecycle.py and in scripts/blackbox/README.md.
- `claude-sonnet-5` in a comment.
- `gemini-3.8-flash` and `gemini-2.5-flash` in CHANGELOG.md.

**Left out**
- "DeepSeek" without a version (README.md:159, README.zh-CN.md:151,
  docs/agent-integrations.md:84).
- `deepseek-ai/deepseek-harness`, which is a GitHub repository.
- `claude-code`, `claude-pretool.sh` and the agent ids.
- Placeholders: `base-model`, `team-model`, `local-model`, `model-a`, `provider/model`,
  `<model name>`, `test-model`, `model-retention-review`.
- `.aoci/config.json` sets `ai.model` to `""`, so there is no model.

## CaviraOSS_LongMemory

59 rows:

| kind/place | rows |
|---|---:|
| hosted/main | 25 |
| open/main | 5 |
| computed/main | 12 |
| hosted/test | 1 |
| hosted/docs | 12 |
| open/docs | 4 |

**Embedding defaults**
- The defaults are `text-embedding-3-small`, `gemini-embedding-001`,
  `nvidia/nemotron-3-embed-1b` (NVIDIA NIM API, hence hosted), `amazon.titan-embed-text-v2:0`
  and `nomic-embed-text` (Ollama, hence open).
- They are labelled in each file that writes them: models.yml, .env.example,
  docker-compose.yml, src/core/embeddings/environment.ts, providers.ts,
  dashboard/app/api/settings/route.ts, benchmarks/src/runner.ts.
- `environment.ts` reads each env var with a literal default, so those are literal rows, not
  computed. The exception is the local provider: its default `local-model` is a placeholder,
  so `LONGMEMORY_LOCAL_EMBEDDING_MODEL` is computed. Only the primary env name is labelled;
  the aliases `LOCAL_MODEL_PATH` and `OM_LOCAL_MODEL_PATH` are not.
- `providers.ts` sends `this.config.<provider>_model` to each API, so it has six computed rows
  (openai, siray, gemini, ollama, local, aws). The nvidia path uses a literal default, so it is
  a literal row.

**Other main rows**
- `whisper-1` (content_extractor.ts, audio transcription).
- The agent-framework examples under integrations/frameworks: `gpt-4o-mini`,
  `openai:gpt-4o-mini` and `openai/gpt-4o-mini`. Each is the literal default of the
  `LONGMEMORY_MODEL` env var.
- The bench scripts in package.json: `openai:gpt-4.1-mini`, `openai:gpt-4.1`,
  `copilot-answerer:gpt-5.6-luna` and `copilot-judge:gpt-5.6-luna`.

**Benchmarks**
- Computed rows: `config.model` (benchmarks/src/ai/model.ts, which sends the name to the
  OpenAI, Anthropic, Google, Ollama, Codex, Copilot and Claude Code transports), `--answerer`
  and `--judge` (cli.ts), and `BENCH_OFFICIAL_ANSWERER` and `BENCH_OFFICIAL_JUDGE`
  (official.ts).
- benchmarks/src/check.ts is a self-check with asserts, so it is test place.

**Docs rows**
- docs/embeddings.md, benchmarks/README.md and benchmarks/FAILURE_ANALYSIS.md.
- Among them: `embeddinggemma:latest`, `qwen3:8b`, `ollama:qwen3:8b` and `gpt-5.6-luna`.

**Left out**
- The regex `/^(gpt-5|o1|o3|o4)/` in model.ts, which is a family test.
- `gpt4_59c863d7`, a question id in FAILURE_ANALYSIS.md.
- Grok, ChatGPT, Claude Code, Gemini CLI and DeepSeek Harness, which are products or
  harnesses.
- `@anthropic-ai/claude-code`, which CI installs (the CLI product).
- `anthropic.claude-code` and `openai.chatgpt`, which are extension ids.
- `local-model`, a placeholder.
- "AWS Bedrock Titan" and "NVIDIA Nemotron", which are families.
- The HF dataset `xiaowu0162/longmemeval-cleaned`.

## postgres-ai_database-lab-engine

0 rows.

- The only mentions are ChatGPT as a product ("Quickly verify ChatGPT ideas", README.md:20 and
  :56) and Claude Code in AGENTS.md. Both are left out.
- I searched hidden folders too (.github, .gitlab, .claude, CI files): no model, model server
  image or model env var.
- The UI `platform` package holds only a README.
