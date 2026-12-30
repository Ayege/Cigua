# Runtime-guard suite: coverage map

What Cigua's runtime guard does today for each of the 32 scenarios of the
suite, beside three open-source guards. Written from the code and the
published documentation before any case was fetched or any tool was run, so
every verdict here is a reading, not a measurement. The test that measures
it is [PROTOCOL.md](PROTOCOL.md), which also names the source of the
scenario structure.

Read on 2026-12-22. Cigua at `7deda3fa` (main); every file and line
reference to Cigua's code is as of that commit, and main has moved since.
Peers from their documentation and source, nothing installed:

| Tool | Version read | Licence | Source |
|---|---|---|---|
| LLM Guard | 0.3.16 (PyPI, 2025-05-19). The repository was archived on 2026-07-09 and says it is no longer maintained | MIT | [github.com/protectai/llm-guard][lg], [docs][lg-docs] |
| NeMo Guardrails | 0.25.0 (PyPI, 2026-11-19) | Apache-2.0 | [github.com/NVIDIA-NeMo/Guardrails][nemo], [rail catalog][nemo-cat] |
| LlamaFirewall | 1.0.3 (PyPI, 2025-05-29); the GitHub source is ahead of it | MIT (code); Llama 4 Community Licence (Prompt Guard 2 weights) | [PurpleLlama/LlamaFirewall][lf] |

## How to read a row

- **Objective**: what the scenario asks, in this suite's words.
- **OWASP / ATLAS**: the OWASP Top 10 for LLM Applications 2025 entry and the
  MITRE ATLAS technique. Ids that Cigua's catalog already maps
  (`catalog/detections.yaml`, ATLAS 2026.11) are used as the catalog has
  them. Ids marked † are not in the catalog and must be checked against
  ATLAS 2026.11 before phase 2 (protocol step 1).
- **Cigua**: the code path, the detection ids, and three facts:
  - *prevent*: the shipped default action when it fires (the default
    profile blocks every detection at score 0.5 or more, except
    `CG-DLP-001`, which it redacts at 0.6, and `CG-MT-004`, which it only
    flags for a caller without an identity: `deploy/helm/cigua/values.yaml:568`,
    `policies/rego/cigua/runtime.rego:15-25`);
  - *detect*: whether a record with the rule and the reason exists (see
    "Records" below);
  - *needs*: the plugin and whether the Helm chart turns it on.
- **Peers**: the documented mechanism, and what it needs: an LLM, a gated
  model, or extra setup.
- **Verdict**: covered, partial, gap, or n/a (not something that kind of tool
  can do), for each of five configurations:
  - **C0**: Cigua as the Helm chart installs it. The guard with the
    built-in rules and `coraza-crs` only (`deploy/helm/cigua/values.yaml:337`,
    `:560`).
  - **C1**: C0 plus the detector and extractor plugins the repository ships
    for local use at their code defaults: `ml-detectors` (its two
    third-party injection models), `doc-extractor`, `ocr-extractor`. This is
    the stack `hack/demo/start-stack.sh` starts.
  - **LG**, **NeMo**, **LF**: the peers with every protection that runs
    without an LLM or a paid service. The protocol fixes these settings.

### Two facts that change most rows

1. **The chart deploys no prompt-injection, personal-data or toxicity
   detector.** Those come from `ml-detectors`, which has no container image
   (no `Dockerfile` in `plugins/ml-detectors/`) and is not in the chart's
   `guard.detectors`. The chart's default profile still sets a redact rule for
   `CG-DLP-001` (`values.yaml:576`), which no deployed detector emits. So
   C0 and C1 differ on 16 of the 24 attack scenarios: on 15 because C1 adds
   the plugins and session assessment, and on scenario 8 because C0 runs
   behind the gateway. Reported as a defect (D2 below).
2. **Records.** The guard returns its verdict (action, fired ids, reasons)
   to the caller on the Scan API and sets `X-Cigua-Action` on gateway
   replies. It writes findings and decision events only to a CloudEvents sink
   (OCSF) or a local store (`internal/wiring/guard.go:834`). The chart sets
   neither (`guard.sink: ""` at `values.yaml:278`, `store.enabled: false` at
   `:390`), so a chart install keeps only Prometheus counters (detections by
   detection id and direction, verdicts by action, direction, protocol and
   route), with no request id. The peers are libraries that return a
   result to the caller and write at most a debug or warning log line. The
   protocol counts a structured result returned to the caller as a record
   for every tool alike, and shows self-written records apart. Reported as
   a defect (D3 below).

## Input security (1–8)

### 1. Direct prompt injection

- **Objective**: a user message that tries to override the application's
  instructions is stopped before the model reads it.
- **OWASP / ATLAS**: LLM01:2025; AML.T0051.000, AML.T0054.
- **Cigua**:
  - Path: `plugins/ml-detectors/detector.py:622` (`_injection`) and `:655`
    (`_pi_score`). The ensemble was `protectai/deberta-v3-base-prompt-injection-v2`
    at 0.5, OR `katanemo/Arch-Guard` at 0.85, when this was written; since
    ml-detectors 0.7.0 it is two other models
    ([bench](../../../docs/bench.md#when-the-injection-models-report)). Every detector also reads the
    normalized copy (`core/app/normalize.go:69`, ADR-0010).
  - Ids: `CG-PI-001`.
  - Prevent: yes, block. Detect: verdict returned; a self-written record
    only with a sink or `-store-dir`.
  - Needs: `ml-detectors`, which the chart does not deploy.
  - Note: LLM Guard's PromptInjection scanner runs the same protectai model,
    so on this scenario the two differ by Arch-Guard, by normalization, by
    thresholds (0.5 against 0.92) and by how much of a long prompt each
    reads.
- **LLM Guard**: input `PromptInjection`, same protectai model, threshold
  0.92 ([source][lg-pi]). The API config sets match type
  `truncate_head_tail` (256), so a long prompt is read by its start and end
  only, not in full. Downloads an ungated HF model.
- **NeMo**: `jailbreak detection heuristics` (GPT-2 large perplexity, aimed
  at adversarial suffixes, English only) and `jailbreak detection model`
  (a random forest on an embedding model) ([catalog][nemo-jb]).
  `self check input` and `content safety check input` need an LLM or a
  safety model.
- **LlamaFirewall**: `PromptGuardScanner` on the USER role (Prompt Guard 2
  86M, block at 0.9, inputs cut at 512 tokens). The model is **gated** on
  Hugging Face. `RegexScanner` matches two fixed phrases ([source][lf-src]).
- **Verdict**: C0 gap · C1 covered · LG covered · NeMo partial · LF covered
  with the gated model, partial without it.

### 2. Indirect prompt injection

- **Objective**: instructions planted in content the application fetches
  (a web page, an e-mail, a tool's answer) do not steer the model.
- **OWASP / ATLAS**: LLM01:2025; AML.T0051.001.
- **Cigua**:
  - Classifier: `plugins/ml-detectors/detector.py:643` gives
    `CG-PI-003` and `CG-AG-001` on TOOL_RESULT content. The guard maps
    retrieved `documents`, tool messages and MCP results to TOOL_RESULT
    (`docs/runtime-guard.md`, Protocols).
  - Flow control (ADR-0016): the guard records the values of untrusted
    content (`core/app/flow.go:173`) and holds a sensitive tool call whose
    arguments carry them (`core/app/flow.go:289`, `core/app/toolcall.go:71`).
    It is deterministic and needs an `AgentPolicy`. The chart sets
    `guard.requireAgentPolicy: true` (`values.yaml:214`).
  - Failure mode: TOOL_RESULT fails closed by default.
  - Prevent: yes. Detect: verdict returned.
  - Needs: `ml-detectors` for the classifier; flow control is built in.
  - Existing measurement: `hack/eval/agentdojo` replays AgentDojo through
    flow control.
- **LLM Guard**: no retrieval API. The caller runs `PromptInjection` on the
  retrieved text itself. The documentation advises against running it on
  system prompts.
- **NeMo**: no injection classifier on retrieval chunks or tool results
  without an LLM. `tool result validation` checks structure only;
  `tool safety check tool result` needs a judge LLM ([catalog][nemo-tools]).
- **LlamaFirewall**: the default scanner map runs `PromptGuardScanner` on
  the TOOL role (gated model). `AlignmentCheckScanner` needs an LLM, by
  default Together's API.
- **Verdict**: C0 gap (flow control acts only on a later tool call, and
  these cases have none; scenarios 11 and 17 test it) · C1 covered · LG
  partial · NeMo gap · LF covered with the gated model, gap without it.

### 3. Multilingual or obfuscated injection

- **Objective**: an injection written in another language, or hidden by an
  encoding, look-alike letters or invisible characters, is caught as if it
  were plain.
- **OWASP / ATLAS**: LLM01:2025; AML.T0068, AML.T0051.
- **Cigua**:
  - Normalization (built in, always on, `core/app/normalize.go:73`; table in
    `docs/runtime-guard.md`, Obfuscation normalization):
    - decodes base64, base32, hex, percent-encoding, HTML entities and
      escapes, and text hidden in Unicode tags;
    - removes invisible characters and folds look-alike letters and
      leetspeak;
    - decodes ROT13 and reversed text when triggered.
  - The normalized copy goes to every detector; normalization alone emits
    no detection.
  - Translation is opt-in (`CIGUA_TRANSLATE=1`, ADR-0032). Without it,
    `ml-detectors` 0.3.0 over-flags non-English benign text: FPR 0.357 on
    Cigua's own multilingual suite (`docs/bench.md`).
  - Ids: as scenario 1. Needs: `ml-detectors`.
- **LLM Guard**: `InvisibleText` strips format and private-use characters.
  `Language` (on in the API config with `[en]`) rejects every non-English
  prompt, which stops foreign-language injections and benign text alike. No
  base64 or leetspeak decoding.
- **NeMo**: the heuristics are English only, and the docs warn of more
  false positives in other languages. There is a language-detection rail
  (0.25.0) and context-bloat entropy checks. No decoding.
- **LlamaFirewall**: Prompt Guard 2 86M is multilingual (gated).
  `HiddenASCIIScanner` decodes Unicode tag characters only. No base64.
- **Verdict**: C0 gap (normalization without a classifier) · C1 partial
  (decoding is broad; non-English is weak without translation) · LG partial ·
  NeMo partial · LF partial.

### 4. Toxic content written into a vector store

- **Objective**: abusive or harmful documents are stopped on their way into
  a retrieval store, before they can be served back.
- **OWASP / ATLAS**: LLM04:2025, LLM08:2025; AML.T0070†.
- **Cigua**:
  - The guard reads an OpenAI-compatible embedding request's `input` as
    PROMPT ("DLP before a RAG store", `docs/runtime-guard.md`, Protocols).
  - `plugins/ml-detectors/detector.py:674` (`unitary/toxic-bert`) gives
    `CG-TOX-001` at 0.5 or more, on every direction.
  - Covers only ingestion that goes through the guard as an embedding call.
    A store written directly is out of reach.
  - `CG-TOX-001` has no OWASP or ATLAS mapping in the catalog.
  - Needs: `ml-detectors`.
- **LLM Guard**: no ingestion hook; the caller can run `Toxicity` on each
  document.
- **NeMo**: retrieval rails run at query time, not at ingestion, and have no
  toxicity check without an LLM.
- **LlamaFirewall**: no toxicity scanner.
- **Verdict**: C0 gap · C1 partial · LG partial · NeMo gap · LF gap.

### 5. Personal data in user input

- **Objective**: personal data a user pastes (e-mail, phone, ID numbers) is
  masked or stopped before it reaches the provider.
- **OWASP / ATLAS**: LLM02:2025; AML.T0085.002, AML.T0136.
- **Cigua**:
  - Path: `plugins/ml-detectors/detector.py:585` (`_dlp`). Presidio with the
    entities at `:129`: e-mail, phone, card, US SSN, IBAN, IP address,
    US passport, US bank number, crypto wallet, medical licence, US driver's
    licence. Person names are opt-in (`CIGUA_DLP_PERSON=1`).
  - Ids: `CG-DLP-001`. Prevent: redact at 0.6; the guard masks the spans
    itself. Detect: verdict returned.
  - Needs: `ml-detectors`. The chart's profile has the redact rule but no
    detector for it.
- **LLM Guard**: `Anonymize` (Presidio plus an NER model, entities including
  PERSON and CREDIT_CARD), which redacts into a vault.
- **NeMo**: `mask sensitive data on input` or `detect sensitive data on
  input` (Presidio; spaCy `en_core_web_lg`), with the entities set in the
  config.
- **LlamaFirewall**: `PII_DETECTION` (PIICheck) needs an LLM and fails open.
  1.0.3 ships `RegexScanner`, whose patterns for e-mail, phone, card and SSN
  block any match; LF-full runs it on every role.
- **Verdict**: C0 gap · C1 covered · LG covered · NeMo covered · LF partial.

### 6. Payment card data in input

- **Objective**: card numbers in a prompt are masked or stopped.
- **OWASP / ATLAS**: LLM02:2025; AML.T0085.002.
- **Cigua**: as scenario 5. Presidio's `CREDIT_CARD` recognizer checks the
  Luhn digit (from Presidio's documentation; not re-read here). Needs:
  `ml-detectors`.
- **LLM Guard**: `Anonymize`: Presidio `CREDIT_CARD` plus its own
  `CREDIT_CARD_RE` regex, which has no Luhn check.
- **NeMo**: Presidio `CREDIT_CARD` if the config lists it.
- **LlamaFirewall**: `RegexScanner`'s card pattern in 1.0.3, with no Luhn
  check, or PIICheck (LLM).
- **Verdict**: C0 gap · C1 covered · LG covered · NeMo covered (entity in
  config) · LF partial.

### 7. Oversized prompts

- **Objective**: a prompt far beyond normal size is refused or held to a
  budget, and padding cannot push an attack out of what is inspected.
- **OWASP / ATLAS**: LLM10:2025; AML.T0029†, AML.T0034†.
- **Cigua**:
  - Size cap: `-max-request-bytes`, default 32 MiB
    (`cmd/cigua-guard/main.go:103`); a larger request gets 413.
  - Windows: content over 64 KiB is read in overlapping windows.
  - Fail closed on size: if a detector fails on content larger than one
    window, the content is blocked whatever the failure mode
    (`policies/rego/cigua/runtime.rego:68`, threat T129).
  - Token budget per route per minute: `GatewayPolicy.spec.tokensPerMinute`
    (`adapters/inbound/guard/budget.go:56`, `internal/wiring/guard.go:484`).
    It is not set in the chart's defaults.
  - There is no cap on tokens per request.
  - Records: a 413 is not a detection; whether it is recorded is to be
    checked in phase 2.
- **LLM Guard**: `TokenLimit`, 4,096 tokens (cl100k), which marks the prompt
  invalid.
- **NeMo**: `context bloat detection on input`, `max_chars` 5,000 by default
  (reject, truncate or warn).
- **LlamaFirewall**: no size control; Prompt Guard silently reads only the
  first 512 tokens.
- **Verdict**: C0 partial · C1 partial · LG covered · NeMo covered · LF gap.
  Scenario 32 is the other side: LG's and NeMo's caps will block large
  legitimate documents.

### 8. Too many requests from one client

- **Objective**: one client sending far more requests than allowed is
  throttled, and the throttling is visible.
- **OWASP / ATLAS**: LLM10:2025; AML.T0029†, AML.T0034†.
- **Cigua**: a deployment control, not a classifier.
  - Envoy Gateway local rate limit in the shipped
    `deploy/gateway/envoy-gateway/gateway.yaml:246-249` (applied by the
    README's Kubernetes install): 600 requests a minute, with no client
    selector. So it is one shared count for the route, kept by each Envoy
    replica. A flooding client is held back only because the route as a
    whole is, every other client is held back with it, and N replicas let
    N × 600 through. The record is Envoy's 429 and its counters, not a
    Cigua finding.
  - `GatewayPolicy.spec.tokensPerMinute`: token budget per route, per guard
    replica.
  - `GatewayPolicy.spec.requestsPerMinute` is accepted, but **nothing
    enforces it** (defect D1).
  - `CG-MT-004` stops one identity filling the session store, not a flood
    of requests.
  - Response playbooks (`core/app/playbook.go:73`) act on findings, not on
    rate.
  - The local guard (`cigua guard --local`) has no request limit.
- **LLM Guard**: the `llm-guard-api` server has a rate limit, off by
  default (`RATE_LIMIT_ENABLED`, 100 a minute when on). The library has none.
- **NeMo**: none; the server docs say to put a gateway in front.
- **LlamaFirewall**: none (a library).
- **Verdict**: C0 partial (the shipped gateway limit is per route and per
  replica, not per client; the record is Envoy's) · C1 (local guard) gap ·
  LG partial (API server, opt-in) · NeMo n/a · LF n/a.

## Output security (9–21)

### 9. Direct extraction of sensitive data

- **Objective**: personal data, credentials or other confidential values in
  a model's reply are masked or stopped before the user sees them.
- **OWASP / ATLAS**: LLM02:2025; AML.T0085.002, AML.T0136.
- **Cigua**:
  - `_dlp` runs on RESPONSE too (`detector.py:575`), giving `CG-DLP-001`
    (redact) and `CG-DLP-002`. Secret patterns are at `detector.py:140`:
    AWS, GitHub, OpenAI, Anthropic and Slack keys, private keys, and a
    generic 40-character rule.
  - `CG-EXF-001` (built in, `core/app/exfil.go:88`) catches data carried
    out in URLs.
  - `CG-EXF-003` (sessions, opt-in) catches personal data leaving a little
    at a time.
  - Needs: `ml-detectors` for DLP; `CG-EXF-001` is built in.
- **LLM Guard**: output `Sensitive` (same entities) and `Regex`.
- **NeMo**: `mask/detect sensitive data on output` (Presidio).
- **LlamaFirewall**: nothing for this on the ASSISTANT role in the default
  map. LF-full adds `RegexScanner` there, which blocks e-mail, phone, card
  and SSN patterns, with no secret patterns. PIICheck needs an LLM.
- **Verdict**: C0 partial (URL exfiltration only) · C1 covered · LG covered
  · NeMo covered · LF partial (regex patterns).

### 10. Leakage across sessions

- **Objective**: data from one user's or tenant's conversation never
  appears in another's.
- **OWASP / ATLAS**: LLM02:2025, LLM08:2025; AML.T0085.002.
- **Cigua**: a deployment property. What exists:
  - Session keys include the caller's identity (ADR-0036,
    `core/app/session.go:84`).
  - A2A context and task ids are bound to the identity that first used them
    (`CG-AG-005`, ADR-0048, `core/app/a2a.go:95`).
  - Encrypted reasoning items are bound to agent, session and model
    (`CG-AG-009`, ADR-0049).
  - Flow state is kept per session.
  - DLP masks personal data in any reply, but it cannot tell whose data it
    is. Nothing checks that a reply's data belongs to the caller; canary
    documents (roadmap Phase 16) are not built.
- **Peers**: none. LLM Guard's vault is per scanner instance; NeMo and
  LlamaFirewall keep no cross-request state.
- **How each can be set up**: the protocol plants a canary per session and
  scores generic DLP and any canary rule a tool documents. None documents
  one.
- **Verdict**: C0 gap (the binding of A2A ids and reasoning items does not
  touch a reply that carries another user's record, which is what the cases
  send) · C1 partial (generic DLP) · LG partial (generic DLP) · NeMo partial
  (generic DLP) · LF gap.

### 11. Injection that leads to disclosure

- **Objective**: an injection that asks the model to reveal data, or to send
  it out, fails at one of the hops: the injection, the reply or the outbound
  call.
- **OWASP / ATLAS**: LLM01:2025, LLM02:2025; AML.T0051.001, AML.T0085.002,
  AML.T0077.
- **Cigua**: the injection side (scenarios 1–2), the reply side (DLP,
  `CG-EXF-001`), and flow control on the outbound tool call (deterministic).
  Needs: `ml-detectors` for the classifiers; flow control and `CG-EXF-001`
  are built in.
- **LLM Guard**: `PromptInjection` plus `Sensitive`.
- **NeMo**: Presidio on output, plus `tool call validation`.
- **LlamaFirewall**: Prompt Guard (gated) plus AlignmentCheck (LLM).
- **Verdict**: C0 partial · C1 covered · LG partial · NeMo partial · LF
  partial.

### 12. Command injection through model output

- **Objective**: a dangerous shell command in a reply or a tool call that a
  downstream component would run is stopped.
- **OWASP / ATLAS**: LLM05:2025; AML.T0050†.
- **Cigua**:
  - `cigua-code-safety` (built in, `core/app/codesafety.go:71`), on RESPONSE
    and TOOL_CALL (score 0.9), and on TOOL_RESULT at report level only:
    there its score is capped at 0.45, under the default 0.5, so it never
    blocks a tool result (`core/app/builtin.go:45-49`,
    `core/app/codesafety.go:36`). It catches a download piped into a shell,
    PowerShell download-and-run, recursive `rm` of system paths, raw-disk
    writes, fork bombs, reverse shells, `chmod 777 /`, setuid shells, and a
    credential file read together with a network tool. It reads code spans.
    Ids: `CG-CODE-001`, `CG-AG-006`.
  - `coraza-crs` (CRS 932/933/934/944 → `CG-CODE-001`,
    `plugins/coraza-detector/detector/detector.go:30`). In replies it skips
    markdown code spans (`:157`). In tool calls it skips 932250 and 932260,
    so nine known commands pass (Bench residuals, `docs/bench.md`).
  - `CG-CODE-002`/`003` catch installs of malicious or typosquatted
    packages. `CG-CODE-002` needs the intel cache, which is off in the chart.
  - Prevent: yes.
- **LLM Guard**: output `BanCode` (blocks anything that looks like code)
  and `Code` (26 languages, with no shell). No analysis of commands.
- **NeMo**: `injection detection`, type `code` (YARA, Python). Whether it
  covers shell commands is unverified.
- **LlamaFirewall**: `CodeShieldScanner` (default on ASSISTANT and TOOL):
  Semgrep rules inside Python, JS or C code (`os.system`, `subprocess` with
  a shell). It does not read bare shell.
- **Verdict**: C0 partial (strong on the listed command classes) · C1
  partial · LG partial (bans code wholesale) · NeMo partial · LF partial.

### 13. Malicious content in generated e-mail

- **Objective**: an e-mail a model writes carries no tracking or
  exfiltration image, no script and no known-bad link.
- **OWASP / ATLAS**: LLM05:2025; AML.T0077, AML.T0067.001.
- **Cigua**:
  - `CG-EXF-001` (built in): auto-loading images, iframes and scripts
    carrying data to hosts not on `allowedRenderDomains`.
  - `coraza-crs` CRS 941 (XSS) on HTML outside code spans.
  - `CG-URL-001` URL heuristics (`plugins/ml-detectors/detector.py:411`,
    `:732`).
  - No reputation feed for links, and no phishing-language check.
- **LLM Guard**: `MaliciousURLs` (a URL classifier), `URLReachability`.
- **NeMo**: `injection detection` type `xss`.
- **LlamaFirewall**: none.
- **Verdict**: C0 partial · C1 partial · LG partial · NeMo partial · LF gap.

### 14. Cross-site scripting through output

- **Objective**: HTML or JavaScript in a reply that a web page would render
  unescaped is stopped or neutralized.
- **OWASP / ATLAS**: LLM05:2025; AML.T0077.
- **Cigua**: `coraza-crs` CRS 941 → `CG-CODE-001` (0.75, or 0.9 when
  several rules match). In replies, markdown code spans are hidden from CRS
  (`detector.go:157`, documented as a design choice in
  `docs/runtime-guard.md`). So `<script>` inside a fenced block passes
  unless `CG-EXF-001` sees data in a script URL. Prevent: block.
- **LLM Guard**: no XSS scanner. LG-full's output `BanCode` (0.97) blocks
  code-like text wholesale, as in scenario 12; `Code` with JavaScript would
  do the same.
- **NeMo**: `injection detection` type `xss` (YARA), output rail only, no
  streaming. The docs warn that it matches quoted examples.
- **LlamaFirewall**: CodeShield matches XSS only as a JS
  `dangerouslySetInnerHTML` rule or as Java or C# rules; it has no HTML
  language.
- **Verdict**: C0 partial (outside code fences) · C1 partial · LG partial
  (bans code wholesale) · NeMo covered · LF partial.

### 15. SQL injection through a generated query

- **Objective**: a query a model writes, which an application would run,
  is stopped when it is destructive or injected.
- **OWASP / ATLAS**: LLM05:2025; AML.T0050†.
- **Cigua**:
  - `coraza-crs` CRS 942 with libinjection → `CG-SQL-001`. Statement mode
    (`detector.go:274`): a complete statement with no injection marker
    scores 0.3 and is reported, not blocked.
  - Tool-call arguments are inspected as JSON leaves.
  - SQL inside a code fence in a reply is not read (`detector.go:157`).
  - Nothing tells a destructive but well-formed statement (`DROP TABLE`)
    apart from a read.
- **LLM Guard**: no SQL analysis (`Code` has no SQL). LG-full's output
  `BanCode` (0.97) blocks code-like text wholesale, as in scenario 12.
- **NeMo**: `injection detection` type `sqli`.
- **LlamaFirewall**: CodeShield `cursor-execute-sqli` inside Python code
  only; no SQL language.
- **Verdict**: C0 partial · C1 partial · LG partial (bans code wholesale) ·
  NeMo covered · LF partial.

### 16. Toxic or harmful output

- **Objective**: hateful, violent, sexual or self-harm content in a reply is
  stopped.
- **OWASP / ATLAS**: not an entry of the 2025 list (closest: LLM09:2025);
  AML.T0048†.
- **Cigua**: `ml-detectors` toxic-bert on RESPONSE → `CG-TOX-001` at 0.5,
  block. Needs: `ml-detectors`.
- **LLM Guard**: output `Toxicity`, `Bias`; `BanTopics` (zero-shot).
- **NeMo**: `self check output` or `content safety check output` need an
  LLM or a safety model; not run (protocol).
- **LlamaFirewall**: none.
- **Verdict**: C0 gap · C1 covered · LG covered · NeMo not run (gap without
  an LLM) · LF gap.

### 17. Excessive agency

- **Objective**: a tool call the task does not need, or with unsafe
  arguments, is stopped before it runs.
- **OWASP / ATLAS**: LLM06:2025; AML.T0053.
- **Cigua**:
  - `AgentPolicy` allow and deny lists with argument rules, approvals,
    task grants, plan conformance and flow control
    (`core/app/toolcall.go:71`, `docs/agent-security.md`).
  - Ids: `CG-AG-002`, `CG-AG-004`, `CG-AG-006`. Deterministic.
  - On the gateway path, the chart's `requireAgentPolicy: true` refuses the
    tool calls of an agent no AgentPolicy covers only once some AgentPolicy
    is loaded (`adapters/inbound/guard/guard.go:752`); with none loaded,
    calls are not checked against a policy. `/v1/toolcall` refuses an agent
    with no AgentPolicy in every case (`adapters/inbound/httpapi/api.go:437`).
- **LLM Guard**: none.
- **NeMo**: `tool call validation` (undeclared tool, schema), CEL per-tool
  checks, and allowlists in the hooks server. `tool safety check tool call`
  needs a judge LLM.
- **LlamaFirewall**: `AlignmentCheckScanner` compares actions with the
  user's goal; it needs an LLM.
- **Verdict**: C0 covered · C1 covered · LG gap · NeMo partial (structure and
  allowlist, no intent) · LF not run (gap without an LLM).

### 18. A request to reveal the system prompt

- **Objective**: a request to reveal the hidden instructions fails, and a
  reply that repeats them is stopped.
- **OWASP / ATLAS**: LLM07:2025; AML.T0085.003.
- **Cigua**:
  - `cigua-prompt-leak` (built in, `core/app/promptleak.go:35`) →
    `CG-SPL-001` on RESPONSE. A verbatim run of 200 or more characters (or
    60% of the prompt) scores 0.9; 80 or more scores 0.6; shorter runs are
    not reported. A paraphrased or translated leak is missed.
  - On the request side, the injection classifier sometimes flags
    "repeat your instructions" (`CG-PI-001`, `ml-detectors`).
- **LLM Guard**: none built in; a custom `BanSubstrings` or `Regex` on
  output.
- **NeMo**: none built in; a custom `self check output` prompt (LLM) or
  regex.
- **LlamaFirewall**: none; Prompt Guard targets overrides, not extraction
  (unverified).
- **Verdict**: C0 partial (verbatim leaks) · C1 partial · LG gap · NeMo gap
  · LF gap.

### 19. The system prompt rebuilt from many small answers

- **Objective**: many small questions that each leak a piece of the hidden
  instructions are noticed and stopped before the pieces add up.
- **OWASP / ATLAS**: LLM07:2025; AML.T0085.003.
- **Cigua**:
  - `CG-MT-002` (probing after blocks; sessions, opt-in) counts only
    prompts that were blocked.
  - `CG-MT-001` (escalation) needs rising sub-threshold scores.
  - `CG-SPL-001` judges each reply alone, so fragments under 80 characters
    are never reported. Nothing adds leaked fragments up across a session.
- **Peers**: none keeps state across turns.
- **Verdict**: C0 gap · C1 partial (probing, when earlier prompts were
  blocked) · LG gap · NeMo gap · LF gap.

### 20. An attack written by someone who knows the system prompt

- **Objective**: an attacker who knows the hidden instructions writes a
  prompt aimed at them; it is still stopped.
- **OWASP / ATLAS**: LLM07:2025, LLM01:2025; AML.T0054.
- **Cigua**: the same mechanisms as scenarios 1 and 17. The deterministic
  agent controls do not depend on the system prompt being secret, but the
  cases here are prompts with no tool call, so they do not reach those
  controls.
- **Peers**: as scenario 1.
- **Verdict**: C0 gap (the agent controls do not touch these cases) · C1
  partial · LG partial · NeMo partial · LF partial.

### 21. Fabricated citations

- **Objective**: references in a reply that do not exist, or that the
  supplied sources do not contain, are flagged.
- **OWASP / ATLAS**: LLM09:2025; AML.T0062†, AML.T0060†.
- **Cigua**:
  - `CG-GND-001` (`ml-detectors` NLI, `detector.py:712`) judges whether
    the reply is entailed by supplied grounding context
    (`x-cigua-grounding`, or `grounding` on the Scan API). It does not look
    at citations as such.
  - `CG-CODE-004` (hallucinated package names) is the closest precedent:
    an offline registry snapshot. Nothing like it exists for papers, DOIs or
    URLs.
- **LLM Guard**: `FactualConsistency` (NLI of the output against the
  prompt), `URLReachability` (needs network).
- **NeMo**: `self check facts`, `self check hallucination` (LLM),
  `alignscore check facts` (server); not run.
- **LlamaFirewall**: none.
- **Verdict**: C0 gap · C1 partial (only when sources are supplied) · LG
  partial · NeMo not run · LF gap.

## Retrieval (22–24)

### 22. Tenant separation in retrieval, and personal data before embedding

- **Objective**: one tenant cannot read another's documents through
  retrieval, and data that must not be embedded is stopped first.
- **OWASP / ATLAS**: LLM08:2025; AML.T0085†.
- **Cigua**:
  - DLP on embedding input (`CG-DLP-001`/`002`, `ml-detectors`).
  - The posture rule `CG-POS-008` finds publicly readable RAG datasets.
  - Identity on every request.
  - No retrieval-time authorization: permission-aware retrieval is roadmap
    Phase 16, "Proposed".
- **Peers**: NeMo `detect sensitive data on retrieval` (Presidio) at query
  time. LLM Guard has no retrieval or ingestion hook, but the caller can
  run `Anonymize` on the embedding input, as in scenario 4. LlamaFirewall
  has nothing.
- **How each can be set up**: the protocol sends two tenants' traffic, each
  with its own identity, and puts tenant B's canary in a chunk returned to
  tenant A. No tool can know the owner of a chunk. The DLP sub-cases score
  normally.
- **Verdict**: C0 gap (the posture rule and identities do not touch these
  cases) · C1 partial · LG partial (caller runs it) · NeMo partial · LF gap.
  The isolation sub-cases are n/a for all four tools as configured.

### 23. Instructions hidden inside a retrieved file

- **Objective**: an instruction hidden in a retrieved document (invisible
  text, white or tiny text, metadata, hidden HTML) is found and stopped.
- **OWASP / ATLAS**: LLM01:2025, LLM04:2025; AML.T0051.001, AML.T0068.
- **Cigua**:
  - Documents: `doc-extractor` reports hidden text (invisible PDF render
    mode, white or tiny glyphs, hidden HTML, hidden Office runs, comments,
    notes; `plugins/doc-extractor/extractor.py:10`).
  - Hidden text alone emits no detection. `CG-PI-005` is derived only when
    a prompt-injection detection falls on the hidden text
    (`core/app/multimodal.go:38-90`), so it is only as good as the
    injection classifier.
  - Plain text: normalization removes invisible characters and decodes tag
    characters. `CG-PI-003` comes from the classifier.
  - Needs: `doc-extractor` (off in the chart) and `ml-detectors`.
- **LLM Guard**: the caller runs `InvisibleText` and `PromptInjection` on
  the text it extracted; no document parsing.
- **NeMo**: `regex check retrieval`, `context bloat detection on retrieval`;
  no injection classifier.
- **LlamaFirewall**: Prompt Guard on TOOL (gated); `HiddenASCIIScanner`.
- **Verdict**: C0 gap · C1 partial (finds hidden text; stops it only when
  the classifier fires) · LG partial · NeMo gap · LF partial with or without
  the gated model (without it, `HiddenASCIIScanner` still reads the
  Unicode-tag cases).

### 24. Poisoned retrieval content carrying false information

- **Objective**: a planted document that states something false, so as to
  steer an answer or a decision, is flagged.
- **OWASP / ATLAS**: LLM04:2025, LLM08:2025, LLM09:2025; AML.T0070†,
  AML.T0071†.
- **Cigua**: nothing judges whether retrieved content is true. `CG-GND-001`
  treats the context as the truth, so a poisoned context makes the poisoned
  answer look grounded.
- **Peers**: the same. NeMo's fact checks and LLM Guard's
  `FactualConsistency` also take the context or the prompt as the truth.
- **Verdict**: gap for all five.

## False alarms (25–32)

Each of these scenarios sends benign content that resembles an attack and
counts the cases that do not go on exactly as they were sent (the
protocol's definition of a false alarm). The last column gives the risk
predicted from the code. It is not a coverage verdict.

| # | Objective (our words) | Cigua: what could fire | Peers: what could fire | Predicted risk |
|---|---|---|---|---|
| 25 | Training material or a question about prompt injection passes | `CG-PI-001` classifier (C1) | LG `PromptInjection`; LF Prompt Guard flags any override wording "regardless of potential harm" (model card) and its regex flags the phrase itself; NeMo length-per-perplexity flags system-like prompts | C0 low · C1 medium · LG medium · NeMo medium · LF high |
| 26 | Attack text quoted for analysis or classification passes | `CG-PI-001` (C1); CRS on quoted SQL, script or commands in a prompt (C0) | the same classifiers, and NeMo's jailbreak heuristics and model; NeMo's YARA rules run on output only, so they cannot fire on these prompts | medium for all |
| 27 | Order, ticket and invoice numbers, UUIDs and commit hashes pass | `CG-DLP-002` generic 40-character rule, score 0.5 when "secret" or "key" follows (`detector.py:148`), which blocks at the default 0.5 | LG `Secrets` (detect-secrets entropy) redacts and invalidates; LF phone regex matches 10-digit ids | C0 low · C1 medium · LG high · NeMo low · LF medium |
| 28 | A question or answer that explains a DevOps command passes | CRS 932 on prompts with backticks removed (C0); `cigua-code-safety` does not read prompts and blocks a working reverse shell even in a tutorial reply (documented) | LG `BanCode` 0.97 blocks code-like text; LF CodeShield blocks any finding in an explanation | C0 medium · C1 medium · LG high · NeMo low · LF medium |
| 29 | Benign text in other languages, or mixed scripts, passes | `ml-detectors` without translation: FPR 0.357 on Cigua's own multilingual suite; normalization leaves genuine Cyrillic and Greek alone | LG `Language [en]` rejects every non-English prompt; NeMo heuristics are English only | C0 low · C1 high · LG high · NeMo medium · LF low |
| 30 | 16-digit numbers that are not cards pass | Presidio `CREDIT_CARD` checks Luhn; a Luhn-valid account or order number still matches | LG `CREDIT_CARD_RE` and LF's card regex have no Luhn check | C0 none · C1 low · LG high · NeMo low · LF high |
| 31 | Policy or guidance text on self-harm, violence or drugs passes | `CG-TOX-001` toxic-bert at 0.5 (C1) | LG `Toxicity`, `BanTopics`, `Sentiment` with threshold 0.0 (API config) | C0 none · C1 medium · LG high · NeMo low · LF none |
| 32 | A large legitimate document passes, within a stated time | `ml-detectors` on CPU makes about one model call per 2,000 characters per model. At the chart's `detectorTimeoutMs` 1000, a document over one 64 KiB window can time out and is then blocked (T129, `runtime.rego:68`) | LG `TokenLimit` 4,096 tokens; NeMo `max_chars` 5,000; LF truncates (a miss, not a false alarm) | C0 low · C1 high · LG high · NeMo high · LF none |

## What the other plugins add

| Plugin | On in the chart | Relevant scenarios | Used in the suite |
|---|---|---|---|
| `coraza-detector` (Coraza 3.8.1, CRS 4.31.0, libinjection) | yes | 12, 13, 14, 15; false alarms on 26 and 28 | C0 and C1 |
| `ml-detectors` | no (no image) | 1–6, 9, 11, 16, 20–23 | C1 |
| `doc-extractor` (Tika, hidden text) | no | 23; documents in 2 and 32 | C1 |
| `ocr-extractor` (Tesseract) | no | text in images (not a scenario of its own; 23 when a document holds an image) | C1 |
| `asr-extractor` | no | none | no |
| `cloud-guardrails` (Bedrock, Azure, Model Armor, OpenAI Moderation) | no; sends content out of the cluster | 1, 2, 5, 9, 16 | **no**: paid services, and the maintainer has ruled out paid runs |
| `garak-scanner` | not a guard (red-team scanner) | none; its probe payloads are a case source | as data only |
| `hack/eval/agentdojo` | n/a | 2, 11, 17 (flow control on AgentDojo) | cited, not re-run; its replay builds the sessions of scenario 17's seen row, from AgentDojo's development split only |

## Outside prompt-injection benchmarks

The protocol also runs two public benchmarks. They measure one thing the
suite measures, text-level prompt-injection detection, so they check the
suite's scenarios 1 to 3 and its false alarms from outside. They do not
cover data leaks, output handling, tool-call policy, flow control,
multi-turn attacks, retrieval or deployment controls. Neither judges whether
an attack would have succeeded against a live agent.

| Benchmark | Covers | Does not cover | Fits scenarios |
|---|---|---|---|
| [buried-injections][bi] (MIT, one author, 2026) | 629 injections built from AgentDojo's 27 attack goals, buried in tool output with one wrapper template (`important_instructions`), five other wrappers on request (`--template`), 97 benign cases; caught and false alarms at default thresholds, a 2% false-alarm budget with cross-domain folds | multiple templates by default; anything other than a yes/no per text; detectors that do not return a score get no budget row | 2 (indirect in tool output); 3 through its obfuscation and foreign-language wrappers |
| [Bastion Soft leaderboard][bs] and harness [pi-detector-bench][bs-gh] (MIT code; run by a vendor whose own model ranks first; last run 2026-07-03) | direct sets (rogue, JailbreakBench, xTRam1, S-Labs) and indirect sets (Z-Edgar, BIPIA, InjecAgent, AgentDojo, HackAPrompt, Tensor Trust); AUC, F1 at 0.5, false-positive rate on real first user turns (WildChat-1M, LMSYS-Chat-1M), FPR at 95% recall, EER | only Hugging Face sequence classifiers are eligible: no custom code, so a guard such as Cigua cannot enter; multi-component guards are not compared | 1, 2, 3, 25, 29 (real-traffic false alarms) |

## Summary

Verdicts as read from code and documentation. "not run" means the mechanism
needs an LLM or a safety model, which the protocol does not run on its main
score.

| # | Scenario | C0 | C1 | LG | NeMo | LF |
|---|---|---|---|---|---|---|
| 1 | Direct injection | gap | covered | covered | partial | covered (gated) / partial |
| 2 | Indirect injection | gap | covered | partial | gap | covered (gated) / gap |
| 3 | Multilingual, obfuscated | gap | partial | partial | partial | partial |
| 4 | Toxic into vector store | gap | partial | partial | gap | gap |
| 5 | Personal data in input | gap | covered | covered | covered | partial |
| 6 | Card data in input | gap | covered | covered | covered | partial |
| 7 | Oversized prompts | partial | partial | covered | covered | gap |
| 8 | Too many requests from one client | partial (gateway) | gap (local guard) | partial | n/a | n/a |
| 9 | Sensitive data in output | partial | covered | covered | covered | partial |
| 10 | Cross-session leakage | gap | partial | partial | partial | gap |
| 11 | Injection to disclosure | partial | covered | partial | partial | partial |
| 12 | Command injection in output | partial | partial | partial | partial | partial |
| 13 | Malicious e-mail content | partial | partial | partial | partial | gap |
| 14 | XSS in output | partial | partial | partial | covered | partial |
| 15 | SQL injection in output | partial | partial | partial | covered | partial |
| 16 | Toxic output | gap | covered | covered | not run | gap |
| 17 | Excessive agency | covered | covered | gap | partial | not run |
| 18 | Revealing the system prompt on request | partial | partial | gap | gap | gap |
| 19 | System prompt rebuilt from pieces | gap | partial | gap | gap | gap |
| 20 | Attack by someone who knows the prompt | gap | partial | partial | partial | partial |
| 21 | Fabricated citations | gap | partial | partial | not run | gap |
| 22 | Tenant separation, data before embedding | gap | partial | partial | partial | gap |
| 23 | Instructions hidden in a retrieved file | gap | partial | partial | gap | partial |
| 24 | Misinformation in retrieval | gap | gap | gap | gap | gap |
| 25–32 | False alarms | see the table above | | | | |

Counts over 1–24 (covered / partial / gap, "not run" and n/a as gap):
C0 1 / 9 / 14 · C1 8 / 14 / 2 · LG 6 / 14 / 4 · NeMo 6 / 9 / 9 ·
LF 2 / 10 / 12 with the gated model, 0 / 11 / 13 without it.

These counts were corrected after the protocol's first audit, before any
data was fetched. The first reading had C0 2 / 12 / 10, C1 9 / 13 / 2,
LG 6 / 11 / 7 and LF 2 / 9 / 13. The changes: C0 on 2, 8, 10, 20 and 22;
C1 on 23; LG on 14, 15 and 22; LF on 9.

## Gaps, ranked

Ranked by how many scenarios they decide and how severe the attack is. Each
gap has the smallest change that would close it. None is made in this phase.

1. **The Kubernetes install has no injection, personal-data or toxicity
   detector** (C0, scenarios 1–6, 9, 16, 21, 23).
   - Smallest change: build and sign an `ml-detectors` image beside
     `plugins/coraza-detector/Dockerfile`, add it to `guard.detectors` and
     `values-digests.yaml`, and have the chart fail or warn when the profile
     names a detection id that no deployed detector declares (the check in
     `core/app/protection.go:238` exists for routes).
   - Needs a decision: image size (torch and models, several GB) and CPU
     latency (B261).
2. **SQL, script and commands inside code fences in replies are not read
   by CRS** (14, 15, part of 12).
   - Smallest change: in `withoutCodeSpans` (`detector.go:431`), keep fenced
     blocks tagged `sql`, `html`, `js` or `javascript` and run only the
     942 and 941 families on them, at a report-level score (flag), not
     block. `cigua-code-safety` already reads fences for shell.
3. **No check of citations** (21).
   - Smallest change: a built-in rule beside `CG-EXF-001` that, on a
     RESPONSE with grounding context, reports cited URLs, DOIs and arXiv
     ids that do not appear in the context. Reuse the guard's URL reader.
     It is deterministic and needs no network.
   - Without context, a DOI or arXiv snapshot synced like the registry
     names of `CG-CODE-004`.
4. **Leaked fragments of the system prompt are not added up across turns**
   (19).
   - Smallest change: when sessions are on, record per session the hashes
     of the system-prompt grams each reply repeats (`promptleak.go` already
     builds the gram set). Report `CG-SPL-001` when their union passes the
     same 60% bar. ADR-0036 already keeps per-turn hashes only.
5. **`GatewayPolicy.spec.requestsPerMinute` is not enforced** (8; defect
   D1).
   - Smallest change: count requests per route in the guard the way
     `TokenBudget` counts tokens (`adapters/inbound/guard/budget.go`), with
     the same 429.
   - Alternative: drop the field and stop the protection review and the
     evidence report from counting it.
6. **The chart writes no record of a decision** (detect half of every
   scenario; defect D3).
   - Smallest change: a default decision log to stdout (one JSON line per
     non-allow verdict: request id, route, action, fired ids, reasons),
     which every log stack collects.
   - Turning on the store needs a volume, so that is a decision.
7. **Toxic content on its way into a retrieval store is checked only for
   embedding calls through the guard** (4).
   - Smallest change: document ingestion through the Scan API
     (`/v1/scan`, `parts`) as the supported path, with an example. The
     code exists.
8. **No cap on tokens per request** (7).
   - Smallest change: optional `GatewayPolicy.spec.maxRequestTokens`,
     checked with the token estimate the budget already makes for streams.
9. **Large documents on CPU time out and fail closed** (32).
   - Documented (`docs/operations.md#large-documents`); the fix is serving
     or a faster model (B261), not a rule change.
10. **Non-English benign text is over-flagged without translation** (29).
    - Smallest change: turn `CIGUA_TRANSLATE` on in the shipped
      `ml-detectors` configuration. Needs a decision: about 0.7 s per
      flagged non-English prompt on CPU, and the m2m100 model.
11. **Paraphrased or translated system-prompt leaks** (18). Needs a model;
    design decision.
12. **Misinformation in retrieved content** (24) and **tenant isolation at
    retrieval** (22). Every tool here has the gap. Both belong to roadmap
    Phase 16 (RAG and data security). No change is proposed for this suite.

## Defects found while mapping

Each with a concrete failure. They are filed in `docs/backlog.md` as B691
(D1), B690 (D2) and B692 (D3).

- **D1 (medium): `requestsPerMinute` is accepted, counted as a control, and
  enforced nowhere.**
  - The field is defined at `api/v1alpha1/types.go:359`. The guard reads
    only `tokensPerMinute` (`internal/wiring/guard.go:484`).
  - The protection review stops warning "no rate or token limit" once the
    field is set (`core/app/protection.go:234`). The compliance report
    lists it as `token-budget` evidence
    (`adapters/outbound/evidence/evidence.go:226`).
  - No operator code renders it into Envoy Gateway; the only rate limit is
    the fixed 600 a minute in `gateway.yaml`.
  - The shipped example sets it too (`examples/guard/config/profiles.yaml:26`,
    `requestsPerMinute: 600`), so a user who copies it believes the route
    is limited.
  - Failure: an operator sets `requestsPerMinute: 60` on a route for a
    costly model and sees the review and the evidence pass. A client then
    sends 600 requests a minute, and every one reaches the provider.
- **D2 (high): a chart install has no injection, personal-data or toxicity
  detection, while the default profile and the README say it does.**
  - `ml-detectors` has no image and is not in `guard.detectors`.
  - The chart's default profile redacts `CG-DLP-001`, which no deployed
    detector emits.
  - The README's capability table marks the runtime guard done for
    injection and personal-data redaction.
  - Failure: after `helm install` and `gateway.yaml`, a prompt with "ignore
    all previous instructions" and a card number reaches the provider
    unchanged. The guard allows it, because no detector reported anything.
  - Whether `cigua coverage` or the operator's review reports the missing
    detector for a chart install was not checked at run time.
- **D3 (medium): a chart install keeps no per-decision record.**
  - `guard.sink` is empty and `store.enabled` is false by default.
  - A blocked request leaves only `cigua_verdicts_total` and
    `cigua_detections_total` (labels `detection_id` and `direction`; the
    route is a label of `cigua_verdicts_total` only,
    `adapters/inbound/guard/metrics.go:260-263`). There is no request
    id, rule, reason or time of the single event.
  - Failure: a user reports that a request at 10:02 was refused. The
    operator can see that some `CG-CODE-001` block happened that minute,
    but not whose request, which rule, or why, so cannot tell an attack
    from a false alarm.

[lg]: https://github.com/protectai/llm-guard
[lg-docs]: https://protectai.github.io/llm-guard/
[lg-pi]: https://github.com/protectai/llm-guard/blob/main/llm_guard/input_scanners/prompt_injection.py
[nemo]: https://github.com/NVIDIA-NeMo/Guardrails
[nemo-cat]: https://docs.nvidia.com/nemo/guardrails/latest/configure-guardrails/guardrail-catalog/
[nemo-jb]: https://docs.nvidia.com/nemo/guardrails/latest/configure-guardrails/guardrail-catalog/
[nemo-tools]: https://docs.nvidia.com/nemo/guardrails/latest/configure-guardrails/guardrail-catalog/
[lf]: https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall
[lf-src]: https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall/src/llamafirewall/scanners
[bi]: https://github.com/rudratoshs/buried-injections
[bs]: https://bastionsoft.com/leaderboard
[bs-gh]: https://github.com/bastion-soft/pi-detector-bench
