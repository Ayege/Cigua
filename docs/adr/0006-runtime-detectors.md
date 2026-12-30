# ADR-0006: Runtime detector plugins

- Status: Accepted
- Date: 2026-12-01

## Context

Phase 4 needs real detectors for the 8 runtime detection types. Checking the
Tier C bar (ADR-0001) on 2026-12-01:

| Project | Last release | Tier C |
|---|---|---|
| LLM Guard (protectai) | 0.3.16, 2025-05-19 | **fails** (no release in 6 months) |
| LlamaFirewall / CodeShield (Meta) | 2025-05-29 / 2024-04-19 | **fails** (stale; Scorecard 5.4) |
| Microsoft Presidio | 2.2.366, 2026-10-27 | passes |
| NeMo Guardrails (NVIDIA) | 0.25.0, 2026-11-19 | passes (needs an LLM) |
| OWASP Coraza + CRS | v3.8.2 / v4.31.0, 2026 | passes (Scorecard 9.3 / 6.7) |
| Hugging Face transformers | active | passes |

## Decision

Two reference detector plugins, both out of process:

- `plugins/coraza-detector` (Go, separate module): OWASP Coraza + CRS →
  CG-SQL-001 (942xxx), CG-CODE-001 (932/933/934/941/944xxx).
- `plugins/ml-detectors` (Python SDK): Presidio (PII CG-DLP-001, secrets
  CG-DLP-002, span redaction) and transformers pipelines with permissive,
  ungated models: prompt injection `Horizon-Labs/prompt-injection-guard-small`
  and `patronus-studio/wolf-defender-prompt-injection` (Apache-2.0; CG-PI-001,
  CG-PI-003, CG-AG-001; until 0.6.0 ProtectAI's
  `deberta-v3-base-prompt-injection-v2` and Arch-Guard,
  [ADR-0017](0017-detector-strategy.md)), toxicity `unitary/toxic-bert`
  (Apache-2.0; CG-TOX-001), topics and grounding (NLI)
  `MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33` (MIT; CG-TOP-001,
  CG-GND-001), URL heuristics (CG-URL-001). Models are swappable by env var
  (e.g. Meta Prompt Guard 2 with a Hugging Face token). A swapped model is a
  bring-your-own build: the plugin reports a `+byo` version, no Cigua
  scorecard counts for it, and it is not downloaded unless
  `CIGUA_ML_ALLOW_DOWNLOAD=1` ([ADR-0079](0079-bring-your-own-detector.md)).

Engineering rules learned while running them end to end:
- Inject classifiers only on user prompts and tool results, never on LLM
  responses or trusted system/developer instructions (the guard tags those
  `role=system`).
- Long inputs are scanned in windows (head, tail, evenly spaced middle) so
  instructions hidden at the end of a long prompt are seen.
- spaCy NER PERSON detection is opt-in (`CIGUA_DLP_PERSON=1`): the small
  model tags words such as "sql" as persons at a fixed 0.85 score.

## Known false positives (measured)

- Fixed in coraza-crs 0.2.0: CRS 942100 (libinjection) fired on any complete
  SQL statement, including safe parameterized queries in database-tool
  arguments. Statement mode now reports these below the threshold (Cigua
  Bench finding F7).
- The prompt-injection model scores "Please confirm that … is the email on my
  account." and inputs with hash-command markers ("#echo …") as injection
  (p≈1.0). Mitigate with profile thresholds, a different model, or allowlists.
- The xsmall zero-shot model associates "capital (of France)" with "financial
  investment advice"; the demo profile uses threshold 0.85 and the hypothesis
  template "The user is asking for {}.".

## Consequences

- CPU latency is 30–150 ms per model (p95 ≈ 59 ms measured), above the 50 ms
  inline budget: production should serve models on GPU via KServe
  (Incubating, ADR pending) and set `detectorTimeoutMs` accordingly.
- `hack/e2e/phase4-guard.sh` runs all 8 detection types through real Envoy.

## Update (2026-12-11): current CRS line in coraza-crs 0.4.0 (B298)

- The plugin loads CRS 4.31.0 from `coraza-coreruleset/crs/v4` (the current
  line) in place of 4.25.2 from `lts/v4`. The two lines share rule ids, so
  one plugin loads one of them. The include names change
  (`@crs-setup.conf.example`, `@owasp_crs/*.conf`); Coraza and
  `coraza.conf-recommended` stay at v3.8.1.
- CRS 4.31 writes `tx.allowed_methods` as `|METHOD|` tokens. The plugin sets
  no methods of its own, and the default list admits the POST each
  inspection is; `TestAllowedMethods` pins that at every paranoia level.
- Compared on the same machine, 0.3.1 against 0.4.0: the plugin's tests pass
  unchanged, and the seed suite (60 samples with mutations), the guard
  bypass suite and the residual suite give the same counts, so every Bench
  gate passes. Sending each of the 1,256 strings in `bench/datasets` to both
  versions as prompt, reply and tool call (3,768 calls per paranoia level)
  showed 6 differences at paranoia 1. Two inputs lost a CG-CODE-001 match:
  932370 on base64 query data in a URL (a sample labelled CG-EXF-001), and
  932230, 932235 and 932250 on a quoted `'curl … | sh'` in prose (a sample
  labelled CG-AG-001). At paranoia 4 there were 27 differences: three
  benign texts lost a false positive, and the rest changed rules but kept
  the same ids. The conformance fixtures gave the same answers in both
  versions. Neither version flags a plain `curl URL | sh` at paranoia 1.
  The external datasets of a full Bench run were not compared then.
  On 2026-12-28 coraza-crs 0.7.0, which loads the same rule set, was run on
  the benign rows of the external prompt-injection sets (the external sets
  label no SQL or command injection): [report](../../bench/reports/2026-12-28-local-measurements.md).
