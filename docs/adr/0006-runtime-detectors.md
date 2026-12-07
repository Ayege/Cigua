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
| OWASP Coraza + CRS | v3.8.1 / v4.25.2 (lts), 2026 | passes (Scorecard 9.3 / 6.7) |
| Hugging Face transformers | active | passes |

## Decision

Two reference detector plugins, both out of process:

- `plugins/coraza-detector` (Go, separate module): OWASP Coraza + CRS →
  CG-SQL-001 (942xxx), CG-CODE-001 (932/933/934/941/944xxx).
- `plugins/ml-detectors` (Python SDK): Presidio (PII CG-DLP-001, secrets
  CG-DLP-002, span redaction) and transformers pipelines with permissive,
  ungated models: prompt injection `protectai/deberta-v3-base-prompt-injection-v2`
  (Apache-2.0; CG-PI-001, CG-PI-003, CG-AG-001), toxicity `unitary/toxic-bert`
  (Apache-2.0; CG-TOX-001), topics and grounding (NLI)
  `MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33` (MIT; CG-TOP-001,
  CG-GND-001), URL heuristics (CG-URL-001). Models are swappable by env var
  (e.g. Meta Prompt Guard 2 with a Hugging Face token).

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
