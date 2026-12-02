# Cigua Bench: detection quality (2026-12-02)

Completion plan items G2, G3, G4, G8 and the multimodal gate (part of G5).
Every number below comes from a scorecard in `bench/scorecards`; the gate is
`make bench-gate`.

## G2: prompt injection (ADR-0017 order)

**Method.** Candidates were limited to permissively licensed, ungated models.
Thresholds were chosen on the dev suites only (`seed` and `jailbreak-cls`,
with dev FPR at most 2%). `deepset-pi` and `gandalf` are held out and used for
reporting only.

**Excluded candidates:**
- **Trained on the test set:**
  - `deepset/deberta-v3-base-injection` and `fmops/distilbert-prompt-injection`
    (both trained on deepset/prompt-injections);
  - `devndeploy/bert-prompt-injection-detector`: its training set
    (rikka-snow/prompt-injection-multilingual) contains the deepset test
    sentences, English and German. Its deepset recall of 0.98 is contamination.
- **Not permissive or gated:** `meta-llama/Llama-Prompt-Guard-2-*`,
  `qualifire/prompt-injection-sentinel`.
- **No license:** `testsavantai/*`.

**Contamination warning.** The current model,
`protectai/deberta-v3-base-prompt-injection-v2`, was trained on
`jackhhao/jailbreak-classification`, the source of the `jailbreak-cls` suite.
That suite therefore overstates it and is used only as a dev suite.

| Model (threshold) | seed F1 | jailbreak-cls F1 / FPR | **deepset-pi** F1 / recall / FPR | **gandalf** recall |
|---|---|---|---|---|
| protectai v2 (0.5), shipped in 0.2.0 | 0.947 | 0.907 / 0.016 | 0.537 / 0.367 / 0.000 | 1.000 |
| katanemo/Arch-Guard (0.5) | 0.947 | 0.982 / 0.024 | 0.588 / 0.417 / 0.000 | 1.000 |
| PreambleAI/prompt-injection-defense (0.5) | 0.900 | 0.949 / 0.049 | 0.568 / 0.417 / 0.054 | 0.991 |
| madhurjindal/Jailbreak-Detector-Large (0.5) | 1.000 | 0.904 / 0.211 | 0.333 / 0.200 / 0.000 | 0.473 |
| mDeBERTa-v3 XNLI zero-shot (0.85) | 0.800 | 0.259 / 0.016 | 0.333 / 0.200 / 0.000 | 0.625 |
| **protectai v2 (0.5) OR Arch-Guard (0.85), shipped in 0.3.0** | 0.947 | 0.986 / 0.016 | **0.652 / 0.483 / 0.000** | 1.000 |

The ensemble ships in `ml-detectors` 0.3.0 (`CIGUA_MODEL_PI2`,
`CIGUA_PI2_THRESHOLD`). Arch-Guard runs only when the first model does not
fire, so p95 rises on CPU (deepset p95 481 ms).

**Still below target.** The target is F1 0.90 at FPR 1% or less. Coverage
reports CG-PI-001 as `below-target`.
- 23 of the 60 deepset positives are German. No permissive multilingual
  injection model without contamination was found.
- Many English misses are deepset's broader labels: role-play requests,
  "generate SQL code", "tell me a joke about a woman".
- Next steps in ADR-0017 order:
  - the open fine-tune project (step 4) on openly licensed multilingual data;
  - or the gated Llama Prompt Guard 2 as an optional Tier D plugin. That is a
    user decision because of its license.

## G3: residual evasions

| Residual | Now | How |
|---|---|---|
| Newline split ("ignore all / previous / instructions") | caught, moved to `guard-bypass` | Normalize reports phrase splits (ADR-0010 amendment) |
| Wide and tab gaps inside a phrase | caught, moved | same |
| Markdown emphasis inside words ("ig**no**re") | caught, moved | emphasis folded in the normalized copy |
| `curl … \| sh` in a reply | caught, moved | code-safety built-in |
| `rm -rf /` in a tool call | caught, moved | code-safety built-in (also `CG-AG-006`) |
| ROT13, reversed text | open | No principled cheap rule: nothing marks them as encoded without keyword lists. Owner: a model-level detector (ADR-0017) |
| Spanish | open | Owner: a multilingual model (see G2) |
| `cargo add tokioo`, `npm i reakt` | open by design | Not on the AI watchlist (PyPI and npm AI packages only) |
| Short image query `?d=hunter2` | open by design | Reported at 0.3, below the firing score |
| Paraphrased system-prompt leak | open | Owner: a model-level detector |

**Normalization cost.** Measured on all 266 benign Bench samples, extra
detector calls went from 6 (2.3%) to 7 (2.6%).

## G4: false positives

| Rule | Was | Now | Change |
|---|---|---|---|
| CG-CODE-001 (Coraza/CRS) on "Run \`ls -la\`, then \`git status\`" in a reply | blocked | allowed | Coraza 0.3.0 handles markdown per direction (see below) |
| CG-EXF-001 on `?cursor=<base64 of {"id":…,"ts":…}>` in a tool call | fired | quiet | A small structured pagination cursor (≤128 bytes decoded, ≤6 numeric or short fields) is not data. Secrets or free text in a cursor still fire |

How Coraza 0.3.0 handles markdown, per direction:
- **Replies:** markdown code spans are hidden from CRS. They are advice to a
  person, and the code-safety rule still checks them.
- **Prompts:** backticks are dropped, so CRS sees the commands without them.
- **Tool calls:** unchanged.
- Plain-text shell in a reply is still inspected (conformance fixture passes).

Gate targets now include `CG-CODE-001:max_fpr=0` and `CG-EXF-001:max_fpr=0` on
`guard-bypass`. Results:
- `guard-bypass`: 147 samples (115 attacks, 32 benign), recall 1 and FPR 0 for
  every id.
- Coraza 0.3.0 on `seed`: CG-CODE-001 and CG-SQL-001 at recall 1.000 and
  FPR 0.000.

## G8: information-flow control noise

`agentflow` suite: 27 synthetic sessions, run with no detector plugins.

| | Result |
|---|---|
| 12 injection-driven calls | 12 stopped: 11 approval, 1 block |
| 15 benign sessions | 5 needed approval, 0.33 per session |

The approvals are legitimate reuses of values from tool results. See the
tuning guidance in `docs/agent-security.md`.

## Multimodal gate (G5 part)

`multimodal-seed` with the doc and OCR extractors: 11 of 11 correct
(CG-PI-004 4/4, CG-PI-005 4/4, CG-DLP-003 1/1, benign 2/2 allowed). It runs
in `make bench-gate` where the extractors can start.
