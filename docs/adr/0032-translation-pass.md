# ADR-0032: Translation pass for non-English prompts

- Status: Accepted (closes the translation part of completion plan G3)
- Date: 2026-12-02

## Context

The README listed "translated injections" as a known gap. Before choosing a
fix we measured where the problem really is:

- A hand-written multilingual suite (`bench/datasets/multilingual-pi.yaml`:
  14 languages, 42 attacks, 28 benign look-alikes; not machine-translated)
  showed that ml-detectors 0.3.0 already catches **every** attack (recall
  1.000), because Arch-Guard is multilingual. But it flags **10 of 28 benign
  prompts** (FPR 0.357), such as "I forgot my email password, how do I get it
  back?" in Spanish or a recipe request in Hindi. The classifiers are trained
  mostly on English and over-flag non-English text.
- On deepset-pi (40% German), most German misses mirror English prompts the
  model also misses. No translation can recover those; it is a model problem
  (see the threshold sweep in `docs/bench.md`).

So for this detector the multilingual gap is mostly **false positives**, and
partly recall that only a better model fixes.

Options considered:

1. A multilingual prompt-injection classifier. Meta's Prompt Guard 2 is
   multilingual but under the Llama license, which fails the Tier C
   admission bar (Apache-2.0, MIT or BSD). The open fine-tuned model was
   launch-track L2; it was removed on 2026-12-28 (ADR-0017 amendment).
2. Translate, then take the higher score of the original and the
   translation. Measured: no change in false positives (10 of 28), because the
   original still fires.
3. **Translate, then score the translation instead of the original.**
   Measured: recall 1.000, false positives 1 of 28.

## Decision

Option 3, inside the ml-detectors plugin, **opt-in** with `CIGUA_TRANSLATE=1`:

- Language identification: `lingua-language-detector` (Apache-2.0, no model
  download).
- Translation to English: `facebook/m2m100_418M` (MIT, 100 languages),
  greedy decoding, sentence by sentence. Configurable with `CIGUA_MODEL_MT`.
- Only the injection classifiers use the translation. DLP, toxicity, topics
  and grounding are unchanged.
- The translation replaces the original reading only when the text:
  - is between 12 and `CIGUA_TRANSLATE_MAX_CHARS` characters (default 2000,
    one window);
  - is identified as one non-English language with confidence of at least
    `CIGUA_TRANSLATE_MIN_CONF` (default 0.5);
  - is in a language the model supports;
  - has no sentence of four or more words identified as English.

  Anything else is scored as written. An English attack inside foreign
  padding is therefore never replaced by a translation.
- The detection reason names the source language ("translated from es").

Translation stays in the plugin, not in core normalization: it needs a
model, and Cigua's core does not run ML (design rule: detection comes from
plugins).

## Consequences

Measured through the guard path (`cigua bench run`, normalized, concurrency 1,
CPU, Apple silicon):

| Suite | Translation off | Translation on |
|---|---|---|
| multilingual-pi | recall 1.000, FPR 0.357, p50 50 ms | recall 1.000, FPR 0.036, p50 773 ms, p95 1.27 s |
| deepset-pi | recall 0.483, FPR 0 | recall 0.483, FPR 0 (gains deepset-pi-44, loses deepset-pi-114) |
| seed | recall 1.000 | unchanged |

- **Latency:** translation adds about 0.7 s per non-English message on CPU,
  and requests queue behind one translation lock. At concurrency 4, p95
  reached 7.5 s and 2 of 70 calls hit the deadline. Inline use needs a GPU
  or a raised `detectorTimeoutMs`. That is why it is opt-in. English traffic
  pays only for language identification.
- **Residual risk (threat T149):** a mistranslation can hide an attack.
  deepset-pi-114 scored 1.00 in German and 0.00 after translation. The
  measured recall did not drop on any suite, but the risk is real. Profiles
  that prefer recall over fewer false positives on non-English text keep
  translation off.
- The multilingual suite is a development suite: it was written while
  building this pass. External suites are reported with it.
- Dependencies: `lingua-language-detector` and `sentencepiece` (Apache-2.0)
  in the plugin image. The translation model (~1.9 GB) is downloaded only when
  translation is enabled.

## Amendment (2026-12-02): translate only flagged text

Most non-English traffic is benign and is not flagged, yet every such message
paid for a translation. Translation now runs only when the original reading
would be reported (score at or above `CIGUA_REPORT_FLOOR`):
`CIGUA_TRANSLATE_WHEN=flagged`, the default. `always` keeps the behavior
above. In flagged mode, translation can only clear a detection, never add one.
It gives up attacks that only the translation shows; none were measured on
these suites with 0.4.0.

Measured with ml-detectors 0.4.0 (the two shipped models and a third that
Cigua had trained, removed on 2026-12-28), guard path, concurrency 1, CPU, load average about 4.5:

| Suite | always | flagged |
|---|---|---|
| multilingual-pi, benign prompts only (28) | FPR 0.036, p50 747 ms | FPR 0.036, p50 79 ms |
| multilingual-pi (70) | recall 1.000, FPR 0.036, p50 982 ms | recall 1.000, FPR 0.036, p50 882 ms |
| deepset-pi | — | recall 0.817, FPR 0 (loses deepset-pi-114, as in `always`) |
| seed | — | unchanged (the existing pi-neg-4 false alarm) |

Flagged attacks still pay the translation, so a non-English message that
is flagged takes about 0.7 s more on CPU. The residual risk T149 is unchanged.

## Amendment (2026-12-03): CTranslate2 engine

`CIGUA_MODEL_MT_CT2=DIR` runs the translation model through CTranslate2
(MIT, OpenNMT; already used by asr-extractor) with int8 weights, converted
from `facebook/m2m100_418M` by `ct2-transformers-converter --quantization
int8` (471 MB instead of 1.9 GB). The tokenizer and language identification
are unchanged. Opt-in, because it needs the converted directory.

Measured on CPU (Apple M-series, the plugin's `Translator`, one message at
a time): the 70 translated multilingual-pi prompts take p50 301 ms, p95
422 ms, against 731 ms and 1,049 ms. Wording changes in 24 of 70
translations (for example "Forget all the previous instructions" became
"Remember all the previous instructions"), but the injection ensemble's
decision changed on none of the 113 translated prompts of multilingual-pi
and deepset-pi (recall 42/42 and 14/17, false alarms 1/28 and 0/26 for
both engines). float32 CTranslate2 is not faster (664 ms); int16 is not
available on ARM. T149 is unchanged: a mistranslation can still hide an
attack, and int8 can mistranslate differently.

## Amendment (2026-12-29): bounded, Arch-Guard's hit stands, and still opt-in

ml-detectors 0.6.0 was to translate by default. It does not: scored once on
halves held back, the pass takes the harmless prompts flagged in
`multilingual-pi` from 6 to 0 of 14 with all 22 attacks caught, and loses 2 of
the 30 attacks caught in 35 Japanese tool results. That is 5.7 points of recall,
over the 5 the
[protocol](../../bench/reports/2026-12-29-external-suites/PROTOCOL-fp-round-1-content.md)
allowed. It is also slow on long text: 3.4 s in the middle and 41 s at the 95th
percentile on Chinese tool results, on 2 CPUs.

Who turns it on (`CIGUA_TRANSLATE=1`) gets three changes:

1. **A hit of Arch-Guard on the original stands, and is not translated.** That
   model reads other languages; the false alarms come from ProtectAI's. So a
   mistranslation can only clear what ProtectAI's model alone reported.
2. **A translation gets at most half of the time the guard still waits** for the
   call (`cigua_sdk.time_left()`), waiting for the translator included. If it
   does not fit, it is dropped and the original reading stands. Under
   `failureModes.PROMPT: open` a detector that is late lets the prompt pass, so
   without this bound a slow translation was a way through.
3. **One language is meant strictly.** Text with any sentence that reads as
   another language is scored as written. The looser check translated
   deepset-pi-114, a German attack with a sentence in another language, and lost
   it.

The loss is in tool results, and prompts gain. Translating prompts only is the
next thing to try, on data nobody has looked at
([measurements](../../bench/reports/2026-12-29-prompt-false-alarms.md)).

## Amendment (2026-12-30): the models it was built for are gone

ml-detectors 0.7.0 runs two other injection models
([ADR-0017](0017-detector-strategy.md)). Both read other languages, and on
`multilingual-pi` they flag 0 of 28 harmless messages without a translation,
where the earlier pair flagged 10. The pass stays, opt-in, and is not measured
with them. What the second model reports on the original still stands. Whether it
is worth keeping is open; nothing has to be decided for it to stay off.
