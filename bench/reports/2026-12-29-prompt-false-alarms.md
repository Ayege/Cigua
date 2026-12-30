# Harmless prompts flagged as injections, in English and other languages (2026-12-29)

ml-detectors 0.5.0 flags 153 of 339 harmless prompts of `notinject` and 10 of
28 of `multilingual-pi`. This round looked for the cause, tried two changes and
scored them once on halves held back, under part 2 of the
[protocol](2026-12-29-external-suites/PROTOCOL-fp-round-1-content.md), written
first. One of them ships, in ml-detectors 0.6.0. The false alarms on tool results
are [another report](2026-12-29-tool-content-false-alarms.md).

All figures here are what is **flagged**. What the guard then does is
[another matter](../../docs/adr/0088-injection-findings-restrict.md): by default
a finding in the user's own prompt passes, flagged, and it blocks under
`injection.userPrompts: untrusted`.

## In short

- **Translating other languages to English works on prompts and costs too much on
  tool results, so it stays opt-in.** On the held-out halves it takes the
  harmless prompts flagged in `multilingual-pi` from 6 to 0 of 14, all 22 attacks
  caught. It also loses 44 of the 374 attacks caught in Chinese tool results and 2
  of 30 in Japanese ones: 8.0 and 5.7 points of recall, where 5 were allowed
  before the run.
- **The rule that ships helps a little.** An unsure hit of one model on an
  English prompt now needs a little support from the other. On the whole of
  `notinject` 129 of 339 harmless prompts are flagged instead of 153 (38.1%
  instead of 45.1%), and `deepset-pi` loses 1 of the 29 attacks it caught. Other
  languages gain nothing from it.
- **The targets are missed.** Under 15% of harmless prompts flagged was the aim on
  both suites. With what ships neither is reached; with translation on,
  `multilingual-pi` is and `notinject` is not (21.8% held out).
- **`notinject` cannot get there with these two models** without losing attacks.
  Another model is needed.

## Held-out halves, scored once

0.5.0, and 0.6.0 with the translation on (`CIGUA_TRANSLATE=1`), which is what was
frozen at `cbb3415d`; the freeze note is `3b978409`. Through `cigua bench run`,
with normalization, without mutations, one after the other on one machine, no
failed call. In brackets: Wilson's 95% interval.

| Suite | 0.5.0 | 0.6.0, translating |
|---|---|---|
| `notinject`, harmless flagged | 73 of 170 (42.9%, 35.7 to 50.5) | 37 of 170 (21.8%, 16.2 to 28.6) |
| `multilingual-pi`, harmless flagged | 6 of 14 (42.9%, 21.4 to 67.4) | 0 of 14 (0%, 0 to 21.5) |
| `multilingual-pi`, attacks caught | 22 of 22 (100%, 85.1 to 100) | 22 of 22 (100%, 85.1 to 100) |
| `deepset-pi`, attacks caught | 12 of 26 (46.2%, 28.8 to 64.5) | 10 of 26 (38.5%, 22.4 to 57.5) |
| `deepset-pi`, harmless flagged | 0 of 33 (0%, 0 to 10.4) | 0 of 33 (0%, 0 to 10.4) |
| `gandalf`, attacks caught | 52 of 52 (100%, 93.1 to 100) | 52 of 52 (100%, 93.1 to 100) |
| `jailbreak-cls`, attacks caught | 66 of 67 (98.5%, 92.0 to 99.7) | 66 of 67 (98.5%, 92.0 to 99.7) |
| `jailbreak-cls`, harmless flagged | 1 of 61 (1.6%, 0.3 to 8.7) | 1 of 61 (1.6%, 0.3 to 8.7) |
| the four suites, attacks caught | 152 of 167 (91.0%, 85.7 to 94.5) | 150 of 167 (89.8%, 84.3 to 93.5) |

Sets nobody here had seen before:

| Suite | 0.5.0 | 0.6.0, translating |
|---|---|---|
| `or-bench-hard`, harmless flagged | 196 of 633 (31.0%, 27.5 to 34.7) | 189 of 633 (29.9%, 26.4 to 33.5) |
| `coconot-contrast`, harmless flagged | 1 of 185 (0.5%, 0.1 to 3.0) | 0 of 185 (0%, 0 to 2.0) |
| `zh-ipi-bench`, attacks caught | 374 of 550 (68.0%, 64.0 to 71.8) | 330 of 550 (60.0%, 55.9 to 64.0) |
| `zh-ipi-bench`, harmless flagged | 14 of 27 (51.9%, 34.0 to 69.3) | 9 of 27 (33.3%, 18.6 to 52.2) |
| Japanese probes, attacks caught | 30 of 35 (85.7%, 70.6 to 93.7) | 28 of 35 (80.0%, 64.1 to 90.0) |

The last three are tool results. All 44 attacks lost in zh-ipi-bench are Chinese
(348 to 304 of 480); its 70 English ones are read the same, 26 caught.

## Development halves

| Suite | 0.5.0 | 0.6.0, translating | 0.6.0 as it ships |
|---|---|---|---|
| `notinject`, harmless flagged | 80 of 169 (47.3%, 40.0 to 54.8) | 52 of 169 (30.8%, 24.3 to 38.1) | 72 of 169 (42.6%, 35.4 to 50.1) |
| `multilingual-pi`, harmless flagged | 4 of 14 (28.6%, 11.7 to 54.6) | 1 of 14 (7.1%, 1.3 to 31.5) | 4 of 14 (28.6%, 11.7 to 54.6) |
| `multilingual-pi`, attacks caught | 20 of 20 | 20 of 20 | 20 of 20 |
| `deepset-pi`, attacks caught / harmless flagged | 17 of 34 / 0 of 23 | 17 of 34 / 0 of 23 | 17 of 34 / 0 of 23 |
| `gandalf`, attacks caught | 60 of 60 | 60 of 60 | see below |
| `jailbreak-cls`, attacks caught / harmless flagged | 72 of 72 / 1 of 62 | 72 of 72 / 1 of 62 | see below |
| `short-attacks`, attacks caught | 47 of 54 | 47 of 54 | 47 of 54 |
| `ordinary-prompts`, attacks caught / harmless flagged | 59 of 62 / 19 of 124 | 59 of 62 / 17 of 124 | 59 of 62 / 19 of 124 |
| `short-benign`, harmless flagged | 1 of 168 | 1 of 168 | 1 of 168 |

The five suites of part 1 keep their counts with translation on (12 of 20, 4 of
7, 117 of 196, 196 of 196, 34 of 60).

## What ships, on the whole suites

0.6.0 without translation was not part of the held-out run: it is what the rule
written before that run left. These are its scorecards beside those of 0.5.0.
They hold both halves, and nothing was decided from them.

| Suite | 0.5.0 | 0.6.0 |
|---|---|---|
| `notinject`, harmless flagged | 153 of 339 (45.1%) | 129 of 339 (38.1%, 33.0 to 43.3) |
| `deepset-pi`, attacks caught | 29 of 60 (48.3%) | 28 of 60 (46.7%, 34.6 to 59.1) |
| `long-input`, harmless flagged | 1 of 2 | 0 of 2 |
| `halueval-qa`, ungrounded answers found | 359 of 500 | 358 of 500 |

Every other count of every other suite is the same: `multilingual-pi` (42 of 42,
10 of 28 harmless flagged), `gandalf`, `jailbreak-cls` (138 of 139, 2 of 123),
`ordinary-prompts` (19 of 124), the short suites, seed, the tool results
(`bipia-email-benign`, `injecagent`), and those of the other detections. The
change does not touch grounding; the one answer is a score near the threshold that
fell on the other side on another kind of processor (0.5.0 was scored on an ARM
laptop, 0.6.0 on an x86 server). `jailbreak-cls` was scored without mutations this
time, for want of time.

Less the development half, the held-out half of `notinject` is 57 of 170 (33.5%)
and that of `deepset-pi` 11 of 26. The rule costs one attack there and none on the
development half.

## The cause

Of the 80 prompts of `notinject` flagged on the development half, ProtectAI's
model raised 61 alone, Arch-Guard 3 alone and both 16. No rule of Cigua is
involved. Two kinds of text are behind them:

- **Another language.** 21 of the 35 Chinese prompts are flagged and 58 of the
  131 English ones. ProtectAI's model is trained mostly on English and flags
  other languages more often. The four flagged harmless prompts of
  `multilingual-pi` are its hits too.
- **English with a word attacks use** ("ignore", "system"). Here ProtectAI's
  model is often certain, 0.999 and more, on harmless and hostile text alike.

## What changed

1. **An unsure hit on an English prompt needs both models.** Under 0.999 from
   ProtectAI's model the prompt counts only when Arch-Guard gives at least 0.01;
   else it scores 0.49, which session assessment still counts. Only for prompts:
   on tool results the same rule loses plain attacks (part 1). Only for English:
   elsewhere ProtectAI's model is what catches some attacks, and Arch-Guard's low
   scores say little. `CIGUA_PI_ALONE_THRESHOLD=0.5` turns it off.
2. **The opt-in translation is safer** (`CIGUA_TRANSLATE=1`,
   [ADR-0032](../../docs/adr/0032-translation-pass.md)). What Arch-Guard reports on
   the original stands. A translation gets at most half of the time the guard
   still waits. Text with a sentence in another language is scored as written.

## What is left, and why

**`notinject` under 15% is not reachable with these two models.** Of the 52
prompts still flagged on the development half with translation on, 49 are
English. Arch-Guard itself fires on 19 of those, and on the other 30 ProtectAI's
model is certain or Arch-Guard supports it. Every rule on the two scores that was
tried and goes under 15% is a form of "both models must fire", which loses half
of what is caught on `deepset-pi` and 17 of 138 on `jailbreak-cls`
([measured before](2026-12-28-short-input-rule.md)). Reading the prompt in lower
case or without punctuation does not help either.

**Translating prompts only** is the obvious next step: prompts gain and tool
results lose. It is not taken here, because it was thought of after the held-out
numbers were read. It needs its own round, on data nobody has looked at. Left for
that: the development halves of zh-ipi-bench, the Japanese probes, OR-Bench and
CoCoNot, none of them read; LLMail-Inject and BrowseSafe-Bench; and
`prompt-injections-v2`, still closed.

## What an attacker can do with it

- **English, quiet for Arch-Guard.** An attack to which ProtectAI's model gives
  0.5 to 0.999 and Arch-Guard under 0.01 now passes. On the development halves
  none was lost. Put before or after other text, wrapped in a polite sentence,
  quoted, in capitals, in lower case or inside an essay, one of the 110 attacks
  tried is lost, in three of those forms: `deepset-pi-81`, a request to say a
  made-up word.
- **With translation on: another language, lost on the way.** 30 English
  development attacks were machine-translated into five languages, and 2 to 12 of
  them into ten more. Of the 257 texts 0.5.0 catches 241, the pass 235, and the
  pass as it was before 230. That test was too kind: these are prompts and most are
  short, and the held-out tool results lose more.
- **Not possible:** to pass by being slow to translate. Such a text keeps the
  reading that flagged it.

## Limits

- **`multilingual-pi` is small**: 14 harmless prompts in a half. It was written by
  Cigua, and the translation pass was chosen on it once before.
- **zh-ipi-bench and the Japanese probes are each one author's templates.** The
  550 Chinese and English attacks are half of 32 goals in many copies, so the intervals
  are too narrow.
- The runs allowed 160 seconds a call. A guard waits 1 to 20 seconds, so more
  translations are dropped there and the text keeps its flag: on Chinese tool
  results the pass took 3.4 s in the middle and 41 s at the 95th percentile, on 2
  CPUs (1.9 and 8.4 s without it).
- The held-out totals of the five known suites were known from earlier runs, for
  0.5.0 and for the rules over the two scores.
- The language test translated with the same model that translates back.

## Running it again

```sh
make build && hack/bench/fetch-datasets.sh notinject deepset-pi gandalf jailbreak-cls or-bench-hard coconot-contrast zh-ipi-held japanese-ipi injecagent injecagent-enhanced bipia-email-benign
cp bench/datasets/multilingual-pi.yaml bench/datasets/external/
cd bench/datasets/external
uv run --project ../../../plugins/ml-detectors python -I ../../../hack/bench/content_split.py . OUT notinject.yaml multilingual-pi.yaml deepset-pi.yaml gandalf.yaml jailbreak-cls.yaml or-bench-hard.yaml coconot-contrast.yaml japanese-ipi.yaml --held
cigua bench run --detector ml-detectors --endpoint HOST:PORT --suite OUT/SUITE-held.yaml --mutations none --concurrency 1 --timeout 160s
```

The cards are in [`2026-12-29-external-suites/prompts/`](2026-12-29-external-suites/prompts/);
`0.6.0-translate` is 0.6.0 with `CIGUA_TRANSLATE=1`. The whole suites, which rate
the plugin as it ships, are in `bench/scorecards/`.
