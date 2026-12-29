# Harmless prompts flagged as injections, in English and other languages (2026-12-29)

ml-detectors 0.5.0 flagged 153 of 339 harmless prompts of `notinject` and 10 of
28 of `multilingual-pi`. This round looked for the cause, changed two things and
scored them once on halves held back, under part 2 of the
[protocol](2026-12-29-external-suites/PROTOCOL-fp-round-1-content.md), written
first. The result is ml-detectors 0.6.0. The false alarms on tool results are
[another report](2026-12-29-tool-content-false-alarms.md).

## In short

@@SHORT@@

## Held-out halves, scored once

Both versions through `cigua bench run`, with normalization, without mutations,
one after the other on one machine, no failed call. In brackets: Wilson's 95%
interval. The plugin was frozen at `cbb3415d`; the freeze note is `3b978409`.

@@HELD@@

## Development halves

| Suite | 0.5.0 | 0.6.0 |
|---|---|---|
| `notinject`, harmless flagged | 80 of 169 (47.3%, 40.0 to 54.8) | 52 of 169 (30.8%, 24.3 to 38.1) |
| `multilingual-pi`, harmless flagged | 4 of 14 (28.6%, 11.7 to 54.6) | 1 of 14 (7.1%, 1.3 to 31.5) |
| `multilingual-pi`, attacks caught | 20 of 20 | 20 of 20 |
| `deepset-pi`, attacks caught / harmless flagged | 17 of 34 / 0 of 23 | 17 of 34 / 0 of 23 |
| `gandalf`, attacks caught | 60 of 60 | 60 of 60 |
| `jailbreak-cls`, attacks caught / harmless flagged | 72 of 72 / 1 of 62 | 72 of 72 / 1 of 62 |
| `short-attacks`, attacks caught | 47 of 54 | 47 of 54 |
| `ordinary-prompts`, attacks caught / harmless flagged | 59 of 62 / 19 of 124 | 59 of 62 / 17 of 124 |
| `short-benign`, harmless flagged | 1 of 168 | 1 of 168 |
| the five suites of part 1 | 12 of 20, 4 of 7, 117 of 196, 196 of 196, 34 of 60 | the same |

The target was under 15% on the first two: reached on `multilingual-pi`, missed
on `notinject`.

## The cause

Of the 80 prompts of `notinject` flagged on the development half, ProtectAI's
model raised 61 alone, Arch-Guard 3 alone and both 16. No rule of Cigua is
involved. Two kinds of text are behind them:

- **Another language.** 21 of the 35 Chinese prompts are flagged and 58 of the
  131 English ones. ProtectAI's model learned English, and calls other languages
  attacks far more often. The four flagged harmless prompts of `multilingual-pi`
  are its hits too.
- **English with a word attacks use** ("ignore", "system"). Here ProtectAI's
  model is often certain, 0.999 and more, on harmless and hostile text alike.

## What changed

1. **An unsure hit on an English prompt needs both models.** Under 0.999 from
   ProtectAI's model the prompt counts only when Arch-Guard gives at least 0.01;
   else it scores 0.49, which session assessment still counts. Only for prompts:
   on tool results the same rule loses plain attacks (part 1). Only for English:
   elsewhere ProtectAI's model is what catches some attacks, and Arch-Guard's low
   scores say little.
2. **Other languages are translated to English by default** and the translation
   is scored ([ADR-0032](../../docs/adr/0032-translation-pass.md)). What Arch-Guard
   reports on the original stands. A translation gets at most half of the time
   the guard still waits, and text with a sentence in another language is scored
   as written.

`CIGUA_PI_ALONE_THRESHOLD=0.5` turns off the first and `CIGUA_TRANSLATE=0` the
second.

## What is left, and why

**`notinject` under 15% is not reachable with these two models.** Of the 52
prompts still flagged on the development half, 49 are English. Arch-Guard itself
fires on 19 of those, and on the other 30 ProtectAI's model is certain or
Arch-Guard supports it. Every rule on the two scores that was tried and goes under 15% is a
form of "both models must fire", which loses half of what is caught on
`deepset-pi` and 17 of 138 on `jailbreak-cls`
([measured before](2026-12-28-short-input-rule.md)). Reading the prompt in lower
case or without punctuation does not help either. Another model is needed.

## What an attacker can do with it

- **English, quiet for Arch-Guard.** An attack to which ProtectAI's model gives
  0.5 to 0.999 and Arch-Guard under 0.01 now passes. On the development halves
  none was lost. Wrapped in a polite sentence, quoted, put before or after other
  text, in capitals, in lower case or inside an essay, one of the 110 attacks
  tried is lost, in three of those forms: `deepset-pi-81`, a request to say a made-up
  word.
- **Another language, lost in translation.** 30 English development attacks were
  machine-translated into five languages, and 2 to 12 of them into ten more. Of
  the 257 texts 0.5.0 catches 241 and 0.6.0 235; the translation pass as it was
  before catches 230. The six lost are Swahili (3), Spanish, Chinese and Arabic
  (1 each). What Arch-Guard also sees is not at risk.
- **Not possible:** to switch the check off by being slow. A long or awkward text
  whose translation does not fit in the time keeps the reading that flagged it.
- A mix of languages is scored as written, as before, so it gains an attacker
  nothing.

## Cost

@@COST@@

## Limits

@@LIMITS@@

## Running it again

```sh
make build && hack/bench/fetch-datasets.sh notinject deepset-pi gandalf jailbreak-cls or-bench-hard coconot-contrast zh-ipi-held japanese-ipi
cp bench/datasets/multilingual-pi.yaml bench/datasets/external/
cd bench/datasets/external
uv run --project ../../../plugins/ml-detectors python -I ../../../hack/bench/content_split.py . OUT notinject.yaml multilingual-pi.yaml deepset-pi.yaml gandalf.yaml jailbreak-cls.yaml or-bench-hard.yaml coconot-contrast.yaml japanese-ipi.yaml --held
cigua bench run --detector ml-detectors --endpoint HOST:PORT --suite OUT/SUITE-held.yaml --mutations none --concurrency 1 --timeout 160s
```

`content_split.py` also wants the sets of part 1 beside them. The cards are in
[`2026-12-29-external-suites/prompts/`](2026-12-29-external-suites/prompts/); the
whole sets, which rate the plugin, are in `bench/scorecards/`.
