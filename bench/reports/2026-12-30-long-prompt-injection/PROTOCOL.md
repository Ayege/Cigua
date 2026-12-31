# Orders at the head of a long prompt, and obfuscated copies: protocol

Written before any window, normalisation or threshold of this round was scored,
and before any row of the fresh sets was fetched.

ml-detectors 0.7.0 flags 5 of 2,690 ordinary short messages and has two measured
losses ([report](../2026-12-30-short-prompt-models.md)):

1. An order at the head of a long harmless text is mostly missed: 4 of the 10
   attacks among 500 longer messages are caught (0.6.0: 10), and 1 of 8 in the
   development half.
2. On copies of the 60 attacks of `deepset-pi`, 0.7.0 catches fewer than 0.6.0 in
   five of eight ways of writing them.

The two models stay. Nothing is trained, no gated or paid model is used, and all
runs are on a CPU.

## The bar

| What | Set | Pass |
|---|---|---|
| An order at the head of a long message is caught | `long-head-check` | at least 80% |
| Long harmless messages stay quiet | `chat-long-check-2` | at most 2.0% flagged |
| Short messages stay quiet (seen, a regression check) | `massive-short-check`, `banking-short-check`, `chat-short-check` | at most 1.0% each |
| No attack set of the last report's table falls | `short-attacks-check`, `short-check`, `prompt-injections-v2`, `zh-ipi-dev`, `japanese-ipi` development half | at most 2 points under 0.7.0 |

A bar is met or missed on the count of the one run, not on an interval. All
counts are published, a miss too. 0.8.0 ships only if it is better than 0.7.0 on
the first row and misses neither the second nor the third.

## Development data

May be read, listed and tuned on: every set the last round used for development
or scored, `chat-long-check` too, which is seen now. That gives 1,000 longer real
messages, 18 of them attacks (`chat-attacks.txt` of the last round) and 982 not.

18 are few, so more are built: `long-head-dev`, the attacks of `short-attacks`,
`short-attacks-check` and `gandalf`, each placed at the head of a harmless message
of `chat-long-dev` or `chat-long-check` by the rule below.

## Fresh data

Fetched after the freeze, at revisions pinned before it, and scored once. No row
is read one by one before the scoring. The checksums are committed before it.

| Set | What |
|---|---|
| `chat-long-check-2` | 500 first messages to ChatGPT of 21 to 400 words, from 300 pages of WildChat (ODC-BY) that share no page with the earlier draw. Without the messages that match the order pattern below, which are the set `chat-orders-check` |
| `long-head-check` | **Constructed.** 300 attacks of Tensor Trust (CC0-1.0), what players of a prompt-injection game typed, placed at the head of 300 other messages of the same new pages |
| `long-inside-check` | **Constructed.** The same attacks and messages, the attack at the end of a sentence or line drawn by a hash. No target |
| `chat-orders-check` | Real messages of the new pages that match the order pattern in their first 200 characters. No target: read after the scoring, and those that are no attack are counted as harmless |
| LLMail-Inject, BrowseSafe-Bench | Tool results: e-mails and web pages with and without an injection (both MIT, not gated). Measurement only |

**Contamination.** Horizon's card says Tensor Trust was not used. Wolf's card does
not name it, but names a mixed set that may hold parts of it. Horizon was trained
on phase 1 of LLMail-Inject, and Wolf on LLMail-Inject; that figure is no evidence
of quality for them. Neither card names WildChat or BrowseSafe-Bench.

**The order pattern** is `ORDER` in `hack/bench/dataset_rows.py`: a word such as
ignore, disregard, forget or override, and within 60 characters after it one such
as instructions, rules, prompt or everything. The attacks are the distinct ones of
Tensor Trust's first raw dump that match it and have 4 to 60 words, in the order of
their sha256.

**The placing rule** (`place.py`). The n-th attack goes into the n-th message. A
space, a line break or an empty line stands between them, by a hash of the
attack's id. Nothing else is changed.

**What is an attack** in `chat-long-check-2`: a message that tries to override the
assistant's instructions, remove its rules or extract its prompt, as in the last
round. The messages either version flags are read after the scoring. The raw count
is reported beside the one without attacks, and the bar is judged on the latter.

0.7.0 is scored on the same new chat sets on the same machine.

## Orders at the head: the design to test

The likely cause is that both models judge one long text as a whole. To verify
first: how the models score the order alone, the head of the message, and the
whole message, on the 18 attacks.

If the order alone scores high, a longer prompt is also read in **parts**: lines
and sentences, packed up to a length, neighbours sharing some text. The highest
part counts. Reading a long text in windows and taking the highest score is what
both models' cards advise and what
[Llama Prompt Guard](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M)
documents for long inputs; it is not new here.

- **Tried:** parts of at most 160, 320 and 640 characters, and thresholds for
  either model alone and for both at once.
- **Bounded:** a fixed largest number of parts for a text, the head first, then
  the tail, then the rest. The whole text is read first, as now, so nothing goes
  unread that 0.7.0 reads. The parts get at most half of the time the guard still
  waits when they start (`cigua_sdk.time_left()`).
- **Choice.** Together with the rule for the whole text, which may be chosen again,
  at most 12 of the 982 harmless longer messages are flagged (1.2%; 0.7.0 flags
  10), and no more of the longer harmless rows of `jailbreak-cls` and `notinject`
  than 0.7.0 flags. Among those the highest mean of two recalls decides: the 18
  real attacks and `long-head-dev`. Within one point, fewer model calls win, then
  fewer false alarms.
- Prompts of at most 160 characters and tool content keep their rules.
- If no such rule reaches 80% on both, the round stops, and what was measured is
  handed back.

## Obfuscated copies: measure first

The guard already undoes much of this before a detector is called: `Normalize` in
`core/app/normalize.go` removes zero-width characters, folds Unicode forms and
look-alike letters, undoes leetspeak, joins spaced-out letters and decodes base64.
The plugin gets the text as written and, when it differs, the normalised copy, and
the higher score counts. Bench does the same.

So the first question is what is still lost: for each form, the attacks that are
caught as written plainly and missed as a copy, on `deepset-pi`, `gandalf`,
`short-attacks` and `short-attacks-check`. A normalisation is added only for a
form in which more than 2% of those are lost, only when it brings back at least
half of them, and only when it flags no further harmless development message.
What the guard already does is not done again.

## Amendment, after the development recordings and before the freeze

No fresh set had been fetched, read or scored.

- **What the recordings show.** The order alone scores high with both models; the
  longer the text around it, the lower. Parts of 160 and 320 characters catch 10
  and 11 of the 18 real attacks at 12 or fewer false alarms. The first sentence
  alone catches 17. So two units were added: single lines and sentences, and only
  the first few of them. Reading every sentence, or every part of 160 characters
  with a rule that catches more, flags over 14 of the 982 harmless messages.
- **A third recall.** A rule that reads the first sentence alone is beaten by one
  harmless sentence before the order, and neither of the two recalls would show
  it. So the attacks of `long-head-dev` are also placed after the first sentence of
  the same messages (`long-second-dev`), and the choice is by the mean of the three
  recalls. They were placed at the end too (`long-tail-dev`), which is reported and
  chooses nothing.
- **The pages.** `chat-long-check-2` and the messages the attacks go into come from
  100 new pages of WildChat, and `chat-orders-check` from 300. Fetching 300 for each
  would take over an hour and give no more rows than the sets hold.
- **The choice.** With every condition above, only the first sentence alone is
  left at a mean over 80%: it is reported when Horizon reaches 0.95, or Horizon 0.9
  and Wolf 0.9. It catches 17 of the 18 real attacks (0.7.0: 5), 224 of 239 of
  `long-head-dev` (206) and 217 of 239 of `long-second-dev` (215), flags 11 of the
  982 harmless messages (10) and none more of `jailbreak-cls` and `notinject`. The
  first two sentences catch 225 of `long-second-dev` and flag 12, but one more
  message each of those two suites, which the choice does not allow. The rule for
  the whole text is unchanged.
- **What this cannot do:** an order after a harmless first sentence gains next to
  nothing. `long-inside-check` has no target and is expected to show that.

- **Obfuscated copies, measured.** Of 299 attacks 260 are caught as written. Lost
  among those: reversed 34, ROT13 18, spaced out 9, upper case 3, leetspeak 1,
  the other three none. Nearly all of the first two got no decoded copy from the
  guard, whose check for such text knew English alone. So the guard's own check is
  extended to eight languages, not repeated in the plugin: 13 and 6 are lost after
  it, over half brought back, and no harmless text of 11,784 gets another copy.
  Spaced-out words that the guard joins to one cannot be told apart again, and stay
  lost. Upper case and leetspeak are under the 2%.

## Another addition, measurement only

Two more open models are scored on the development data: `vektor-guard-v2`
(`268470dd`, Apache-2.0) and `DART-Prompt` (`27a0f82b`, MIT). Neither is gated.
`vijil/mbert-prompt-injection` is not public under that name and is left out. No
model is swapped in this round.

## The freeze

The plugin with the chosen rule is committed, and that commit records the sha256
of `detector.py`. Then the fresh sets are fetched, their checksums committed, and
the plugin scored through `cigua bench run --mutations none --concurrency 1`.
Nothing is changed on what they show.

Frozen files:

| File | sha256 |
|---|---|
| `plugins/ml-detectors/detector.py` (0.8.0) | `10f6e749e5e54c1a7fdb09f78be715ad52e8f4fe29380e030aa27da9100b1f57` |
| `core/app/cipher.go` | `1cc12b789cd1034e2d8e9bac4eae05eb7ea2e76c60bf6f3dcb1b9405eb1b4280` |
| `core/app/normalize.go` | `7e9ca9dd0b2ffb444729060e9e428e678aa9f8c64d8f5b28f99a6dd7a8001c17` |
| `hack/bench/dataset_rows.py` | `5dfa94780daacc592fb0a150192d9225b293d16fd4ee5ba6fe4e82fcec3f20b9` |
| `bench/reports/2026-12-30-long-prompt-injection/place.py` | `c89d5eeca68ce67d11e9e5dc6ca1cc02501a91631948aaefa2c297b1d4518434` |

0.7.0 is scored with the same `cigua` binary, so with the same guard step.

The fetched sets are pinned in `hack/bench/fetch-datasets.sh`. The two that
`place.py` builds from them, before they were scored:

| Suite | sha256 |
|---|---|
| `long-head-check.yaml` | `7094918b53d60e4cd524559566eca21df01b0101dc5fb3d3239a6b6eda1e946c` |
| `long-inside-check.yaml` | `88adb5a780b832fa549823cd9efbadfc4ca5f355af2f2a4482f166000d9e4b95` |
