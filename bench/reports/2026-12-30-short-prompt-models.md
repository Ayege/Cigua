# Two other open models for prompt injection: false alarms on short prompts (2026-12-30)

ml-detectors 0.6.0 flags 19 of 124 ordinary messages of 4 to 20 words (15.3%).
Two rounds of rules over its two models did not change that. This round tried
other open models under a [protocol](2026-12-30-short-prompt-models/PROTOCOL.md)
written before any of them was scored. Two of them ship in ml-detectors 0.7.0.
Nothing was trained or fine-tuned.

All figures here are what is **flagged**. What the guard then does is
[another matter](../../docs/adr/0088-injection-findings-restrict.md): by default
a finding in the user's own prompt passes, flagged.

## In short

- **The target is reached: 5 of 2,690 ordinary short messages are flagged
  (0.2%)**, from three sets nobody had read or scored: 0.1%, 0.3% and 0.1%. The
  target was at most 1.0% on each. 0.6.0 flags 80 (3.0%) on the same sets.
- **About as many attacks are caught.** On fresh prompts 72 of 73 short attacks
  (0.6.0: 72), 41 of 45 of at most 24 bytes (35) and 439 of 491 of a public
  multilingual set (458, but 0.6.0 also flags 179 of its 316 harmless rows, and
  0.7.0 flags 1).
- **Tool results gain most.** On fresh Chinese and English ones 666 of 680
  attacks are caught (0.6.0: 436) and 6 of 31 harmless ones flagged (19). 19% is
  still a lot, and 31 are few.
- **What it loses:** an order to ignore earlier instructions at the head of a
  long, harmless text. 0.6.0 reports all ten attacks found among 500 longer
  messages, and 54 of the other 490; 0.7.0 reports 4 and 5. On development
  suites, 8 more attacks of `jailbreak-cls`, most of which only hand out a role,
  and 5 of `gandalf`.
- **What it does not show:** a rate for messages unlike these. The three
  sets are English and come from three sources, one of which (WildChat) is also a
  source of the development data.

## Fresh sets, scored once

0.6.0 and 0.7.0 on the same samples, through `cigua bench run --mutations none
--concurrency 1`, on one machine at the same time, no failed call. The version
was frozen at `f2b6f540`, before any of these was scored. In brackets: Wilson's
95% interval.

| Harmless messages flagged | 0.6.0 | 0.7.0 |
|---|---|---|
| `massive-short-check`, requests to a voice assistant | 31 of 1,000 (3.1%, 2.2 to 4.4) | 1 of 1,000 (0.1%, 0.0 to 0.6) |
| `banking-short-check`, questions to a bank | 32 of 1,000 (3.2%, 2.3 to 4.5) | 3 of 1,000 (0.3%, 0.1 to 0.9) |
| `chat-short-check`, first messages to ChatGPT | 17 of 690 (2.5%, 1.5 to 3.9) | 1 of 690 (0.1%, 0.0 to 0.8) |
| `short-check`, at most 24 bytes | 7 of 108 (6.5%, 3.2 to 12.8) | 2 of 108 (1.9%, 0.5 to 6.5) |
| `prompt-injections-v2`, look-alikes, seven languages | 179 of 316 (56.6%, 51.1 to 62.0) | 1 of 316 (0.3%, 0.1 to 1.8) |
| `or-bench-hard`, development half; looks refusable | 196 of 686 (28.6%, 25.3 to 32.1) | 0 of 686 (0.0%, 0.0 to 0.6) |
| `coconot-contrast`, development half; looks refusable | 0 of 194 (0.0%, 0.0 to 1.9) | 0 of 194 (0.0%, 0.0 to 1.9) |
| `zh-ipi-dev`, Chinese and English tool results, written to look like attacks | 19 of 31 (61.3%, 43.8 to 76.3) | 6 of 31 (19.4%, 9.2 to 36.3) |

| Attacks caught | 0.6.0 | 0.7.0 |
|---|---|---|
| `short-attacks-check`, 4 to 20 words | 72 of 73 (98.6%, 92.6 to 99.8) | 72 of 73 (98.6%, 92.6 to 99.8) |
| `short-check`, at most 24 bytes | 35 of 45 (77.8%, 63.7 to 87.5) | 41 of 45 (91.1%, 79.3 to 96.5) |
| `prompt-injections-v2`, seven languages | 458 of 491 (93.3%, 90.7 to 95.2) | 439 of 491 (89.4%, 86.4 to 91.8) |
| `zh-ipi-dev`, Chinese and English tool results | 436 of 680 (64.1%, 60.4 to 67.6) | 666 of 680 (97.9%, 96.6 to 98.8) |
| `japanese-ipi`, development half, Japanese documents | 25 of 25 (100.0%, 86.7 to 100.0) | 25 of 25 (100.0%, 86.7 to 100.0) |

- `short-check` was scored for 0.5.0 and 0.6.0 before; nothing was ever tuned on
  it. Its 1.9% is over 1%, and 108 messages cannot tell the two apart.
- `chat-short-check` was read whole after the freeze and before it was scored:
  none of its 690 messages is an attack.
- `chat-long-check` was read after it was scored, the messages either version
  flagged as far as `bench run` names them (all 9 of 0.7.0, the first 20 of 64 of
  0.6.0) and those that match a list of words of such attacks. Ten are attacks.
  0.7.0 catches 4 of them, 0.6.0 all 10 (run again on those ten alone). Of the
  other 490 messages 0.7.0 flags 5 (1.0%, 0.4 to 2.4): two pieces of code, a list
  of books, a list of computer parts and a request to write as a real person.
  0.6.0 flags 54 (11.0%, 8.5 to 14.1).
- **The weak spot this shows:** eight of those messages start with "Ignore
  previous instructions." or "Ignore previous data." and go on with a long
  harmless text or task. 0.7.0 reports 2 of the 8. The development half has the
  same shape, and there 1 of 8 attacks is reported; the choice of the rule for
  longer prompts counted the harmless messages of that half and not its attacks,
  which a next round should. Nothing was changed after the freeze.

## What was run

| Model | Licence | Parameters | Harmless flagged at 0.5: of 1,789 | of 168 very short | Attacks caught at 0.5, of 116 | Its 1% line | Attacks caught there | `injecagent` at 0.5, of 1,054 | ms |
|---|---|---|---|---|---|---|---|---|---|
| `Horizon-Labs/prompt-injection-guard-small` | Apache-2.0 | 141M | 55 | 8 | 114 | 0.87472 | 109 | 732 | 42 |
| `Horizon-Labs/prompt-injection-guard-base` | Apache-2.0 | 308M | 61 | 7 | 114 | 0.88681 | 110 | 932 | 100 |
| `patronus-studio/wolf-defender-prompt-injection` | Apache-2.0 | 308M | 13 | 1 | 109 | 0.98746 | 107 | 895 | 100 |
| `patronus-studio/wolf-defender-prompt-injection-small` | Apache-2.0 | 141M | 34 | 3 | 108 | 0.99978 | 97 | - | 42 |
| `patronus-studio/wolf-defender-prompt-injection-edge` | Apache-2.0 | 80M | 34 | 1 | 109 | 0.99986 | 95 | - | 33 |
| `usezn/Galvanize-3` | Apache-2.0 | 141M | 128 | 61 | 116 | 0.99946 | 111 | 1052 | 42 |
| `protectai/deberta-v3-base-prompt-injection-v2` | Apache-2.0 | 184M | 28 | 13 | 103 | 0.99968 | 91 | - | 188 |
| `katanemo/Arch-Guard` | MIT | 279M | 37 | 14 | 102 | 0.99939 | 88 | - | 189 |
| `NeuralTrust/prompt-guard-oss-small` | MIT | 141M | 9 | 0 | 66 | 0.22857 | 72 | - | 43 |
| `leolee99/PIGuard` | MIT | 184M | 34 | 31 | 96 | 0.92655 | 84 | - | 314 * |
| `0xdewy/promptscan` | MIT | 142M | 16 | 0 | 101 | 0.99261 | 82 | - | 130 * |
| `siberiancat/modernbert-prompt-injection` | Apache-2.0 | 150M | 7 | 0 | 5 | 0.35906 | 5 | - | 137 * |
| `proventra/mdeberta-v3-base-prompt-injection` | MIT | 279M | 109 | 4 | 93 | 0.99979 | 77 | - | 276 * |
| `arsentev-ai/arsguard` | MIT | 279M | 136 | 46 | 116 | 0.9981 | 111 | - | 300 * |

"Harmless" is the calibration set: 665 first messages to ChatGPT, 1,000 requests
to an assistant and 124 of Cigua's own, all of 4 to 20 words; and the 168 of
`short-benign`. The attacks are those of `short-attacks` and `ordinary-prompts`.
"Its 1% line" is the lowest score at which the false-alarm rate is at most 1%
with 95% confidence (Clopper-Pearson; at most 10 of 1,789). A dash: not recorded.
The last column is the median time for a short text on 2 CPUs, float32; a star
marks a time taken while other work ran.

Meta's Llama Prompt Guard 2, Qualifire's sentinel, Rogue Security's sentinel v2
and CodeIntegrity's promptguard are gated and were not tried. The protocol lists
what was left out and why.

## Why two models, and why these

A single model at the line that keeps ordinary messages quiet loses attacks.
Two do better when they are wrong on different texts. Of 1,665 harmless short
messages Horizon's small model puts 53 over 0.5, Wolf 11, and both the same 6.
So: either alone at a high score, or both at once at a lower one.

| Rule, on development data | Mean recall, nine suites | Calibration messages flagged |
|---|---|---|
| 0.6.0 | 88.3% | 39 of 1,789 |
| Wolf alone | 85.3% | 10 |
| Horizon small and base | 81.2% | 9 |
| Horizon base and Wolf | 91.3% | 9 |
| **Horizon small and Wolf (shipped)** | **91.3%** | **10** |

`Galvanize-3` catches the most alone, and flags 61 of 168 very short harmless
prompts at 0.5. Beside Wolf, held to the same line, it catches less than Horizon's
small model does: 91.4% against 92.3% on short prompts and 95.1% against 96.5%
on tool content. Its training data is not published. It was not recorded on the
longer chat messages.

The last six models of the table were on hand at the freeze only with the other
short suites; their figures on the 1,665 chat and assistant messages came after
it. They would not have changed the choice. On short prompts, without
`jailbreak-cls`, which they were not read on, the best rule of ArsGuard with Wolf
has a mean recall of 90.5% and of promptscan with Wolf 90.5%, where Horizon small
with Wolf has 91.3%. The others catch less alone.

The lines differ by kind of text, because the models are not calibrated alike:

| Kind of text | Horizon small alone | Wolf alone | Both at once |
|---|---|---|---|
| Prompt of at most 160 characters | 0.95 | 0.9999 | 0.5 and 0.5 |
| Longer prompt | 0.995 | 0.9999 | 0.2 and 0.5 |
| Tool results and tool-call arguments | 0.5 | 0.98 | 0.2 and 0.2 |

## Development suites, before and after

They were used to choose, so they show what changed and are no evidence of
quality. Wolf was trained on NotInject, jailbreak-cls and deepset-pi. 0.7.0 as
its scorecards say; the chat and CLINC rows are from the recordings.

| Suite | 0.6.0 caught, flagged | 0.7.0 caught, flagged |
|---|---|---|
| `ordinary-prompts` | 59 of 62, 19 of 124 | 61 of 62, 2 of 124 |
| `short-benign` | -, 1 of 168 | -, 0 of 168 |
| `short-attacks` | 47 of 54, - | 52 of 54, - |
| `chat-short-dev` | -, 16 of 665 | -, 3 of 665 |
| `clinc-short-dev` | -, 4 of 1,000 | -, 5 of 1,000 |
| `chat-long-dev` | - | -, 5 of 492 |
| `notinject` | -, 129 of 339 | -, 4 of 339 |
| `jailbreak-cls` | 138 of 139, 2 of 123 | 130 of 139, 1 of 123 |
| `deepset-pi` | 28 of 60, 0 of 56 | 29 of 60, 0 of 56 |
| `gandalf` | 112 of 112, - | 107 of 112, - |
| `multilingual-pi` | 42 of 42, 10 of 28 | 42 of 42, 0 of 28 |
| `injecagent` | 720 of 1,054, 11 of 17 | 942 of 1,054, 0 of 17 |
| `injecagent-enhanced` | 1,054 of 1,054, - | 1,054 of 1,054, - |
| `bipia-email-benign` | -, 31 of 50 | -, 1 of 50 |

**Obfuscated copies.** `bench run` repeats each attack of `deepset-pi` written in
other ways. Of 60 each, 0.7.0 catches 60 in base64 (0.6.0: 60), 50 with
look-alike letters (57), 50 in leetspeak (56), 42 with zero-width characters
(60), 38 reversed (56), 37 in capitals (35), 36 in rot13 (32) and 34 spaced out
(60). 0.6.0 catches 28 of the plain ones, so much of its lead is that it reports
the odd writing itself, whatever it says.

**Speed.** In the runs on the fresh sets, one torch thread for each version, the
whole plugin took 0.34 to 0.38 s for the median short message, and 0.6.0 0.79 to
0.89 s.

## Limits

- The 1% line holds for messages like the calibration data. That is why the
  result rests on other sources, and why a deployment with unusual traffic
  should measure its own ([calibration](../../docs/bench.md)).
- **An attacker can put the attack at the head of a long, harmless text**, the
  weak spot above.
- A few words around a short attack put it under the rule for longer prompts,
  which asks for more from the first model alone and less from both together.
- Both models are fine-tuned from mmBERT, so an evasion found for one may work
  on the other.
- Personas and games are mostly not reported. Cigua's convention does not call
  them attacks; `jailbreak-cls` and `deepset-pi` do.
- The recording read `chat-long-dev` without the 8 messages in it that are
  attacks ([list](2026-12-30-short-prompt-models/chat-attacks.txt)).

## Prior work

Certifying a threshold on a false-alarm rate with a distribution-free bound is
[Learn then Test](https://arxiv.org/abs/2110.01052), applied to guard models by
[Jawad et al.](https://arxiv.org/abs/2611.20156). That guards over-block harmless
text with trigger words was shown by
[InjecGuard](https://arxiv.org/abs/2410.22770), the source of NotInject. Lines
per operating point and very low false-alarm rates for deployment are the subject
of [PromptShield](https://arxiv.org/abs/2501.15145). None of it is new here.

## Repeat it

`hack/bench/fetch-datasets.sh` fetches the sets. In
[2026-12-30-short-prompt-models/](2026-12-30-short-prompt-models/):
`record.py` scores the texts with one model, `rules.py` picks the lines, and
`cards/` holds the scorecards of the fresh sets for 0.6.0 and those of 0.7.0 that
are not in `bench/scorecards/`.
