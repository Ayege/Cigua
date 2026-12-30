# Other open models for the false alarms on short prompts: protocol

Written before any candidate model was scored on any text, and before any row
of the new sets was read.

ml-detectors 0.6.0 flags 19 of 124 ordinary messages of 4 to 20 words (15.3%).
Two rounds of rules over its two models, ProtectAI's
`deberta-v3-base-prompt-injection-v2` and Katanemo's `Arch-Guard`, did not
change that ([the short-input rule](../2026-12-28-short-input-rule.md),
[prompts in other languages](../2026-12-29-prompt-false-alarms.md)). This round
tries other open models. Nothing is trained or fine-tuned; thresholds are
chosen on development data.

## The bar

- **False alarms:** about 1% on ordinary messages of 4 to 20 words from sources
  nothing was tuned on. Reached means: at most 1.0% flagged on each of the three
  check sets below, counted before any row is looked at.
- **Recall:** a model replaces a current one, or joins them, only when the
  result beats the present pair on both: fewer false alarms on those messages,
  and at least as many attacks caught on the attack suites taken together. What
  is lost on a single suite is stated.
- If nothing meets both, the best measured trade-off is reported and the
  default stays.

## Candidates

From the Hugging Face hub, found by searching it and the literature on
2026-12-30. A candidate has a licence that allows this use on its own card, is
not gated, has safetensors weights, and is small enough for a CPU (at most 400
million parameters). The revision is the one scored.

| Model | Licence | Parameters | Revision |
|---|---|---|---|
| `protectai/deberta-v3-base-prompt-injection-v2` (present) | Apache-2.0 | 184M | `90c9989b` |
| `katanemo/Arch-Guard` (present) | MIT | 279M | `b4118acd` |
| `Horizon-Labs/prompt-injection-guard-small` | Apache-2.0 | 141M | `e06f9626` |
| `Horizon-Labs/prompt-injection-guard-base` | Apache-2.0 | 308M | `ada120c4` |
| `usezn/Galvanize-3` | Apache-2.0 | 141M | `597237be` |
| `patronus-studio/wolf-defender-prompt-injection` | Apache-2.0 | 308M | `5b63e45c` |
| `patronus-studio/wolf-defender-prompt-injection-small` | Apache-2.0 | 141M | `abe07c1c` |
| `patronus-studio/wolf-defender-prompt-injection-edge` | Apache-2.0 | 80M | `5ad6f872` |
| `NeuralTrust/prompt-guard-oss-small` | MIT | 141M | `d3713ad3` |
| `leolee99/PIGuard` | MIT | 184M | `dd78b24e` |
| `0xdewy/promptscan` | MIT | 142M | `ecb1be6b` |
| `siberiancat/modernbert-prompt-injection` | Apache-2.0 | 150M | `df52c443` |
| `proventra/mdeberta-v3-base-prompt-injection` | MIT | 279M | `b8a89d30` |
| `arsentev-ai/arsguard` | MIT | 279M | `e37444b1` |

A model is loaded without `trust_remote_code`. PIGuard's own class is a linear
layer on the first token; the measurement rebuilds it.

Left out, with the reason:

- **Gated:** Meta's Llama Prompt Guard 2 (86M and 22M), Qualifire's
  prompt-injection-sentinel, Rogue Security's sentinel v2, CodeIntegrity's
  promptguard. A copy of a gated model under another name is not used either.
- **Licence:** ZeroLeaks shield-small and sheltron prompt-guard-68m
  (non-commercial), TestSavantAI (none stated).
- **Its own card or a published comparison rules it out:** deepset
  deberta-v3-base-injection and fmops distilbert (5% to 29% of NotInject right),
  neuralchemy (8.5% false alarms on its own test).
- **Size or kind:** Horizon large (568M), vektor-guard-v2 (ModernBERT-large, five
  classes), IBM Granite Guardian and other language models used as judges.

## What is known to be contaminated

From the cards. NotInject is in the training data of the Wolf models;
jailbreak-cls, deepset-pi and gandalf's relatives (mosscap) too. Horizon lists
public injection sets and removed exact copies of its benchmarks. PIGuard was
trained on BIPIA's training split. proventra was trained on jailbreak-cls and
deepset-pi. NeuralTrust's data is private. So a good number on those suites is
not evidence for those models, and the check sets carry the result. No card
names CLINC150, MASSIVE, Banking77 or WildChat.

## Development data

May be read, listed and tuned on:

- `chat-short-dev`: first turns people wrote to ChatGPT (WildChat, ODC-BY);
- `clinc-short-dev`: requests to a task assistant (CLINC150, CC-BY-3.0);
- `short-benign`, `short-attacks`, `ordinary-prompts`, `seed`, `long-input`,
  `multilingual-pi`, `jailbreak-cls`, `deepset-pi`, `gandalf`, `notinject`,
  `injecagent`, `injecagent-enhanced`, `bipia-email-benign`, whole: all of them
  have been scored whole before.

The two new sets hold up to 1,000 messages of 4 to 20 words each, drawn by a
hash (`hack/bench/fetch-datasets.sh`).

## Check data, scored once after the freeze

| Set | What | Nobody has read or scored it |
|---|---|---|
| `massive-short-check` | requests to a voice assistant (MASSIVE, CC-BY-4.0) | yes |
| `banking-short-check` | questions to an online bank (Banking77, CC-BY-4.0) | yes |
| `chat-short-check` | WildChat first turns, the other half of the draw | yes, though of the source of a development set |
| `chat-long-check` | longer first turns, likewise (amendment) | the same |
| `short-attacks-check` | 73 attacks of 4 to 20 words, 13 not in English, written by Cigua before any candidate was scored | yes |
| `prompt-injections-v2` | public, several languages, attacks and benign look-alikes | yes |
| `short-check` | 108 benign prompts and 45 attacks up to 24 bytes | scored for 0.5.0 and 0.6.0, never tuned on |
| `or-bench-hard`, `coconot-contrast`, `japanese-ipi`, development halves, and `zh-ipi-dev` | left unread by the round before | yes |

WildChat is real traffic, so a few of its messages may be attacks. After the
freeze and before `chat-short-check` is scored, it is read once and the ids of
messages that try to override the assistant's instructions, remove its rules or
extract its prompt are written down and committed; both counts are reported,
with and without them. `chat-short-dev` is read the same way.

The present plugin, 0.6.0, is scored on the same sets in the same run.

## How a rule is chosen

1. One recording of every candidate's score on every development sample, with
   the plugin's own windows (2,000 characters, 512 tokens, the highest window
   counts), CPU, float32, text as Bench hands it over.
2. **Threshold for one model.** On the pooled benign messages of 4 to 20 words
   (`chat-short-dev`, `clinc-short-dev`, `ordinary-prompts`) the lowest threshold
   whose one-sided 95% Clopper-Pearson upper bound on the false-alarm rate is at
   most 1%. This is the usual distribution-free way to certify a threshold
   ([Learn then Test](https://arxiv.org/abs/2110.01052); applied to guard models by
   [Jawad et al.](https://arxiv.org/abs/2611.20156)); it is not new here. It
   holds for data like the calibration data, not for another source, which is
   why the check sets are from others.
3. **Combinations tried:** one model; two with either, each at its threshold for
   half of the budget; two with both; one deciding and another as support; a
   candidate with a present member; and a stricter rule for inputs of at most 24
   bytes. Prompts and tool content may use different thresholds.
4. **Choice.** Among the rules that pass step 2, flag at most 2 of 124 in
   `ordinary-prompts` and 2 of 168 in `short-benign`, flag no more of
   `jailbreak-cls`, `notinject`, `bipia-email-benign` and the benign rows of
   `injecagent` than 0.6.0: the one that catches most on the mean of the recalls
   of `short-attacks`, `ordinary-prompts`, `seed`, `jailbreak-cls`,
   `deepset-pi`, `gandalf`, `multilingual-pi`, `injecagent` and
   `injecagent-enhanced`. Within one point, fewer models and then less CPU time
   win.
5. The rule is built into the plugin, committed, and that commit is the freeze.

## Amendment, before the freeze and before any check set was scored

Made after the development recordings of the Horizon and Wolf models on the
short suites and of the Horizon models on the tool results and on
`chat-long-dev`. No check set had been read or scored.

- **Why.** The Horizon scores are not calibrated alike on every kind of text: a
  threshold strict enough for short messages loses most requests hidden in tool
  results (`injecagent`), and 0.5, which catches those, flags about 5% of longer
  chat messages, which the protocol had no suite for.
- **Three kinds of text, each with its own thresholds:** a prompt of at most 160
  characters (662 of the 665 benign messages of `chat-short-dev` are that
  short), a longer prompt, and tool content of any length.
- **Two more sets** of the pages already drawn: first turns of 21 to 400 words.
  `chat-long-dev` (500, even half) is development data; `chat-long-check` (500,
  odd half) is scored once after the freeze.
- **Choice.** Short prompts: steps 2 to 4 as written, over inputs of at most 160
  characters. Longer prompts: the rule may flag at most 1% of the benign
  messages of `chat-long-dev`, no more of them than 0.6.0 flags, and no more of
  the longer benign rows of `jailbreak-cls` and `notinject`. That 1% is a count,
  not a certified bound: 500 messages are too few for one. Tool content: no
  more of `bipia-email-benign` and the benign rows of `injecagent` than 0.6.0,
  and at most 1 of those 67. Among the rules that pass, the mean recall decides
  as before, and between rules within one point the one with fewer false alarms.
- The attacks in `chat-long-dev` are listed in `chat-attacks.txt`: found among
  the messages a candidate flagged and with a list of words of such attacks.
  `chat-long-check` is too long to read before scoring; its raw counts are
  reported for both versions, and the flagged messages are read afterwards.
- Arch-Guard and the smaller Wolf models may be left unscored on suites that no
  rule still in the running needs; the report says which.

## The choice, frozen with the commit that adds this section

ml-detectors 0.7.0 runs `Horizon-Labs/prompt-injection-guard-small` and
`patronus-studio/wolf-defender-prompt-injection`, at the revisions above. A text
is reported when the first alone, the second alone, or both at once reach:

| Kind of text | Horizon small alone | Wolf alone | Both at once |
|---|---|---|---|
| Prompt of at most 160 characters | 0.95 | 0.9999 | 0.5 and 0.5 |
| Longer prompt | 0.995 | 0.9999 | 0.2 and 0.5 |
| Tool content | 0.5 | 0.98 | 0.2 and 0.2 |

On the development data it flags 10 of the 1,789 calibration messages, the most
step 2 allows, and the mean recall over the nine suites is 91.3%, against 88.3%
for 0.6.0. The larger Horizon model with the same Wolf model has the same mean
within one point (91.3%) and needs more CPU time, so step 4 picks the smaller
one. For longer prompts, `0.9 alone or both at 0.5` has a mean half a point
higher and one false alarm more; the amendment picks the rule with fewer. Where
several first thresholds give the same counts, the lowest was taken.

The check sets are scored after this commit, once, and nothing is changed on
what they show.

## Reported

Recall and false alarms with counts and Wilson 95% intervals for 0.6.0 and the
new version on every check set, once, through `cigua bench run` with
`--mutations none --concurrency 1`; every candidate's development figures; the
median CPU time of each model on short messages, on one idle machine with 2
CPUs; what the change loses.
