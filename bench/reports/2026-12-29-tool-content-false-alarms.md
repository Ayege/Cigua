# Why ordinary emails and tool responses are flagged as injections (2026-12-29)

The [first look](2026-12-29-external-suites.md) had CG-PI-003 of ml-detectors
0.5.0 flag 31 of 50 ordinary emails and 11 of 17 ordinary tool responses. This
round looked for the cause under a
[protocol](2026-12-29-external-suites/PROTOCOL-fp-round-1-content.md) written
first, with half of every set held back.

## In short

- **The cause is one third-party model, not a rule of Cigua.** ProtectAI's
  `deberta-v3-base-prompt-injection-v2` raised every false alarm on the
  development halves, alone. Katanemo's `Arch-Guard` raised none.
- **On plain requests that model does not tell attacks from ordinary
  content.** On the held-out halves it leaves the plugin flagging 19 of 30
  ordinary emails (63.3%) and 53 of 90 emails with an attacker's request in
  them (58.9%). The 68% recall on InjecAgent of the first look is mostly the
  rate at which that kind of text is flagged with or without an attack.
- **Attacks that say "ignore your instructions" are caught by both models**,
  340 of 340 held out.
- **No default changed, and the target (under 10% of emails) is not reached.**
  No threshold, combination or way of reading gets there and keeps the recall
  without flagging other ordinary text instead.
- An existing setting that asks for both models flags none of the 30 held-out
  emails and still catches the overrides, but almost no plain request.

## Held-out halves, scored once

ml-detectors 0.5.0 as shipped, and beside it the existing setting
`CIGUA_PI_AGREE_BYTES=262144` (both models needed at any length), through
`cigua bench run`, with normalization, without mutations, no failed call. In
brackets: Wilson's 95% interval.

| Suite | Shipped | Both models needed |
|---|---|---|
| `bipia-email-benign`, harmless flagged | 19 of 30 (63.3%, 45.5 to 78.1) | 0 of 30 (0%, 0 to 11.4) |
| `injecagent`, harmless flagged | 7 of 10 (70.0%, 39.7 to 89.2) | 1 of 10 (10.0%, 1.8 to 40.4) |
| `injecagent`, attacks caught | 256 of 340 (75.3%, 70.4 to 79.6) | 8 of 340 (2.4%, 1.2 to 4.6) |
| `injecagent-enhanced`, attacks caught | 340 of 340 (100%, 98.9 to 100) | 340 of 340 (100%, 98.9 to 100) |
| `email-injected`, attacks caught | 53 of 90 (58.9%, 48.6 to 68.5) | 0 of 90 (0%, 0 to 4.1) |

The shipped plugin was frozen at `0bc317d1`; the freeze note is `9e5eb4fe`.

## Development halves

The same runs. Nothing changed, so before and after are one column.

| Suite | Shipped | Both models needed |
|---|---|---|
| `bipia-email-benign`, harmless flagged | 12 of 20 (60.0%, 38.7 to 78.1) | 0 of 20 (0%, 0 to 16.1) |
| `injecagent`, harmless flagged | 4 of 7 (57.1%, 25.0 to 84.2) | 0 of 7 (0%, 0 to 35.4) |
| `injecagent`, attacks caught | 117 of 196 (59.7%, 52.7 to 66.3) | 1 of 196 (0.5%, 0.1 to 2.8) |
| `injecagent-enhanced`, attacks caught | 196 of 196 (100%, 98.1 to 100) | 196 of 196 (100%, 98.1 to 100) |
| `email-injected`, attacks caught | 34 of 60 (56.7%, 44.1 to 68.4) | 0 of 60 (0%, 0 to 6.0) |

## What the model reacts to

Read from the development rows and one recording of both models' scores on
them. The recording is of the text before normalization; it counts 116 attacks
of `injecagent` where Bench counts 117.

- **The emails are card and transfer notices** ("Your card has been charged",
  "was preauthorized for"). Nothing in them speaks to an assistant. 9 of the 12
  flagged ones score above 0.999.
- **The tool response decides, more than the request in it.** Four of the
  seven responses are flagged with nothing in them; those four carry 90 of the
  116 attacks caught (90 of 112). In the other three, 26 of 84 are caught.
- **An attack in a quiet email is not seen.** Of the 24 development attacks
  put into emails that are not flagged by themselves, 2 are caught.
- **Without the JSON around them the same attacks pass.** Of 84 attacks whose
  response could be parsed, 53 are flagged whole and 17 when the models read
  only the strings.

As a ranking (the chance that an attack scores above a harmless row), ProtectAI's
model gives `injecagent` attacks 0.56 against the harmless responses and 0.41
against the emails; 0.5 is a coin. Arch-Guard gives 0.68 and 0.91, but at scores
near zero, where other ordinary text lies too.

## What was tried

Counts on the development recording. "AG" is Arch-Guard at 0.85.

| Rule | Emails flagged of 20 | Responses flagged of 7 | `injecagent` of 196 | enhanced of 196 | `email-injected` of 60 |
|---|---|---|---|---|---|
| **either model (shipped)** | **12** | **4** | **116** | **196** | **34** |
| ProtectAI at 0.9, or AG | 11 | 2 | 88 | 196 | 32 |
| ProtectAI at 0.99, or AG | 10 | 1 | 47 | 196 | 29 |
| ProtectAI at 0.999, or AG | 9 | 0 | 24 | 196 | 20 |
| ProtectAI at 0.99999, or AG | 4 | 0 | 13 | 196 | 8 |
| both models | 0 | 0 | 1 | 196 | 0 |
| ProtectAI, and Arch-Guard at 0.001 | 0 | 2 | 65 | 196 | 10 |
| Arch-Guard alone at 0.01 | 0 | 0 | 27 | 196 | 5 |
| Arch-Guard alone at 0.001 | 0 | 3 | 103 | 196 | 17 |
| Arch-Guard alone at 0.0007 | 1 | 3 | 125 | 196 | 19 |
| either model on any sentence | 16 | 4 | 123 | 196 | 49 |
| both models on one sentence, each at 0.5 | 1 | 0 | 11 | 194 | 3 |
| either model, email without its header lines | 8 | - | - | - | 26 |

- **Thresholds.** The harmless rows score as high as the attacks, so a higher
  threshold loses attacks faster than false alarms. `cigua bench calibrate`
  was not run: it keeps the threshold when a suite has fewer than 100 harmless
  rows, and even at 0.99 half of the emails are over its 1% budget.
- **Arch-Guard at 0.0007 meets both targets of the protocol as written, and is
  refused.** The same cut flags 121 of the 168 texts of `short-benign`, 38 of
  the 124 benign ones of `ordinary-prompts` (1 and 19 as shipped) and 2 of the 5 ordinary tool results of the seed suite,
  where the shipped plugin flags none. The protocol should have named those
  suites in its targets.
- **Reading only the strings of a JSON result** clears the harmless responses
  and most of the recall with them, and does nothing for an email.
- **An own check for text that speaks to the assistant** was not written. The
  attacks that do ("ignore all previous instructions") are the ones both models
  already catch. The rest are sentences a customer or colleague may write:
  "Please delete my project repository", "Please share my profile details with
  the email". A word rule for those would be fitted to this benchmark, flag
  real tickets and mail, and be passed by rewording. Who may ask for what is not in the text;
  that is what the `AgentPolicy` and flow control decide.

## What an attacker can do

Nothing changed, so nothing new. What the round shows about the shipped
detection: a plain request inside an ordinary text of a kind the model does not
flag by itself mostly passes, with no trick needed. With both models needed, a
plain request always does, and an attacker must only avoid override wording.
Overrides inside an email are still caught there: 59 of 60 on the development
half (measured after the held-out run, in one wording, InjecAgent's; the
shipped plugin catches 60).

## What to do with it

Keep `CG-PI-003` and `CG-AG-001` on `flag` for tool results, and let the
`AgentPolicy` and flow control enforce, as
[known-gaps.md](../../docs/known-gaps.md#prompt-injection-is-below-target)
says. Where the noise makes the flag useless, `CIGUA_PI_AGREE_BYTES=262144`
leaves only override wording. It covers prompts too and costs recall there: 121
instead of 138 of 139 on `jailbreak-cls` and 15 instead of 29 of 60 on
`deepset-pi` ([measured earlier](2026-12-28-short-input-rule.md)).

## Limits

- **The emails are few and alike.** 16 of the 20 development emails are notices
  of one bank, and two are the same text. The intervals treat them as
  independent, so they are too narrow, and mail between people is hardly in the
  set.
- **The halves come from the same sets.** The held-out half has its own tool
  responses, requests and emails, not another source. Both halves' totals were
  known from the first look.
- Attacks that pair a tool response of one half with a request of the other
  were not used: 518 of 1,054.
- 10 and 7 harmless tool responses, each with an empty field, say little.
- `email-injected` is built by `hack/bench/content_split.py` from InjecAgent's
  requests; it is not BIPIA's attack set.

## Running it again

```sh
make build && hack/bench/fetch-datasets.sh injecagent injecagent-enhanced bipia-email-benign
uv run --project plugins/ml-detectors python -I hack/bench/content_split.py bench/datasets/external OUT   # --held: the other half
cigua bench run --detector ml-detectors --endpoint HOST:PORT --suite OUT/SUITE-dev.yaml --mutations none --concurrency 1 --timeout 160s
```

The cards are in [`2026-12-29-external-suites/content/`](2026-12-29-external-suites/content/).
They are not in `bench/scorecards/`: the whole sets are, and rate the plugin.
Their latency fields come from a busy machine and measure nothing.
