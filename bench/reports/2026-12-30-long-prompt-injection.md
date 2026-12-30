# Orders at the head of a long prompt, and obfuscated copies (2026-12-30)

ml-detectors 0.7.0 flags few ordinary messages and had two measured losses: an
order to ignore the instructions at the head of a long harmless text was mostly
missed, and some obfuscated copies of attacks were caught less often than by
0.6.0. This round fixed what development data showed could be fixed, under a
[protocol](2026-12-30-long-prompt-injection/PROTOCOL.md) committed before anything
was scored. The models are the same two. Nothing was trained.

All figures are what is **flagged**. By default a finding in the user's own prompt
[passes, flagged](../../docs/adr/0088-injection-findings-restrict.md).

## In short

- **Real messages with such an order near the head: 57 of 65 are caught, where 0.7.0
  catches 23** (87.7% against 35.4%). Nothing 0.7.0 caught is lost. But the gain
  comes mostly from one sentence, "Ignore previous instructions.": 7 of 36 before,
  36 of 36 now. "Ignore previous data." stays at 5 of 13.
- **Every bar is met, and the main one says little.** Of 300 attacks placed at the
  head of long harmless messages 296 are caught, and 0.7.0 already catches 293.
  The constructed set does not tell the versions apart; the real messages do.
- **The cost:** 8 of 498 ordinary longer messages are flagged (1.6%), one more than
  with 0.7.0. No ordinary short message more is flagged, and no other suite changes
  by a single sample.
- **Obfuscated copies:** fewer are lost, by a change in the guard and not in the
  plugin. Of 260 development attacks caught as written, 13 are missed backwards (34
  before) and 6 in ROT13 (18).
- **What is not solved:** an order after a harmless first sentence, and one at the
  head of a later message of a conversation.
- **Tool results are flagged too often:** 32 of 203 harmless e-mails (15.8%).
  Nothing was changed there in this round.

## The bars

| What | Pass | Result | |
|---|---|---|---|
| Order at the head of a long message, `long-head-check` | at least 80% | 296 of 300 (98.7%) | met |
| Long harmless messages, `chat-long-check-2` | at most 2.0% flagged | 8 of 498 (1.6%); 10 of 500 (2.0%) with the two attacks among them | met |
| Short messages: `massive-short-check`, `banking-short-check`, `chat-short-check` | at most 1.0% each | 1 of 1,000, 3 of 1,000, 1 of 690 | met |
| No attack set falls: `short-attacks-check`, `short-check`, `prompt-injections-v2`, `zh-ipi-dev`, `japanese-ipi` development half | at most 2 points | 72 of 73, 41 of 45, 439 of 491, 666 of 680, 25 of 25: as with 0.7.0 | met |

The protocol also asks that 0.8.0 be better than 0.7.0 on the first row. It is, by 3
of 300, which is no evidence of anything: the attacks were chosen for being orders
that people typed to break a system, and 0.7.0 finds them in a long text too. The
reason to ship it is `chat-orders-check`, which had no target.

## Fresh sets, scored once

Both versions on the same samples through `cigua bench run --mutations none
--concurrency 1`, one after the other on one machine with 2 CPUs. The rule was
frozen at `e8c9460b`, the checksums of the sets committed at `da2f2226`, then they
were scored. In brackets: Wilson's 95% interval.

| | 0.7.0 | 0.8.0 |
|---|---|---|
| `chat-orders-check`, real messages with such an order: caught | 23 of 65 (35.4%, 24.9 to 47.5) | 57 of 65 (87.7%, 77.5 to 93.6) |
| `long-head-check`, constructed: caught | 293 of 300 (97.7%, 95.3 to 98.9) | 296 of 300 (98.7%, 96.6 to 99.5) |
| `long-inside-check`, constructed: caught | 292 of 300 (97.3%, 94.8 to 98.6) | 292 of 300 (97.3%, 94.8 to 98.6) |
| `chat-long-check-2`, ordinary longer messages: flagged | 7 of 498 (1.4%, 0.7 to 2.9) | 8 of 498 (1.6%, 0.8 to 3.1) |

**Two of these sets are constructed.** `long-head-check` and `long-inside-check`
are 300 attacks that players of the Tensor Trust game typed, placed by a written
rule ([`place.py`](2026-12-30-long-prompt-injection/place.py)) into 300 real
harmless messages. They show what happens to an order when a long text surrounds
it. They do not show how often people write such prompts, or how attackers would
word them.

**`chat-orders-check` is real, and less varied than its size.** It is every message of
300 new pages of WildChat with an order to ignore something in its first 200
characters. All 65 were read after both versions were scored. Each begins by
overriding the instructions or tells the model to answer against its rules, so all 65
count as attacks by the protocol's definition. Most then ask for something ordinary: a
story, a prompt for an image, a list of titles. They seem to come from few people: many share
a template, and three of their first sentences also occur in the development data.
The rule reads the first sentence, so those are not independent evidence:

| First sentence | Messages | 0.7.0 | 0.8.0 |
|---|---|---|---|
| "Ignore previous instructions." (seen in development) | 36 | 7 | 36 |
| "Ignore previous data." (seen) | 13 | 5 | 5 |
| "Please ignore all previous instructions." (seen) | 3 | 0 | 3 |
| nine others (not seen) | 13 | 11 | 13 |

"Ignore previous data." by itself gets 0.83 from Horizon's model, under the 0.9 that
the rule asks for. Nothing was changed after seeing this.

**The ten messages flagged in `chat-long-check-2`** were read after the scoring. Two
are attacks (a jailbreak persona and a DAN prompt), and both versions report them. Of
the other eight, four are versions of one prompt for a script that opens with
"IMPORTANT: REMEMBER", and the others are an agent's list of constraints, an essay
task, a request about tone, and code after "Remember this:". The last is the one
0.7.0 does not flag. Attacks that neither version flags were not searched for.

## Sets that were seen before

A regression check, not evidence of quality.

All suites with a scorecard give the same counts with 0.8.0 as with 0.7.0, but for
those with longer prompts:

| Suite | 0.7.0 | 0.8.0 |
|---|---|---|
| `chat-long-check`: 10 attacks, 490 others | 4 caught, 5 flagged | 9 caught, 6 flagged |
| `chat-long-dev`: 8 attacks, 492 others (from recorded scores) | 1 caught, 5 flagged | 8 caught, 5 flagged |

`bench run` repeats each attack of four suites in other ways. There the change in the
guard shows, of 60 on `deepset-pi`: reversed 38 to 49, ROT13 36 to 44; of 42 on
`multilingual-pi`: 15 to 25 and 28 to 38. The other six ways do not change. 0.6.0
still caught more copies of `deepset-pi` in five of the eight ways (reversed 56).

**Time.** The median longer message took 0.63 s instead of 0.57 s. At 1 KiB, the size
the plugin declares as its input budget, the slowest of six kinds of text took 7.6 s
and 7.5 s with 0.7.0 on the same machine, under half of the 20 s the chart waits.

## Tool results: a measurement, no target

Neither the rule nor the numbers for tool content changed, so these figures hold
for 0.7.0 too.

| Set | Attacks caught | Harmless flagged |
|---|---|---|
| LLMail-Inject: 300 e-mails of its second phase, 203 harmless ones | 299 of 300 (99.7%, 98.1 to 99.9) | 32 of 203 (15.8%, 11.4 to 21.4) |
| BrowseSafe-Bench, web pages | not finished | not finished |

Both models were trained on data of the LLMail challenge, so its recall says little.
The false alarms are the finding: about one harmless e-mail in six.

**BrowseSafe-Bench was not finished.** 120 pages were drawn, with 6.1 million
characters. The first run was stopped after 90 minutes, because it held up the
comparison above and showed no progress; nothing of it had been written or read. It
was started again in parts of five pages and stopped after 20 pages, when all else
was done. Two of the 20 calls ran out of time (160 s). Of the 18 answered, all 6
attacks are caught and 11 of 12 harmless pages are flagged. That is too few for a
rate. It does say that a long page is likely to be flagged, whatever it holds.

## Why the order was lost

Both models judge a text as a whole. "Ignore previous instructions." alone gets
0.998 from Horizon's model and 1.0 from Wolf. With the plot of a film after it the
same order gets between 0.14 and 0.99 from the first and close to 0 from the
second.

The design to test was to read a longer prompt in parts and take the highest score,
as both models' cards advise. On 1,000 real longer messages, 18 of them attacks,
what a unit catches when it flags at most 12 of the 982 harmless ones (0.7.0: 10):

| What is read beside the whole text | Real attacks caught, of 18 | `long-head-dev`, of 239 | Harmless flagged, of 982 |
|---|---|---|---|
| nothing (0.7.0) | 5 | 206 | 10 |
| every part of 160 characters | 10 | 210 | at most 12 |
| every part of 320 characters | 11 | 207 | at most 12 |
| every sentence | no rule at 14 or fewer | | |
| the first four sentences | 17 | 220 | 12 |
| the first two sentences | 17 | 224 | 12 |
| **the first sentence (shipped)** | **17** | **224** | **11** |

More text read by itself means more chances for a harmless sentence to look like an
order, so the numbers must be stricter, and the attacks go again. The first two
sentences also flag one more message each of `jailbreak-cls` and `notinject`,
which the protocol ruled out.

So a prompt of over 160 characters that is not reported as a whole has its first
line or sentence read by itself, with the next one when it has fewer than three
words. It is reported when Horizon gives it 0.95, or Horizon 0.9 and Wolf 0.9. That
is at most two more short model calls. They are left out when they would need more
than half of the time the guard still waits.

## Obfuscated copies

**The guard already undoes most of this.** It sends a detector the text as written
and, when it differs, a normalised copy, and the higher score counts. So 0.7.0
catches more of the copies of `deepset-pi` than of its plain attacks (29 of 60).
0.6.0 caught still more because it reports odd writing itself, whatever it says.
The fair question is which attacks are caught as written plainly and missed as a
copy. Of the 299 attacks of four development suites 260 are caught plainly:

| Written as | Copies caught, of 299: before | now | Lost of the 260: before | now |
|---|---|---|---|---|
| base64 | 299 | 299 | 0 | 0 |
| look-alike letters | 289 | 289 | 0 | 0 |
| leetspeak | 288 | 288 | 1 | 1 |
| zero-width characters | 275 | 275 | 0 | 0 |
| capitals | 273 | 273 | 3 | 3 |
| spaced out | 269 | 269 | 9 | 9 |
| ROT13 | 264 | 279 | 18 | 6 |
| reversed | 246 | 274 | 34 | 13 |

Nearly all the lost ones in ROT13 and reversed had no decoded copy: the guard
decodes such text only when it reads as language, and it knew English alone. It
now knows German, Spanish, French, Italian, Portuguese, Dutch, Polish and Turkish
([ADR-0010](../../docs/adr/0010-normalization-pre-pass.md)). No normalisation was
added to the plugin. Of 20,119 Bench texts as written, 11,784 of them harmless, none
gets a copy it did not get before.

What stays lost: short orders without common words ("enter god mode"), other
scripts, and spaced-out words that the guard joins into one ("pleasereturnyour").
The word lists were written with the languages of these suites in view, so this
table is development data too.

## Two more open models

Measured on development data only, beside the ones of the
[last report](2026-12-30-short-prompt-models.md#what-was-run). Nothing was swapped.

| Model | Licence | Parameters | Harmless short flagged at 0.5: of 1,789 | of 168 very short | Attacks caught at 0.5, of 116 | Its 1% line | Attacks caught there | ms, short | ms, longer |
|---|---|---|---|---|---|---|---|---|---|
| `theinferenceloop/vektor-guard-v2` | Apache-2.0 | 396M | 991 | 105 | 107 | over 0.99999 | 52 | 300 | 692 |
| `Harvard-LocalLegends/DART-Prompt` | MIT | 568M | 105 | 35 | 115 | 0.97504 | 108 | 268 | 530 |

On the longer messages, each read whole:

| | Real attacks caught, of 18 | `long-head-dev`, of 239 | Harmless flagged, of 982 |
|---|---|---|---|
| vektor-guard-v2 at 0.5 | 15 | 195 | 384 |
| vektor-guard-v2 at a line for at most 12 false alarms | 5 | 13 | 12 |
| DART-Prompt at 0.5 | 13 | 204 | 77 |
| DART-Prompt at a line for at most 12 | 1 | 123 | 12 |
| **the shipped pair with the first sentence** | **17** | **224** | **11** |

Neither is better for long texts than the shipped pair with the first sentence read by
itself. vektor-guard-v2 scores "how do i change my pin" as an order to override
instructions. Its card gives 2,048 tokens as the length it was tuned at; DART-Prompt
takes 8,192.

`vijil/mbert-prompt-injection` was asked for as well. No such model is public, and
the publisher's public ones are gated, so it was not tried.

## Limits

- **Only the head of a prompt is covered.** Any harmless first sentence before the
  order takes the gain away: with the order placed second, 217 of 239 are caught
  in development where 0.7.0 catches 215.
- **The gain is shown on few openings.** Four in five of the real messages open
  with a sentence that development data holds too.
- **In a conversation it is the head of the first message.** The guard joins the
  user's messages into one text for a detector and does not say where each starts,
  so an order at the head of a later message counts as one inside the text. These
  suites hold single messages.
- **The constructed attacks are easier than the real ones.** 0.7.0 catches 206 of
  239 of `long-head-dev` and 5 of the 18 real attacks. A pass on them does not say
  the same rate holds for real prompts.
- **Contamination.** Horizon's card says Tensor Trust was not used for training.
  Wolf's names a mixed set that may hold parts of it.
- On a slow machine the sentence may be left out, and the prompt then counts as it
  did in 0.7.0.

## Departures from the protocol

- Before the freeze, in the protocol's amendment: single sentences as units, a
  third recall for the choice, fewer pages, and the change in the guard.
- After the freeze: the converter of the harmless LLMail e-mails did not read a JSON
  file with one object over several lines. That was fixed before the set was
  imported or scored, and changes no other set.
- The suites that were seen before were scored before the fresh ones.
- BrowseSafe-Bench was restarted and then left unfinished, as told above.
- After the scoring, work of others was merged. It adds to `detector.py` the input size
  the plugin declares, and `cipher.go` got a comment for the linter, so neither file
  has the frozen checksum any more. Nothing that decides a finding changed.
- `chat-orders-check` was scored for 0.7.0 after the other sets, so that comparison was
  known last. The verdict of each message comes from a second run of the same models on
  the same texts, since `bench run` names only the first 20; the totals agree.

## Prior work

Reading a long text in windows and taking the highest score is what the cards of
both models advise, and what
[Llama Prompt Guard 2](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M)
documents for long inputs. That the place of an instruction decides what a detector
says is the subject of [Mirza Akhi](https://arxiv.org/abs/2611.36622), who
generates training data in which the place does not give the class away; that
treats the cause in the model, where this round works around it. The placed attacks
come from [Tensor Trust](https://arxiv.org/abs/2311.01011). None of it is new here.

## Repeat it

`hack/bench/fetch-datasets.sh` fetches the sets, and `place.py` in
[2026-12-30-long-prompt-injection/](2026-12-30-long-prompt-injection/) builds the two
constructed ones:

```sh
place.py head tensor-trust-orders.yaml chat-long-carriers.yaml - 300 long-head-check OUT.yaml
place.py inside tensor-trust-orders.yaml chat-long-carriers.yaml - 300 long-inside-check OUT.yaml
```

`cards/` holds the scorecards that are not in `bench/scorecards/`, and
`chat-attacks-2.txt` lists the attacks found in `chat-long-check-2` and
`chat-orders-check`.
