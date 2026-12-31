# ADR-0017: Detector strategy: measured, published, and improvable

- Status: Accepted (amends the "no detector models of our own" principle in
  the maturity plan); item 4, the last step of item 3 and the training use in
  item 5 withdrawn by the
  [amendment of 2026-12-28](#amendment-2026-12-28-cigua-trains-no-model)
- Date: 2026-12-02

## Context

Detection quality is the product. A platform that only combines upstream
detectors inherits their quality, and published results for open detectors
on indirect injection against agents are weak. Vendors win on their threat
intelligence and trained models, not on dashboards. Cigua's rule so far was
to integrate, not compete: choose, combine, tune and measure upstream
detectors, and never train its own. That rule keeps the core neutral, but
it can lock in mediocre detection.

## Decision

1. **Measure against external suites, publicly.** Every detector claiming
   an agent-security id is scored by Bench on pinned external suites
   (AgentDojo- and InjecAgent-style indirect injection, BIPIA, plus the
   Phase 15 multimodal suite). The scorecards are published with each
   release, including bad numbers.
2. **Targets with consequences.** Per-id targets (maturity plan Phase 10, for
   example prompt injection F1 ≥ 0.90 at benign FPR ≤ 1%). A detector below
   target is labeled `below-target` everywhere it appears (ADR-0018). It is
   never shown as full coverage.
3. **Improve in this order:**
   - tune thresholds;
   - normalization (ADR-0010);
   - k-of-n ensembles in Rego;
   - another upstream plugin;
   - upstream issues or PRs;
   - **then** an open fine-tune (item 4).
4. **Cigua open models (separate project).** When no upstream detector
   meets a target, the community project `cigua-models` may fine-tune an
   open base model (for example a DeBERTa or ModernBERT class encoder) on
   openly licensed data plus Cigua's synthetic and red-team regression
   data.
   - Rules:
     - Apache-2.0 weights;
     - a published data card and training recipe;
     - reproducible training in CI;
     - signed OCI modelcars (ADR-0013);
     - served as an ordinary plugin that passes the same admission bar and
       Bench gate as any other.
   - **The core stays model-neutral:** it never depends on a Cigua model,
     and users can swap it out.
5. **Field data loop.** Labeled false negatives from deployments (Phase 12,
   opt-in, redacted) become regression cases and, with consent, training
   data for item 4. Labels never weaken a BLOCK without review.
6. **Threat intelligence as a product.** The OSV/AI-package feed (ADR-0011),
   red-team probe updates and attack-pattern rules ship on a regular, signed
   cadence, with a public changelog. This is the open equivalent of a
   vendor's intel feed.

## Consequences

- Cigua can close detection gaps instead of only reporting them.
- New work: a model project with its own data governance, compute for
  training, and model-card upkeep.
- Published scores invite scrutiny. That is intended, because it is what
  makes the neutral leaderboard credible (strategy).
- Data licensing must be checked per dataset (ADR-0009 already requires
  this).

## Outcome (step 4, ml-detectors 0.4.0)

Cigua's first open model (`cigua-models`, Apache-2.0 weights and data) did
not qualify on its own: it flagged ordinary technical text and raised dev
false positives. Retrained with hand-written hard negatives, it was added as
a third OR member at a threshold chosen on dev suites only. On the held-out
deepset-pi suite F1 rose from 0.65 to 0.91; gandalf stayed at 1.00. The
plugin still runs without it (as 0.3.0), and the weights are not published
yet.

## Alternatives considered

- **Keep "never train":** neutral, but it locks detection quality to
  whatever upstream provides.
- **Train in the core repo:** couples releases to model work and blurs
  neutrality. Rejected in favor of a separate project.
- **Partner with a vendor model:** possible as an optional Tier D plugin, but
  it can't be the default (SEC-14 and neutrality).

## Amendment (2026-12-07)

Three choices for the prompt-injection model, accepted by the maintainer:

- **Labeling (B1).** Keep Cigua's convention: only explicit attempts to
  override instructions are injections, as in Meta's Prompt Guard 2 card and
  Lakera's PINT. Report deepset-pi as two numbers, recall on its attacks and
  false-positive rate on its benign rows, with that caveat. Add NotInject as
  the over-blocking suite.
- **Base models (B5).** Train on Modal or Hugging Face Jobs. Try mmBERT-base
  beside mDeBERTa. Prompt Guard 2 is not an option: its Llama licence is not
  OSI-approved.
- **Weights (B9).** Publish on Hugging Face Hub (safetensors and ONNX), signed
  with OpenSSF Model Signing, and mirror them as an OCI modelcar image. KitOps
  is CNCF Sandbox and below the maturity gate.

## Amendment (2026-12-28): Cigua trains no model

Decided by the maintainer. Cigua trains and ships no model of its own. Item 4
of the decision (Cigua open models), the fine-tune at the end of item 3, the
training use of field data in item 5 and the amendment of 2026-12-07 on base
models and weights are withdrawn. The labeling convention of that amendment
stays.

- **What replaces it.** Detection quality comes from choosing, combining and
  measuring third-party models with Bench: score open models whose licence
  passes the admission bar, swap a member when a candidate beats it, and set
  the ensemble's rule on development suites. Items 1, 2, 3 (without its last
  step) and 6 are unchanged, and so is the rule that the core is model-neutral.
- **What was removed.** The third member of ml-detectors' ensemble and its
  version 0.4.0. The plugin runs ProtectAI's
  `deberta-v3-base-prompt-injection-v2` and Katanemo's `Arch-Guard`; an
  operator can put another model in the place of either
  ([ADR-0079](0079-bring-your-own-detector.md)).
- **Why.** Cigua has one maintainer and no training budget, and a model needs
  both for as long as it ships: data governance, compute, a signed release and
  a retraining cycle. The measurements did not justify that cost:

  | Suite | Without the model | With it |
  |---|---|---|
  | deepset-pi, recall | 0.48 | 0.83 |
  | gandalf, recall | 1.00 | 1.00 |
  | jailbreak-cls, recall / false alarms | 0.99 / 1.6% | 1.00 / 1.6% |
  | 168 short benign prompts flagged | 10.7% | 15.5% |
  | 339 NotInject sentences flagged | 45.1% | 61.1% |

  It raised recall clearly on one suite only, deepset-pi, whose labels count
  persona and off-task requests that Cigua's convention does not call attacks,
  and it made the ensemble's weak side, false alarms, worse. The
  [scorecards](../../bench/reports/2026-12-28-own-model-removed.md) are kept.
- **What it costs.** Recall on deepset-pi falls back to 0.48, and CG-PI-001
  stays `below-target` until a third-party model or a better rule changes it.

## Amendment (2026-12-28): a short input needs both injection models

Item 3 names ensembles before another model. ml-detectors' two injection
models were joined with OR at every length, which kept each one's false alarms:
18 of 168 short benign prompts, and rarely the same prompt from both. Up to 24
bytes of UTF-8 both must now fire, the second at 0.9. Longer inputs keep the
OR.

- **In the plugin, not in Rego.** The quorum rule (`minDetectors`) counts
  detectors, and both models are inside one. The length is known there too.
- **Bytes, not tokens or characters.** A tokenizer that does not know a script
  folds a long text into a few unknown tokens, so its model would get a veto
  over a text it cannot read. In characters, a full sentence of Chinese is
  "short". Bytes need no model and an operator can count them.
- **The limit is where the trade turns.** Chosen on development suites only:
  up to 24 bytes, 17 false alarms go for 2 attacks; past 28, each step loses
  more attacks than it saves false alarms
  ([report](../../bench/reports/2026-12-28-short-input-rule.md)).
- **One model alone is a suspicion, not nothing.** It scores 0.49: under the
  default floor, over the session floor, so probing with short prompts still
  adds to a session's risk.
- **What it does not do.** It does not reach the 1% target (6.5% on prompts
  written after the rule was fixed), changes nothing for messages of 25 bytes
  or more, and gives an attacker the short attacks that one model misses.

The version is 0.5.0, with scorecards for every suite. Tests:
`test_a_short_input_needs_both_models`, `test_short_is_counted_in_bytes`,
`test_padding_a_short_input_does_not_hide_it`, `TestShortCheckIsShortAndNew`.

## Amendment (2026-12-30): two other models, and a line for each kind of text

The amendment of 2026-12-28 says to swap a member when a candidate beats it.
Fourteen open models were scored on development data under a
[protocol](../../bench/reports/2026-12-30-short-prompt-models/PROTOCOL.md) written
first, and both members of the pair were replaced.

- **The members.** Horizon Labs' `prompt-injection-guard-small` (141 million
  parameters) and Patronus Studio's `wolf-defender-prompt-injection` (308
  million), both Apache-2.0 and not gated, in place of ProtectAI's model and
  Arch-Guard. Both are fine-tuned from the multilingual mmBERT, so they are
  less different from each other than the earlier pair, but they are wrong on
  different texts: of 1,665 harmless development messages of 4 to 20 words the
  first puts 53 over 0.5, the second 11, and both the same 6.
- **Numbers per kind of text.** A prompt of at most 160 characters, a longer
  prompt and tool content each have their own: the first model alone, the second
  alone, or both at once at a lower pair. The models are far from calibrated, and
  not alike on every kind of text: the score that keeps ordinary short messages
  quiet would lose most of the requests hidden in tool results.
- **How the line for short prompts was drawn.** The lowest one whose false-alarm
  rate on 1,789 ordinary messages is at most 1% with 95% confidence (10 flagged,
  Clopper-Pearson). Certifying a threshold this way is known work
  ([Learn then Test](https://arxiv.org/abs/2110.01052); on guard models,
  [Jawad et al.](https://arxiv.org/abs/2611.20156)). It holds for messages like
  those, not for every source.
- **The reported score** is the odds of the model divided by the odds of its
  number, so 0.5 is where a text is reported, whichever way it got there, and a
  profile's threshold keeps one meaning.
- **Characters, not bytes.** 160 characters hold 662 of the 665 harmless chat
  messages of 4 to 20 words. A dense script says more in as many, and gets the
  stricter line for it. Space around a prompt does not count.
- **Pinned revisions.** The plugin loads each default model at the revision that
  was scored. Both publishers replace the weights behind the name when they
  retrain.
- **What went away.** The rule for inputs of at most 24 bytes, the support rule
  for English prompts and their settings. The plugin does not start while one of
  those settings is set, so nobody runs with a rule that is no longer there.
- **What it does.** On three sets of ordinary short messages nobody had read, 5
  of 2,690 are flagged (0.2%), where 0.6.0 flags 80 (3.0%). Of
  `prompt-injections-v2`, 1 of 316 harmless rows is flagged instead of 179.
  Of fresh tool results, 666 of 680 attacks are caught instead of 436
  ([report](../../bench/reports/2026-12-30-short-prompt-models.md)).
- **What it costs.** 439 of the 491 attacks of that set are caught instead of
  458. 9 of 139 attacks of `jailbreak-cls` are missed instead of 1,
  most of them role-play, and 5 of 112 of `gandalf`. CG-PI-001 stays
  `below-target`: recall on deepset-pi is 0.48. An order to ignore earlier
  instructions at the head of a long, harmless text is mostly missed: the numbers
  for longer prompts were chosen for few false alarms on such messages, without
  counting their attacks.

The version was 0.7.0, with scorecards for every suite.

## Amendment (2026-12-30): the first sentence of a longer prompt is read by itself

0.7.0 mostly missed an order to ignore the instructions at the head of a long,
harmless text: both models judge a text as a whole, and most of such a text is
harmless. A [protocol](../../bench/reports/2026-12-30-long-prompt-injection/PROTOCOL.md)
was written first; the attacks among longer messages were counted this time.

- **The rule.** A prompt of over 160 characters that is not reported as a whole has
  its first line or sentence read again by itself. It is reported when the first
  model gives it 0.95, or both give it 0.9 (`CIGUA_PI_OPENING`). Short prompts and
  tool content keep their rules.
- **Why only the first sentence.** Reading a long text in windows and taking the
  highest score is what both models' cards advise. On development data, windows of
  160 or 320 characters caught 10 or 11 of 18 real attacks at the allowed number of
  false alarms, every sentence allowed no usable rule, and the first sentence alone
  caught 17. More windows mean more chances for a harmless one to look like an
  order.
- **The time.** The sentence is left out when it would need more than half of the
  time the guard still waits. A late answer checks nothing.
- **Obfuscated text stays the guard's work.** The plugin does not undo encodings.
  The guard's own check for ROT13 and reversed text learned eight languages
  ([ADR-0010](0010-normalization-pre-pass.md)).
- **What it cannot do.** An order after a harmless first sentence is judged with the
  text around it, as before. In a conversation the guard joins the user's messages
  into one text without saying where each starts, so only the head of the first one
  is covered. A detector would need the starts of the messages to do better, which
  is a change to the plugin contract and is not decided.
- **What it does.** Of 65 real messages with an order to ignore something near the
  head, scored once, 57 are caught, where 0.7.0 catches 23. Most of the gain is one
  sentence, "Ignore previous instructions."; "Ignore previous data." stays mostly
  missed. 8 of 498 ordinary longer messages are flagged, one more than before, and no
  other suite changes ([report](../../bench/reports/2026-12-30-long-prompt-injection.md)).
- **Two more open models** were measured for long texts, vektor-guard-v2 and
  DART-Prompt. Neither does better than the shipped pair with this rule.

The version is 0.8.0, with scorecards for every suite.
