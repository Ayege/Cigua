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
  ([bench](../bench.md#the-short-input-rule)).
- **One model alone is a suspicion, not nothing.** It scores 0.49: under the
  default floor, over the session floor, so probing with short prompts still
  adds to a session's risk.
- **What it does not do.** It does not reach the 1% target (6.5% on prompts
  written after the rule was fixed), changes nothing for messages of 25 bytes
  or more, and gives an attacker the short attacks that one model misses.

The version is 0.5.0, with scorecards for every suite. Tests:
`test_a_short_input_needs_both_models`, `test_short_is_counted_in_bytes`,
`test_padding_a_short_input_does_not_hide_it`, `TestShortCheckIsShortAndNew`.
