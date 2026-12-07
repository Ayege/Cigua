# ADR-0017: Detector strategy: measured, published, and improvable

- Status: Accepted (amends the "no detector models of our own" principle in
  the maturity plan)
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
