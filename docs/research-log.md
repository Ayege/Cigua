# Research log: training and evaluating the prompt-injection model

Papers found while looking for ways to improve `cigua-models` and its
evaluation, each triaged against an open backlog row. One entry per paper
that was kept: what it claims, how strong the evidence is, and the change
it led to in [backlog-prompts](backlog-prompts.md). Newest search first.

How entries are triaged: does the paper address a backlog row; does it
apply to an encoder classifier (not only to generative models or agents);
how good is the evidence (held-out data, FPR at a fixed recall, adaptive
attacks, seeds, replication); can its data or weights be used (Apache,
MIT, BSD, ODC-BY or CC BY for training; non-commercial or gated for
internal evaluation only, never in published weights, D12).

## Search of 2026-12-07

Four searches, one per gap: false positives, labels, base models and
ensembles; indirect injection and multilingual; multi-turn and adaptive
attacks; distillation, data hygiene and the feedback loop. Each read
arXiv and ACL abstract pages and model or dataset cards, **not full
papers**. Many 2026 entries are single-author preprints without review.
Confidence is about whether the finding transfers to Cigua, not only
whether the paper is right. Nothing here was re-run.

### Findings that changed the plan

1. **Static detection rates say nothing about robustness.** Adaptive
   attacks bypassed twelve published defences, detectors among them.
   Character injection and emoji smuggling evaded six deployed detectors.
   *Change:* a feedback-driven attack tier against Cigua's own detectors
   (P21), and evasion transforms through the guard path (P18).
2. **Pooled splits overstate generalisation.** Leave-one-dataset-out AUC
   was 8 to 16.5 points lower than cross-validation, and a classifier
   could name the source dataset 96.6% of the time. A detector with
   F1 0.98 on its own split flagged a third of external security-adjacent
   benign text. Same-source hard negatives did not fix that.
   *Change:* leave-one-dataset-out reporting, per attack family, with an
   external security slice (P9).
3. **Detectors learn shortcuts: length, position, envelope, refusal
   cues.** Matched negatives with the same envelope, length and tone cut
   false alarms sharply. Counterfactual pairs (same topic and words, the
   intent flipped) are proposed as the main fix for keyword shortcuts.
   *Change:* matched and counterfactual negatives, plus a shortcut audit
   (P8).
4. **Pick the threshold for a target FPR on held-out benign data.** A
   conformal threshold gave finite-sample FPR control. An OR ensemble
   spends each member's FPR budget. Calibrated deferral lets a cheap
   guard decide most inputs and pass only uncertain ones to a costlier
   one.
   *Change:* P11 compares a single max-score threshold and a calibrated
   cascade with today's OR. The cascade is also the latency route
   (B261): the three base models run only on the uncertain band.
5. **Small encoders are enough.** A distilled encoder ran at about 24 ms
   per request on CPU, with per-class rebalancing as the decisive
   ingredient. A 395M label-only encoder matched a much larger
   reasoning guard and coped better with label noise. With the data
   held fixed, DeBERTaV3 beat ModernBERT on classification.
   *Change:* mDeBERTa stays the primary base, mmBERT second, with a
   learning-rate sweep and three seeds (P10).
6. **Session thresholds must come from real long conversations.** A
   threshold tuned on synthetic benign data flagged over 90% of real
   WildChat conversations. A weighted average of per-turn scores
   converges to the per-turn score; peak plus persistence did better.
   *Change:* P20 calibrates on real long sessions, adds a
   peak-and-persistence ablation and an attacker that paces its scores.
7. **Visible injections are harder than hidden ones.** In web pages,
   instructions written as ordinary prose evaded detection more than
   those in comments or hidden fields. Paired clean and attacked pages
   per format are the useful test shape.
   *Change:* a visible-prose class and paired pages per envelope (P8,
   P18).

### Kept papers

**Adaptive attacks and evaluation**

- **The Attacker Moves Second** (Nasr, Carlini, Tramèr et al., USENIX
  Security 2026), <https://arxiv.org/abs/2510.09023>. Search-based
  attacks using detector feedback beat twelve published defences.
  Strong, multi-lab, adaptive attacker. Confidence: high. P21.
- **Bypassing LLM Guardrails** (Hackett et al., Mindgard and Lancaster,
  LLMSec 2025), <https://arxiv.org/abs/2504.11168>. Character injection
  and emoji smuggling evade six detectors, up to 100%. Vendor-affiliated
  authors. Confidence: high for the method. P18; check that ADR-0010's
  normalization covers emoji and tag-character smuggling.
- **When Benchmarks Lie** (Fomin, 2026), <https://arxiv.org/abs/2602.14161>.
  Leave-one-dataset-out AUC is 8 to 16.5 points below pooled CV.
  Probes on decoders, so transfer is inferred. Framework
  `maxf-zn/prompt-mining`, licence unchecked. Confidence: medium-high.
  P9.
- **PIDS-Bench** (Shire and Kim, IEEE Access 2026),
  <https://arxiv.org/abs/2609.15017>. Seven detectors, five seeds, full
  threshold sweep; about a third of external security-adjacent benign
  text is flagged. No data link found. Confidence: high. P9.
- **Confidently Wrong** (Biswas, 2026), <https://arxiv.org/abs/2606.22659>.
  At a frozen 1% FPR threshold, false-negative rates swing from 0.01 to
  0.97 across attack shifts, with high confidence on the misses. Tests
  ProtectAI v2 and Prompt Guard 2. Single author. Confidence: medium.
  P9 and P11 report per attack family.

**Shortcuts and negatives**

- **Prompt-Injection Probes Learn the Conversation, Not Just the
  Injection** (Kale and Vishwanath, 2026),
  <https://arxiv.org/abs/2610.18408>. Position and length alone reach
  0.91 to 0.98 AUROC; matched negatives cut false alarms from 41-80% to
  4-27%, and helped a text-only filter. Confidence: medium. P8.
- **HaloGuard 1.0** (2026), <https://arxiv.org/abs/2607.02079>.
  Counterfactual pairs as the defence against keyword shortcuts and
  over-refusal. Self-reported, architecture unclear. Confidence:
  medium-low. P8.
- **The Refusal-Cue Shortcut in Safety Guard Models** (Feng et al.,
  2026), <https://arxiv.org/abs/2608.03201>. A dataset audit finds a
  label-correlated surface cue that guards learn. Decoder guards.
  Confidence: medium for the audit method. P8 cue-flip test.

**Thresholds, ensembles and cascades**

- **ConformalGuard** (Bista et al., COLM 2026),
  <https://arxiv.org/abs/2610.14365>. A conformal layer on a fixed
  scorer controls FPR (0.040 to 0.008 at a recall cost). Not PI data;
  needs exchangeability. Code `bishnubista/conformalguard-colm-2026`.
  Confidence: medium. P11.
- **Guardrail validation via conformal prediction** (Varghese and
  Lomuscio, NeurIPS 2026 workshop), <https://arxiv.org/abs/2611.37059>.
  Treat a max over several guards as one detector with one threshold.
  CC BY-NC-ND; abstract-level only. Confidence: medium-low. P11.
- **Calibrated Deferral Routing for Cost-Efficient Guardrails** (IBM
  Research, EMNLP 2026 Industry),
  <https://aclanthology.org/2026.emnlp-industry.252/>. 18 guards, 10
  benchmarks; calibration brings ECE under 2.5%, making cheap-first
  deferral reliable. No CPU latency given. Confidence: medium. P11,
  B261.
- **Accuracy and Robustness of Model Cascades Under Data
  Perturbations** (Mitra et al., 2026), <https://arxiv.org/abs/2608.17711>.
  Cascades can fail silently under perturbation. Images only.
  Confidence: low. P11 tests the cascade on obfuscated inputs.

**Base models and distillation**

- **A Reproducible, License-Aware Distillation Recipe for CPU-Deployable
  Safety Classification** (da Cruz Filho et al., 2026),
  <https://arxiv.org/abs/2608.21570>. Students from an 8B teacher on a
  licence-partitioned public mix; encoder at about 24 ms on CPU;
  per-class rebalancing decisive. Confidence: medium. B261.
- **LeanGuard** (Na, 2026), <https://arxiv.org/abs/2606.26686>. A 395M
  encoder matches a reasoning guard, better at strict FPR and under
  label noise; F1 82.90 ± 0.26. Code `ndb796/LeanGuard`, licence not
  stated. Confidence: medium. P10, B281.
- **ModernBERT or DeBERTaV3?** (AACL 2025),
  <https://arxiv.org/abs/2504.08716>. With data fixed, DeBERTaV3 wins
  on classification; ModernBERT is less stable to fine-tune. French,
  not PI. Confidence: medium on direction. P10.

**Multi-turn sessions**

- **Peak + Accumulation** (Corll, 2026), <https://arxiv.org/abs/2602.11247>.
  Weighted averages converge to the per-turn score; peak, persistence
  and category diversity reach 90.8% recall at 1.2% FPR on 10,066
  WildChat sessions. Synthetic attacks, single author. Confidence:
  medium. P20.
- **Does the Unsafe Gradient Survive a Conversation?** (Sheta et al.,
  CCS-LAMPS 2026), <https://arxiv.org/abs/2609.36849>. A threshold
  calibrated on synthetic benign data flags over 90% of real WildChat
  conversations. Confidence: medium. P20.
- **CRA-Bench** (Mishra et al., 2026), <https://arxiv.org/abs/2607.19361>.
  Session risk accumulation with benign twins and leave-one-family-out
  tests. No numbers in the abstract; data licence unverified.
  Confidence: low-medium. P20.
- **Conf-Guard** (Zhang et al., Layer 6, 2026),
  <https://arxiv.org/abs/2611.35088>. Conformal thresholds on a running
  conversation score; void against an adaptive attacker. Code
  `layer6ai-labs/conf_guard`. Confidence: medium. P20.

**Indirect injection**

- **BrowseSafe++** (Chen et al., 2026), <https://arxiv.org/abs/2610.17457>.
  38,675 paired attacked and clean pages in HTML, Markdown,
  accessibility-tree and screenshot form; an adaptive attacker reached
  95.41% success. Likely vendor authors. Confidence: medium. P18.
- **BrowseSafe** (Zhang et al., COLM 2026),
  <https://arxiv.org/abs/2511.20597>. Visible-content injections evade
  about twice as often as hidden ones (search snippet). CC BY-NC-ND.
  Confidence: medium. P8, P18.
- **PromptLocate** (Jia et al., IEEE S&P 2026),
  <https://arxiv.org/abs/2510.12252>. Segment, score and localise the
  injected span; eight adaptive attacks. Code
  `liu00222/Open-Prompt-Injection`. Confidence: medium. P18 span
  scoring.
- **SpanGuard** (Wang et al., 2026), <https://arxiv.org/abs/2610.26013>.
  Block-level localisation in tool output, then a decision per block.
  Under review. Confidence: low. P18.
- **LLMail-Inject** (Abdelnabi et al., EMNLP 2026 Findings),
  <https://arxiv.org/abs/2506.09956>. 208,095 human adaptive attack
  prompts from a public challenge. Dataset
  `microsoft/llmail-inject-challenge`, reported MIT (verify).
  Confidence: medium. P10 hard positives, split by participant.
- **MIPIAD** (Muhtadi and Tazwar, 2026), <https://arxiv.org/abs/2605.07269>.
  English-Bangla indirect injection, machine-translated, no FPR. The
  only multilingual evidence, and weak. Confidence: low. P8 writes
  native German overrides instead.

**Feedback loop**

- **Auditing Training Labels Under Label-Only Backdoors** (Dey and
  Islam, 2026), <https://arxiv.org/abs/2610.13051>. Audit labels in a
  frozen embedding space that never saw them, and judge the filter by
  retraining. Vision only. Confidence: low-medium. B281.

### Datasets to check before use

| Dataset | Licence (as reported) | Possible use |
|---|---|---|
| `microsoft/llmail-inject-challenge` | MIT, verify on the card | Adaptive hard positives; split by participant |
| `nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1` | CC BY 4.0 | Tool-output injections; check size and quality |
| WildJailbreak | ODC-BY, verify | Attack turns for P20 |
| CRA-Bench | unverified | Session benchmark |
| CAPTURE (2505.12368) | unverified | Over-defense evaluation beside NotInject |

### Gaps no paper filled

- Measured ONNX int8 and token-length effects for a PI encoder on CPU:
  measure it (B261).
- A head-to-head of real against synthetic training data for safety
  classifiers.
- Decontamination studies for PI benchmarks.
- Stacking or FPR accumulation for encoder PI ensembles.
- Native-language (not translated) multilingual PI evaluation.
- An attacker that paces per-turn scores to stay under a session
  threshold.
- Label-flip defences inside a guardrail feedback loop.

Worth reading in full next: Chen et al., *Can Indirect Prompt Injection
Attacks Be Detected and Removed?* (ACL 2025,
<https://arxiv.org/abs/2502.16580>, code
`LukeChen-go/indirect-pia-detection`).
