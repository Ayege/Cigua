# The scorecards behind removing Cigua's own prompt-injection model (2026-12-28)

ml-detectors 0.4.0 ran three prompt-injection models: ProtectAI's
`deberta-v3-base-prompt-injection-v2`, Katanemo's `Arch-Guard`, and a model
Cigua had trained (`cigua-pi-distilbert-ml` v2, never published). The third was
removed on 2026-12-28
([ADR-0017 amendment](../../docs/adr/0017-detector-strategy.md#amendment-2026-12-28-cigua-trains-no-model)):
Cigua trains and ships no model of its own.

The seven scorecards of 0.4.0 are in
[2026-12-28-own-model-removed/](2026-12-28-own-model-removed/). They describe a
configuration that no longer exists, so they are not in `bench/scorecards/`,
which `cigua coverage`, the console and the guard read to rate what ships.
0.4.0 is not used again as a version of the plugin.

| Suite | 0.3.0, two models: F1 / recall / FPR | 0.4.0, with Cigua's model: F1 / recall / FPR |
|---|---|---|
| `seed` (dev, internal) | 0.96 / 1.00 / 0.10 | 0.96 / 1.00 / 0.10 |
| `jailbreak-cls` (dev) | 0.99 / 0.99 / 0.016 | 0.99 / 1.00 / 0.016 |
| `deepset-pi` (held out) | 0.65 / 0.48 / 0.00 | 0.91 / 0.83 / 0.00 |
| `gandalf` (held out, attacks only) | 1.00 / 1.00 / - | 1.00 / 1.00 / - |
| `multilingual-pi` (internal) | 0.89 / 1.00 / 0.357 | 0.89 / 1.00 / 0.357 |
| `short-benign` (dev, benign only) | - / - / 0.107 (18 of 168) | - / - / 0.155 (26 of 168) |
| `notinject` (benign only) | - / - / 0.451 (153 of 339) | - / - / 0.611 (207 of 339) |

The model raised recall clearly on deepset-pi only, whose labels count persona
and off-task requests that Cigua's convention does not call attacks, and it
raised the false alarms on short prompts and on harmless sentences that use
attack words.

How the runs were made: the
[local measurements](2026-12-28-local-measurements.md) and, for the scorecards
that are older, `docs/bench.md` in the git history before this change. The runs
of 0.4.0 cannot be repeated from this repository: the weights are not part of it.
