# ADR-0079: Bring your own detector: admission is Cigua's, use is the operator's

- Status: Accepted
- Date: 2026-12-22

## Context

Cigua admits a detector plugin only when it meets the Tier C bar
([ADR-0001](0001-maturity-gate.md)): an Apache-2.0, MIT or BSD licence, a
foundation or established-org steward (or at least 3 maintainers from at least
2 orgs), a release in the last 6 months, a SECURITY.md, an image pinned by
digest with an SBOM and a cosign signature, and `cigua plugin verify` passing.
`plugins/index.yaml` records the result per plugin. Several tools operators
ask for fail the bar:

- Prompt Guard 2 and Llama Guard: weights under the Llama Community License,
  which is not OSI-approved ([ADR-0017](0017-detector-strategy.md)).
- LlamaFirewall and CodeShield: no release since May 2025, Scorecard 5.4,
  Llama-licensed weights ([ADR-0006](0006-runtime-detectors.md)).
- LLM Guard: no release since 0.3.16 (May 2025), repository archived in July
  2026 (ADR-0006).

The plugin contract is open, so nothing stops an operator from running such a
tool behind it. Two things went wrong before this decision:

1. **A swapped model kept the shipped identity.** ml-detectors reads its models
   from `CIGUA_MODEL_{PI,PI2,PI3,TOX,NLI,MT}` (ADR-0006). With another model,
   the plugin still reported `ml-detectors` 0.3.0 or 0.4.0, so `cigua
   coverage`, the protection review and `detector: auto` credited the swapped
   model with the scorecards measured on the default models. An operator who
   set `CIGUA_MODEL_PI` to a gated or weaker model saw CG-PI-001 rated with
   the default model's F1, and `detector: auto` could route to it.
2. **Nothing said which detectors Cigua stands behind.** A plugin that the
   index rejects, or does not list, was rated like any other where it had a
   scorecard, and silently left out of `cigua coverage` where the index did not
   list it.

The feature map listed Prompt Guard 2, Llama Guard, LlamaFirewall and LLM
Guard as plugin sources, as if they were on the way to being shipped.

## Decision

1. **Admission and use are separate.** Admission is Cigua's: a plugin is
   admitted only when `plugins/index.yaml` lists it with status `reference`,
   the plugins Cigua builds, signs, ships and scores. Every other status is
   not admitted: `rejected` failed the bar; `candidate` meets it on paper but
   is not wrapped, built, signed or measured; `test-only` is a fixture
   (toy-detector); `unpublished` has no published, signed image and no
   scorecard (cloud-guardrails, which also sends content out of the cluster).
   "Admitted" has to mean what Cigua stands behind, and it stands behind only
   what it ships and measures; the plugin lifecycle rules (ADR-0019,
   `TestLifecycleProblems`) already treat candidates and test-only plugins as
   not admitted yet. Use is the operator's: any detector may run behind the
   plugin contract. A detector is **bring your own** when the index does not
   list it as `reference`, or when it reports a bring-your-own build (a `byo`
   identifier in its version's build metadata, such as
   `0.4.0+byo.1a2b3c4d`). When no index is found, no plugin counts as
   admitted. Name matching is exact, as it is for scorecards.
2. **What Cigua guarantees for a bring-your-own detector.** The same as for any
   plugin, on the guard's side of the contract:
   - `cigua plugin verify` checks the contract (Describe, ids from the catalog,
     spans, latency budget) and states the admission line.
   - The plugin runs out of process. The guard reaches it over mTLS with its
     identity pinned, or on loopback or a Unix socket (ADR-0046 decision 1).
     A pod labelled `cigua.dev/plugin: detector` gets the chart's plugin
     NetworkPolicy: ingress from the guard and Bench only, no egress.
   - Its output is untrusted input (ADR-0046): bounded sizes, ids it did not
     declare dropped, spans checked, redaction done by the guard, never from
     the plugin's body.
   - Its failure modes are the route's: a timeout, an error or an uninspected
     range applies the profile's `failureModes`.
3. **What Cigua does not guarantee.** Its licence, its maintenance, its
   supply chain (the image is the operator's, not built or signed by Cigua),
   the container's own sandbox outside the chart's NetworkPolicy, and its
   measured quality.
4. **No Cigua scorecard counts for it.** A bring-your-own detector is rated
   only on a scorecard of its exact name and version, never an unversioned one
   or one of another build. Cigua ships scorecards only for what it admits, so
   such a scorecard is the operator's own `cigua bench` run, and coverage
   labels it as the operator's to stand behind. `detector: auto` never picks a
   bring-your-own detector on any other scorecard, and no detector at all on a
   scorecard of another version (the latency and the quality were measured for
   something else). Verdicts carry measured quality on the same rule.
5. **ml-detectors reports a swap.** Any model or ensemble threshold other than
   the measured defaults makes the version `<base>+byo.<8 hex>`, the first 8
   hex digits of the SHA-256 of the sorted `NAME=value` settings, and adds
   "bring your own: ..." to Describe's `upstream`. A setting that is not loaded
   (the translation model without `CIGUA_TRANSLATE=1`) does not count.
   (The third member described here and in item 6 was removed:
   [amendment of 2026-12-28](#amendment-2026-12-28-no-model-of-ciguas-own-and-no-third-member).)
   `CIGUA_MODEL_PI3` has no default: Cigua's own model is not published, so
   it counts as Cigua's (version 0.4.0) only as a local directory. Any other
   value, a Hugging Face id such as `meta-llama/Llama-Prompt-Guard-2-86M`
   included, is a swap. The repository records no digest or file list of
   Cigua's model, so any local directory is taken at its word.
6. **Gated models are never downloaded by default.** With any model other
   than the defaults (a Hugging Face id in `CIGUA_MODEL_PI3` included),
   ml-detectors sets `HF_HUB_OFFLINE=1` unless `CIGUA_ML_ALLOW_DOWNLOAD=1`,
   over an inherited `HF_HUB_OFFLINE=0` too: a bring-your-own model loads
   from the cache or a local directory only. A Hugging Face token in the
   environment is not a consent. The default models are ungated and are
   fetched on a first run without a cache; once cached they load offline,
   unless the operator's environment sets `HF_HUB_OFFLINE` itself. A gated
   model needs the operator's own Hugging Face account, its licence accepted
   on the Hub, and their token: Cigua accepts no licence and holds no token
   for them.
7. **Labelled on every surface, never blocked by default.**
   - `cigua coverage` and its JSON: the row's detector is marked "(bring your
     own)" and `BringYourOwn` holds the reason.
   - The protection review: one `CG-POS-030` finding per bring-your-own
     detector, severity low, naming the reason from the index ("rejected by
     the plugin index: Model weights under the Llama Community License ...").
   - `cigua plugin verify`: an `ADMISSION:` line.
8. **The operator records the choice on the plugins-file entry.**
   `bringYourOwn: "<why>"` on the detector's entry (chart:
   `guard.detectors[].bringYourOwn`) turns `CG-POS-030` into information with
   the reason quoted. It is the smallest shape: the entry is where the
   operator chose the detector, and the field is free text for the review.
9. **A strict switch, off by default.** `SecurityProfile`
   `spec.detectors.source` is `any` (default) or `admitted`. The profile is
   the one policy every stage reads, so the switch lives there:
   - **Guard.** A refused detector gets no traffic, shadows included. The ids
     it would check that no admitted detector checks for the content are
     reported as unchecked (`CoverageGap`), and the detector counts as failed,
     so the route's failure mode applies. A plugin that has not described
     itself yet is refused until it does, since its build is not known.
   - **`cigua coverage`** rates the ids as `not-covered` with "refused: not
     admitted (reason; spec.detectors.source: admitted)".
   - **The protection review** reports, at medium (`CG-POS-028`, setting
     `spec.detectors.source`), each id the profile enables that only a refused
     detector checks.
   - **`cigua plugin verify --profile FILE`** prints the refusal and exits 1.
   - `bringYourOwn` does not lift the refusal.
   - **The guard starts.** It starts without the refused detectors and does
     not refuse to start: a misconfiguration then costs the ids that only they
     check (the failure mode decides: closed blocks, open flags), not all
     traffic, and the review names what is left uncovered.
   - Scans (`cigua scan`, `ci`, `attest scan`) run Scanner plugins, which the
     switch does not cover: it is about detectors.
10. **The feature map follows the index.** Its plugin column has three parts,
    shipped (`reference`), candidates meeting the bar (`candidate`) and
    compared, not admitted (`rejected`). `make maturity-gate` fails when the
    column, or the same table in the design skill, names a rejected plugin
    outside "compared, not admitted" or lists a plugin as shipped that is not
    `reference`. `plugins/index.yaml` gains a `rejected` entry for Llama Guard.

## Consequences

- An operator can still use Prompt Guard 2, Llama Guard, LlamaFirewall or LLM
  Guard, with their own token, licence and image. Cigua says plainly that the
  choice is theirs and why the tool is not admitted, and never shows Cigua's
  numbers for it.
- Teams that may run only vetted components set one field, and every surface
  that reads the profile agrees.
- `detector: auto` picks less often: a detector whose scorecard is for another
  version is no longer picked until it is measured again.
- Admission rests on names and on the plugin's own word. The guard and
  `cigua coverage` look up the name on the plugins-file entry, as they do
  for scorecards; `cigua plugin verify` looks up the name the plugin gives in
  Describe; the version, with its `+byo` mark, is what the plugin reports.
  Cigua's own builds are what the image digest pins; an operator's image
  that reports a reference plugin's name and version is admitted as that
  plugin, and is theirs to answer for.
- Candidates (Presidio, Granite Guardian, NeMo Guardrails), the test-only
  toy detector and unpublished Cigua plugins (cloud-guardrails) are refused
  under `spec.detectors.source: admitted` until they are `reference`.
- The console and the compliance evidence apply the switch and the labels
  with the code `cigua coverage` runs, and the evidence never credits a
  bring-your-own detector ([amendment of 2026-12-23](#amendment-2026-12-23-the-console-and-the-compliance-evidence-apply-admission)).
  Neither asks a plugin what it runs unless told to, so a `+byo` build of
  an admitted plugin is seen only by the guard, `cigua plugin verify`, and
  `cigua coverage` or `cigua compliance` with `--probe` (threat T298).
- `plugins/index.yaml` is read once when the guard starts; a change takes a
  restart.

## Alternatives considered

- **Refuse bring-your-own detectors by default.** That would break the open
  contract and push operators to fork. The operator's choice, labelled
  honestly, is the principle; the strict switch serves those who must refuse.
- **Admit every listed plugin that is not rejected.** That was the first
  draft of decision 1. It let candidates, the test-only toy detector and the
  unpublished cloud-guardrails decide under `spec.detectors.source:
  admitted`, though Cigua ships and measures none of them.
- **Ship wrappers for the rejected tools.** That would make Cigua answer for
  their licence and maintenance. They stay documentation snippets
  (`plugins/README.md`, the detector plugin guide).
- **Refuse to start the guard in admitted mode when a configured detector is
  refused.** Safer on paper, but one wrong entry would take all traffic down;
  the failure mode already applies to exactly the ids left unchecked.
- **A field on the profile per detector for the acknowledgement.** The
  profile says what decides; which detector the operator deployed, and why,
  belongs with the deployment (the plugins file).

## Amendment (2026-12-23): the console and the compliance evidence apply admission

Before this amendment the console rated every profile as `any`, and
compliance evidence counted the ids of every configured plugin the index
listed as passed, a rejected or candidate plugin and a `+byo` build
included. Both now go through the rule `cigua coverage` uses.

1. **One walk, one rating.** `internal/wiring.CoverageFiles.Detectors`
   resolves the plugins file through the plugin index (admission marked,
   shadows left out, a probe's answer taken over the index's version and
   ids) for `cigua coverage`, the operator's review, the console and
   `cigua compliance`. `app.ComputeCoverage` applies the profile's
   `spec.detectors.source` and labels each row; `CoverageRow.Refused` marks
   a row whose only detectors the profile refuses.
2. **The console.** The catalog view (Coverage, a detection's page, the
   Overview's coverage card, the plugins page) is rated with the default
   profile's `spec.detectors.source`, as `cigua coverage` rates the profile
   the guard runs when a route names none; each route's page with its own
   profile's, as `cigua coverage --profile` rates it. A row names its
   detector as `cigua coverage` does, with "(bring your own)" and the
   index's reason, or "refused" and why. On a route whose profile refuses a
   plugin, that plugin serves nothing, though its CiguaPlugin is ready. A
   profile's risks come from `app.ReviewProfileWith`, the review `cigua
   coverage` runs, so an admitted-only profile names each id left with no
   admitted detector (medium). The console does not ask a plugin to
   describe itself (`cigua coverage --probe` does), so it cannot see which
   build runs: under `admitted` it refuses every Detector plugin of the
   plugins file with "it has not described itself, so its build is not
   known", as `cigua coverage` refuses it without `--probe`, and a
   detection's page says so.
3. **The evidence. Decision: a bring-your-own detector is left out, not
   credited as the operator's.** A detection is Cigua's evidence only when
   `app.Uncredited` gives no reason: the detector is a `reference` entry of
   the index, its build is not `+byo`, and no SecurityProfile of `--config`
   refuses it. The evidence is for the deployment, not one route, so a
   detector any profile refuses gives none, as an id any profile disables
   gives none. A detector left out is named in the item's detail with why
   ("not counted as Cigua's evidence (ADR-0079): llamafirewall (bring your
   own: rejected by the plugin index: ...)"), and a control that only it
   would satisfy is a gap ("no detection evidence for CG-PI-001"). Why not
   an item labelled as the operator's:
   - An OSCAL finding has one state per control. `satisfied` says "Cigua
     found the evidence this control asks for". Credited as the operator's,
     a control would read `satisfied` on a detector Cigua does not ship,
     sign or score, and the label would sit only in an observation an
     assessor has to open. Left out, `satisfied` keeps one meaning, the gap
     says what Cigua could not evidence, and the detail shows what the
     deployment runs instead; the operator brings their own evidence for it
     to the assessor. That is ADR-0018 item 4: no green without evidence.
   - A failing item (`passed: false`) for the detector was rejected too: it
     would make a gap of every control its ids touch, also those an admitted
     detector covers.
4. **What the evidence cannot see.** `cigua compliance report` and
   `compliance cards` gain `--probe`, which asks each detector of the
   plugins file to describe itself, as `cigua coverage --probe` does: the
   answered version and ids are credited, and a `+byo` build is left out.
   Without it a detector is taken at the index's version and ids, a `+byo`
   build of an admitted plugin is not seen, and the item's detail says so.
   Under an admitted-only profile no detector plugin is credited without
   `--probe`, since coverage refuses a detector whose build it does not
   know.
5. **Scanners stay outside the switch.** Until this amendment coverage, the
   review and `detector: auto` refused a Scanner plugin under `admitted`
   too, though decision 9 says the switch is about detectors and the guard
   never refuses one. A source now carries its plugin's kind, and
   `app.Switched` is the one rule that says the switch covers detectors
   only: `app.Refusal` (coverage, the review, `detector: auto`, the console,
   the evidence) and `cigua plugin verify --profile` ask it, and the guard
   refuses only detectors. A Scanner plugin Cigua does not admit (the
   modelscan, picklescan and betterleaks wrappers, `unpublished`; fickling,
   `candidate`) is still labelled bring your own with the index's reason and
   rated only on a scorecard of its exact build, but no profile refuses it:
   its ids are rated on it, and the review reports no id "with no admitted
   detector" for an id that only it checks, since nothing refuses that
   scanner and the scan runs it. Compliance evidence still never credits it
   (item 3); a reference scanner of the plugins file, which cannot be asked,
   is credited under `admitted` as coverage rates it. `cigua plugin verify
   --kind extractor --profile` labels an Extractor plugin and does not
   refuse it, as the guard does not.

Tests: `TestCoverageAppliesTheDefaultProfilesDetectorSource`,
`TestRouteAppliesItsProfilesDetectorSource`,
`TestPagesLabelBringYourOwnAndRefusedDetectors`,
`TestConsoleCoverageAgreesWithCoverageCommand`,
`TestConsoleRouteCoverageAgreesWithCoverageCommand`,
`TestDetectionCreditsOnlyAdmittedDetectors`, `TestUncredited`,
`TestComplianceDoesNotCreditBringYourOwnDetectors`; for scanners,
`TestAdmittedOnlyNeverRefusesAScanner`, `TestCoverageSourcesCarryTheirKind`,
`TestDetectionNeverRefusesAScanner` and `TestAdmissionLine`.

## Amendment (2026-12-28): no model of Cigua's own, and no third member

Cigua trains and ships no model of its own
([ADR-0017](0017-detector-strategy.md#amendment-2026-12-28-cigua-trains-no-model)).
ml-detectors runs two third-party prompt-injection models, and the third
member of its ensemble, `CIGUA_MODEL_PI3`, is removed with its threshold and
with the rule that a local directory there is Cigua's own model.

- **Bringing a model is replacing one.** `CIGUA_MODEL_{PI,PI2,TOX,NLI,MT}`
  each name a member, and any value other than the default makes the build
  `<version>+byo.<8 hex>`, a local directory included. A neutral third slot
  was rejected: its only default use was Cigua's own model, an extra member of
  an OR ensemble can only add false alarms, which is the ensemble's weak side,
  and no combination with one is measured. Who needs three members can run a
  second detector plugin beside this one, with `minDetectors` where they want
  a quorum.
- **A setting that is gone is an error, not a no-op.** With `CIGUA_MODEL_PI3`
  or `CIGUA_PI3_THRESHOLD` set, the plugin logs what changed and exits with
  code 2 before it loads anything. An operator who relied on that member would
  otherwise run a smaller ensemble than they configured and not know it.
- **One version line.** The plugin reports one version for its defaults. It
  was 0.3.0 without the third member and 0.4.0 with it; 0.4.0 is not used
  again, so no scorecard of the removed configuration can count for another.

Tests: `test_main_refuses_the_removed_third_member`,
`test_a_swapped_setting_is_a_bring_your_own_build`.
