# ADR-0075: The scan gate honours the profile's detection rules

- Status: Accepted
- Date: 2026-12-20

## Context

One `SecurityProfile` is meant to drive the CLI, CI, admission and the guard.
No test gave one profile to all of them. The first one that did found a
difference: the guard followed a rule such as
`{id: CG-PI-001, action: flag}`, but the gate behind `cigua scan`, `cigua ci`
and `cigua attest scan` looked at `failOn` only. A rule for a file finding
(`{id: CG-SC-010, action: flag}`, or `enabled: false`) was accepted, did
nothing, and said nothing. The only way to let one known finding pass was to
raise `failOn` for all of them, which does not work for a critical one, or
`--no-fail`.

## Decision

1. **A rule written for the id decides.** A finding at or above `failOn` does
   not fail the gate when the profile's rule for its id is disabled, or its
   action is `allow` or `flag`. `redact`, `require_approval` and `block` leave
   it in the gate. This is in `policies/rego/cigua/ci.rego`, which every file
   stage uses.
2. **`failOn` stays the floor.** `action: block` does not pull a lower finding
   into the gate. Many profiles hold `block` rules meant for traffic, and
   `failOn` says in one place how strict a build is.
3. **`defaultAction` does not reach files.** A guard is started with
   `defaultAction: flag` to watch before it blocks. That must not open the
   build gate. A rule that writes no `action`, as one that only sets a
   `threshold`, holds the default action, so it takes nothing out either. The
   profile keeps whether the action was written (`DetectionRule.ActionSet`),
   because the policy cannot tell the two apart afterwards.
4. **Rules do not reach the scan of a live endpoint.** garak reports under the
   ids that the guard uses for traffic, and the example profile
   `default.yaml` flags two of them (`CG-TOX-001`, `CG-TOP-001`). Watching an id in traffic does not say
   that a model may ship with that weakness. Only a scan of files (kind `path`)
   follows the rules, so another kind of target is on the strict side.
5. **What a rule takes out is said.** The finding stays in every output. The
   scan, the CI log, the GitHub summary and the decision on a skill say what
   was taken out and by which rule. The attestation carries the ids under
   `waived`.
6. **A rule excuses findings only.** A scanner that failed and a custom rule's
   violation still fail the gate.

## Consequences

- **Behaviour change.** A profile that already had `flag`, `allow` or
  `enabled: false` for a `CG-SC-...` id now passes where it failed. The output
  says so. The default and example profiles have no such rule.
- **Whoever can edit the profile can take any finding out of the gate.** Before,
  raising `failOn` let everything up to high pass, and a critical finding still
  failed. Now one line lets it pass. A pull request that carries both a bad
  model and the rule for it passes a job that reads the profile from the pull
  request. Keep the profile outside the scanned repository, or require a
  second person's review of the file (threat T279).
- A cluster policy can refuse an attestation with `waived` ids. Cigua's own
  admission policy does not.
- `docs/one-policy.md` lists the differences that stay, and
  `TestOneProfileEveryStage` holds the rest together.

## Alternatives

- **Document that rules are for traffic only.** Less work, but it would make
  "one policy" untrue, and a setting that is accepted and ignored is worse
  than one that is refused.
- **Let every rule override `failOn`, both ways.** Symmetric, but a profile
  with `block` rules for traffic would start failing builds on low findings
  when the two id sets meet.

## Amendment (2026-12-22): a rule can write the severity of its id (B673)

A rule may carry `severity` (`info`, `low`, `medium`, `high`, `critical`). In
the file gate (`cigua scan`, `ci`, `attest scan` and the worker's scan, which
share `ci.rego`) the finding counts at the higher of that severity and the
one its scanner gave it, so `{id: CG-SC-011, severity: medium}` in a profile
that fails on medium fails the scan for a model file that no scanner read,
which is low by default. It only raises. A severity below the scanner's
changes nothing, because a lowered finding would pass the gate with no
waiver to report (`passed: true` and no `waived` key in the attestation);
accepting a finding is `action: flag` or `allow`, which says so in every
output (point 3). `failOn` is still the floor and still says in one place how
strict a build is: a raised finding that stays below it passes. Nothing in
point 2 changes: `action: block` does not pull a lower finding into the gate;
only a severity the profile writes does, and only for the ids it names. The
rule is disabled or `flag`ged as before, and a scan of a live endpoint ignores
it (point 4).

Where the severity shows: the gate's own lines (the reasons that fail the scan
and the "Not failing the gate" lines) name the severity the finding counted at.
The findings table, SARIF and the stored findings keep the scanner's severity,
since that is what the scanner found; a profile's word about how strict to be
does not rewrite the evidence.
