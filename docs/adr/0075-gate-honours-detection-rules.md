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
raise `failOn` for all of them, or `--no-fail`.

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
   build gate.
4. **What a rule takes out is said.** The finding stays in every output. The
   scan, the CI log, the GitHub summary and the MCP tool list what was taken
   out and by which rule. The attestation carries the ids under `waived`.
5. **A rule excuses findings only.** A scanner that failed and a custom rule's
   violation still fail the gate.

## Consequences

- **Behaviour change.** A profile that already had `flag`, `allow` or
  `enabled: false` for a `CG-SC-...` id now passes where it failed. The output
  says so. The default and example profiles have no such rule.
- Whoever can edit the profile in a repository can take a finding out of its
  gate. They could already raise `failOn`. Where that matters, keep the profile
  outside the scanned repository, or require review of the file.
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
