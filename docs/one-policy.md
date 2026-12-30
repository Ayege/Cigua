# One profile at every stage

One `SecurityProfile` file drives `cigua scan`, `cigua ci`, admission and the
runtime guard. This page says what each field does at each stage, and where
the stages differ. `TestOneProfileEveryStage`
(`cmd/cigua/one_policy_test.go`) gives ten profiles and the same planted
content to all of them and compares the answers.

## A rule for a detection

A rule under `spec.detections` means the same everywhere: what the guard lets
through unchanged passes the gate, and what it stops or changes does not.

| Rule for the id | Guard, on traffic | `scan` and `ci`, on files | `attest scan`, then `admit` |
|---|---|---|---|
| `action: block` | blocked | fails at or above `failOn` | refused |
| `action: require_approval` | held for a person | fails at or above `failOn` | refused |
| `action: redact` | the match is removed | fails at or above `failOn` | refused |
| `action: flag` | passes, recorded | passes; the output says the rule took it out | admitted; the attestation names the id |
| `action: allow` | passes | the same | the same |
| `enabled: false` | not looked at | the same | the same |
| no rule, or a rule that writes no `action` | `defaultAction` | fails at or above `failOn` | refused |

`cigua skill evaluate` uses the same gate. A skill that passes because of a
rule is trusted, and the reason in the trust store names the id.

A rule never hides a finding from a scan. The finding stays in the table, the
SARIF and the OCSF output, and a line under the table names the rule:

```text
Not failing the gate (a rule of the profile, the baseline, an exception or --new-since):
  - medium CG-SC-010 at .mcp.json (agent-config): rule flag
```

The SARIF and OCSF files do not mark such a finding. A tool that reads them,
GitHub code scanning for one, applies its own rules to it.

## Where the stages differ

| Field | Guard | Files | Why |
|---|---|---|---|
| `failOn` | not used | the lowest severity that fails | A file finding has a severity. A detection in traffic has a score, which `threshold` decides on |
| `action: block` on a finding below `failOn` | blocks | does not fail | `failOn` is the floor for files. To fail on a lower one, lower `failOn`, write a `severity` for its id, or add a [custom rule](guides/02-scan-in-ci.md#5-add-a-custom-rule) |
| `severity` | not used | the severity the id's findings count at when it is higher than the scanner's (it never lowers one) | A file finding has a severity, and a profile can raise one that is low by default, such as `CG-SC-011` (a model file that no scanner read), to the level it fails on: `{id: CG-SC-011, severity: medium}` in `examples/profiles/strict.yaml`. `failOn` still decides what fails. The gate's own lines name the severity counted; the findings table and SARIF keep the scanner's ([ADR-0075](adr/0075-gate-honours-detection-rules.md), amendment) |
| `defaultAction` | acts on every id without a rule | not used | `defaultAction: flag` is how a guard starts in watch mode. It must not open the build gate with it, so a rule that sets only a `threshold` does not either |
| `threshold`, `minDetectors`, `detector` | decide whether a detection counts | not used | A file scanner reports a finding or does not |
| `failureModes` | decides when a detector fails | not used: a scanner that fails always fails the gate | A scan can be repeated, a live request cannot |
| `detectors.source` | `admitted` sends a bring-your-own detector (not a `reference` plugin of the plugin index, or a `+byo` build) no traffic, and the ids only it checks take the failure mode; `any` (default) runs it, labelled | not used: scans run Scanner plugins, which the field does not cover | It says which detectors decide traffic ([ADR-0079](adr/0079-bring-your-own-detector.md)). `cigua coverage`, `cigua plugin verify --profile`, the operator's review and the console read it too and say "refused: not admitted"; compliance evidence credits no detector a profile refuses. It covers detectors only (`app.Switched`): a bring-your-own Scanner or Extractor plugin is labelled on every surface and never refused |
| A rule with `action: redact` | changes the text | fails | A gate does not edit a file |

More to know:

- **The ids differ by stage.** The scanners of files report supply-chain ids
  (`CG-SC-...`), and the guard's detectors report the others, so one profile
  can hold both sets without either changing the other. The
  [detection catalog](reference/detections.md) lists all ids.
- **A baseline, exceptions and `--new-since` are for the CLI and CI only.**
  `--baseline`, `--exceptions` and `--new-since` of `cigua scan` and
  `cigua ci` (and the `baseline`, `exceptions`, `new-since` and `new-only`
  inputs of the GitHub Action) take findings out of the gate by file, owner
  and date, and say so under the table like a rule does, in the same list. They
  are no part of the profile: the guard, `attest scan` and `admit` read none of
  them, so a signed scan result does not depend on what a team accepted in a
  file. See [turn the gate on in an existing
  repository](guides/02-scan-in-ci.md#10-turn-the-gate-on-in-an-existing-repository).
- **A scan of a live endpoint follows no rule.** `cigua scan --kind endpoint`
  runs an attack tool (garak) against a model and reports under the guard's
  ids, `CG-PI-001` or `CG-TOX-001`. A rule that only watches those in traffic
  does not excuse a model that fails the attack: `failOn` alone decides.
- **The MCP server's `cigua_scan_path` reads no profile.** It scans with the
  built-in one, which fails on high and has no rules.
- **An unknown id in a rule is accepted everywhere and does nothing.** Check
  the spelling against the catalog.

## Admission in the cluster

`cigua admit` runs the same admission policy as a check before the cluster.
In the cluster, Kyverno verifies the attestation and reads its `passed` field.
Both see the result of the profile that `cigua attest scan` ran with; they
read no profile of their own. The attestation holds the profile's name,
`failOn`, and under `waived` the ids that a rule took out of the gate, so a
cluster policy can refuse those too.

The test covers `attest scan` and `admit`. The same step on a Kubernetes
cluster is covered by `hack/e2e/phase3-admission.sh` with one profile, not with
all ten.
