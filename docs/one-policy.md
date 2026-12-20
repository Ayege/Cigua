# One profile at every stage

One `SecurityProfile` file drives `cigua scan`, `cigua ci`, admission and the
runtime guard. This page says what each field does at each stage, and where
the stages differ. `TestOneProfileEveryStage`
(`cmd/cigua/one_policy_test.go`) gives nine profiles and the same planted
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
| no rule | `defaultAction` | fails at or above `failOn` | refused |

A rule never hides a finding from a scan. The finding stays in the table, the
SARIF and the OCSF output, and a line under them names the rule:

```text
Not failing the gate, by a rule of the profile:
  - medium CG-SC-010 at .mcp.json (agent-config): rule flag
```

## Where the stages differ

| Field | Guard | Files | Why |
|---|---|---|---|
| `failOn` | not used | the lowest severity that fails | A file finding has a severity. A detection in traffic has a score, which `threshold` decides on |
| `action: block` on a finding below `failOn` | blocks | does not fail | `failOn` is the floor for files. To fail on a lower one, lower `failOn`, or add a [custom rule](guides/02-scan-in-ci.md#5-add-a-custom-rule) |
| `defaultAction` | acts on every id without a rule | not used | `defaultAction: flag` is how a guard starts in watch mode. It must not open the build gate with it |
| `threshold`, `minDetectors`, `detector` | decide whether a detection counts | not used | A file scanner reports a finding or does not |
| `failureModes` | decides when a detector fails | not used: a scanner that fails always fails the gate | A scan can be repeated, a live request cannot |
| A rule with `action: redact` | changes the text | fails | A gate does not edit a file |

Two more things to know:

- **The ids differ by stage.** The scanners report supply-chain ids
  (`CG-SC-...`), and the guard's detectors report the others. No id is
  reported by both today, so one profile can hold both sets without either
  changing the other. The [detection catalog](reference/detections.md) lists
  all ids.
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
all nine.
