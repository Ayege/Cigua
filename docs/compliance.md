# Governance, risk and compliance (Phase 20)

Cigua turns what it already produces into evidence for auditors and risk
teams: detections, Cigua Bench scorecards, red-team reports, AI-BOMs,
posture results, runtime policy and a tamper-evident audit log. It never
certifies anything. Every control shows **evidence**, a **named gap** or
**not-applicable** with a reason. The design is in
[ADR-0021](adr/0021-oscal-compliance-evidence.md).

> Reports are not a certification, an audit opinion or a statement of
> conformity. A qualified assessor must review the evidence and the scope.

## Frameworks

```sh
cigua compliance frameworks            # list frameworks
cigua compliance frameworks --controls # and every control
```

| Id | Framework |
|---|---|
| `owasp-llm-2025` | OWASP Top 10 for LLM Applications 2025 |
| `owasp-llm-2026` | OWASP Top 10 for LLM Applications 2026 (published 2026-08-03) |
| `owasp-agentic` | OWASP Top 10 for Agentic Applications |
| `mitre-atlas` | MITRE ATLAS techniques referenced by the detection catalog, as of ATLAS 2026.11, including the older `AML.T0011.001`, `AML.T0011.003`, `AML.T0068`, `AML.T0077` and `AML.T0080.000` (B225). `atlas-t0056` and `atlas-t0057` are deprecated (ATLAS 2026.10 moved them to `AML.T0085.003` and `AML.T0085.002`): OSCAL marks them with `deprecated` and `replaced-by` props, and they go in the next minor release |
| `nist-ai-rmf` | NIST AI RMF 1.0 |
| `nist-ai-600-1` | NIST AI 600-1 Generative AI profile |
| `iso-42001` | ISO/IEC 42001:2023 Annex A |
| `eu-ai-act` | EU AI Act (Arts. 5, 9–15, 50, 53, 55) |
| `soc2` | SOC 2 Trust Services Criteria, AI-relevant subset |

Controls live in [`catalog/controls.yaml`](../catalog/controls.yaml). A
control's detection ids are derived from the tags and categories in
`catalog/detections.yaml`, and a drift test fails the build when a detection
id maps to no control. Both OWASP LLM editions are reported: pick
`owasp-llm-2025` to compare with earlier reports and `owasp-llm-2026` for
the current list (same risks, renumbered; see
[catalog/README.md](../catalog/README.md)).

## Evidence

| Kind | Source | Flag |
|---|---|---|
| detection | built-in rules, posture and agent-policy rules, the CLI's reference scanners, and the plugins in the deployment's plugins file (resolved through `plugins/index.yaml`); ids a SecurityProfile disables do not count, and only a detector Cigua admits counts (below) | `--plugins`, `--plugin-index`, `--config`, `--probe` |
| policy | SecurityProfiles, AgentPolicies (tool rules, human approvals, A2A peers), GatewayPolicy token budgets | `--config` |
| scorecard | Cigua Bench scorecards (ids with at least one true positive) | `--bench` |
| redteam | `cigua redteam run --out` reports; a failed gate is a gap | `--redteam` |
| aibom | CycloneDX AI-BOM (`cigua bom`) | `--bom` |
| register | AIAssets with `spec.register`; every entry complete | `--register` |
| posture | posture rules on the registered assets, including `CG-POS-017` | `--register` |
| audit | a verified audit log with a signed checkpoint | `--audit`, `--audit-key` |
| signing | verified model signatures and DSSE attestations | `--signed-model`, `--attestation`, `--trusted-key` |

Evidence records ids, counts, file paths and SHA-256 digests, never prompts,
findings' content or model data.

A detector gives detection evidence only when Cigua admits it and no
SecurityProfile of `--config` refuses it, the rule `cigua coverage` applies
([ADR-0079](adr/0079-bring-your-own-detector.md)): it is a `reference` entry
of the plugin index, its build is not `+byo`, and no profile with
`spec.detectors.source: admitted` refuses it. A bring-your-own detector (a
rejected or unlisted plugin, a swapped model) is not credited as anyone's:
the item's detail names it and says why, and a control only it would
satisfy is a gap; bring the operator's own evidence for it to the assessor.
Without `--probe` a plugin is taken at the index's version and ids, so a
`+byo` build of an admitted plugin is not seen (the detail says so), and an
admitted-only profile refuses every Detector plugin, since its build is not
known. A Scanner plugin is outside `spec.detectors.source`: an admitted one
counts under any profile, and a bring-your-own one never does.
`--probe` asks each detector of `--plugins` to describe itself, as `cigua
coverage --probe` does.

## Evidence report

```sh
cigua keygen --out signer
cigua compliance report --framework eu-ai-act \
  --register register.yaml --config guard-config/ --plugins plugins.yaml \
  --bench bench/scorecards --redteam redteam-report.json --bom aibom.json \
  --audit audit/ --audit-key signer.pub \
  --key signer.key -o out/eu-ai-act
cigua compliance verify out/eu-ai-act --key signer.pub
```

| File | Content |
|---|---|
| `assessment-results.json` | OSCAL 1.1.3 assessment-results, validated against the vendored NIST schema before it is written |
| `assessment-results.intoto.json` | DSSE-signed in-toto statement over the OSCAL file (predicate `https://cigua.dev/attestation/compliance/v1`) |
| `report.md` | the same results for people |

Without `-o`, the Markdown summary goes to stdout. `--fail-on-gap` exits 1
when any control has a gap (for CI).

How statuses map to OSCAL: `evidence` is a finding with objective state
`satisfied` (reason `pass`); `gap` is `not-satisfied` (reason `fail`) with
each gap in the description; `not-applicable` controls are in
`exclude-controls` with an observation giving the reason. Every finding has a
`cigua-status` property. In this output `satisfied` means Cigua found the
evidence, not that an assessor concluded anything.

Identifiers (`uuid`) are version 4 UUIDs whose bits come from SHA-256 of the
framework, the report time and the item, so the same input gives the same
identifiers, and the report builds under strict FIPS mode
([ADR-0038 amendment](adr/0038-api-versions-and-compatibility.md#amendment-2026-12-10-strict-fips-mode-b37)).
Reports made before 2026-12-10 used UUIDv5 (SHA-1), so a rebuilt report has
new identifiers.

## AI system register

Add `spec.register` to an `AIAsset` (example:
[examples/compliance/register.yaml](../examples/compliance/register.yaml)).
The operator keeps it across inventory runs.

| Field | Meaning |
|---|---|
| `owner`, `purpose` | who is accountable and what the system is for |
| `riskTier` | `prohibited`, `high`, `limited`, `minimal`, `gpai`, `gpai-systemic` (EU AI Act categories) |
| `dataCategories` | data the system handles |
| `approval` | `approvedBy`, `approvedAt`, `expires` |
| `controls` | control measures in place |

Posture rule `CG-POS-017` reports a missing field, an expired approval, a
system in the prohibited tier (critical), or a control its tier requires:

| Tier | Required controls |
|---|---|
| high | `risk_management`, `data_governance`, `logging`, `transparency`, `human_oversight`, `accuracy_robustness` |
| limited | `transparency` |
| gpai | `technical_documentation` |
| gpai-systemic | `technical_documentation`, `adversarial_testing`, `incident_reporting`, `cybersecurity` |

## System cards

```sh
cigua compliance cards --register register.yaml --bom aibom.json \
  --bench bench/scorecards --redteam redteam-report.json -o cards/
```

One Markdown and one JSON card per registered system: register fields,
AI-BOM components, Bench results, red-team campaigns, open posture findings,
and the documentation gaps.

## Audit log

```sh
cigua audit append --log audit/ --actor alice --action approve --subject refund-42 --detail amount=500
cigua audit checkpoint --log audit/ --key signer.key [--rekor https://rekor.example]
cigua audit verify --log audit/ --key signer.pub [--rekor https://rekor.example --rekor-key rekor.pub]

# The same commands on S3 Object Lock (credentials from AWS_* variables):
cigua audit verify --log 's3://audit-bucket/cigua/prod/guard-0?region=eu-west-1' --key signer.pub
```

Each entry hashes its sequence number, the previous entry's hash and the
record. A checkpoint signs the chain head. `audit verify` detects a modified,
inserted, reordered or deleted entry, a rewritten chain (the checkpoint no
longer matches) and a checkpoint from an untrusted key.

| Store | Guarantee |
|---|---|
| File (`entries.jsonl`, `checkpoints.jsonl`, mode 0600) | tampering before the last checkpoint is detected. **Residual:** truncation after the last checkpoint is not detectable from the file alone; keep a copy of the last checkpoint elsewhere or use a WORM store |
| S3 Object Lock in compliance mode (`s3://BUCKET/PREFIX?region=R[&endpoint=URL][&path-style=true][&retention=DAYS]`) | every entry, checkpoint and receipt is its own object, written once with a conditional write (`If-None-Match: *`), a SHA-256 checksum and a retention date; the bucket refuses to overwrite or delete it before then, whoever asks. Requests are SigV4-signed with the shared signer; no AWS SDK. Truncation is not possible within the retention period |
| Transparency log (`--rekor URL`) | each signed checkpoint is also recorded in Rekor as a `hashedrekord` entry; the receipt (log index, inclusion proof, signed entry timestamp) is stored next to the checkpoint and verified offline: RFC 6962 inclusion proof, and the timestamp with `--rekor-key`. With `--rekor`, `audit verify` requires a valid receipt for every checkpoint. Rewriting history then needs the signing key **and** a change to an append-only public log |

**The guard writes the audit log.** `cigua-guard -audit-log LOCATION` records
every approval, grant and quarantine (a change that cannot be recorded is
refused), and every quarantine the guard releases when its `until` passes
(`agent.release` by `cigua-guard` with `cause: expired`, written by the
replica that released it; B82), and every hand-made `AgentQuarantine` its
owner deletes before its end (`cause: deleted`, with the resource in `by`,
written by each replica that applied it; B343). `agent.release` means no quarantine of the agent is left: while another entry (a hand-made `AgentQuarantine`, a runtime or playbook entry) still names it, the end of one is `agent.quarantine.end` with `still_held_by` (`unknown` when the store could not be read, and then no `agent.release` follows when it can be read again: the guard does not look back), and so is a manual release of the runtime entry (B560). When two ends of one agent are handled together, the last records the release, or, when another replica ended that one in the store, the earlier one's record is followed by the release. A change that fails after its record gets a
second record: `<action>.refused` when it was refused, so nothing changed,
and `<action>.unknown` when the store failed in a way that may have made it
(a timeout after the write reached the store); read the record's state
before you act on an `.unknown` (B91). On S3 each pod writes its own chain under `PREFIX/<pod name>/`
(`POD_NAME`, else the host name), so replicas never race for a sequence
number and per-pod logs ship straight to WORM storage. With
`-audit-key signer.key` the guard signs a checkpoint every
`-audit-checkpoint-every` (default 5 minutes) when the log grew, and with
`-rekor URL` anchors it.

**In the chart** `guard.auditLog` turns it on (B216). Each pod keeps its own
chain, so replicas never race; a pod that a rollout replaces leaves its
chain behind and its successor starts a new one. Verify each chain on its own
([all of them](#verify-every-pods-chain)).

| Value | What the guard gets |
|---|---|
| `location: s3://BUCKET/PREFIX?region=R` and `credentialsSecret` | `-audit-log` as given; the guard writes under `PREFIX/<pod name>/`. The Secret holds `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and optionally `AWS_SESSION_TOKEN` |
| `volume` (a PersistentVolumeClaim; ReadWriteMany with more than one replica) | `-audit-log=/var/lib/cigua/audit/<pod name>`, the volume written as the image user (`fsGroup: 65532`) |
| `keySecret` (key `key`: the private key from `cigua keygen`), `checkpointEvery` | `-audit-key`, `-audit-checkpoint-every` (default 5m) |
| `rekor` | `-rekor`; needs `keySecret` |

```sh
kubectl -n cigua-system create secret generic cigua-audit-key --from-file=key=signer.key
helm upgrade cigua deploy/helm/cigua --reuse-values --set guard.auditLog.keySecret=cigua-audit-key \
  --set guard.auditLog.location='s3://audit-bucket/cigua/prod?region=eu-west-1' \
  --set guard.auditLog.credentialsSecret=cigua-audit-s3
cigua audit verify --log 's3://audit-bucket/cigua/prod/<pod name>?region=eu-west-1' --key signer.pub
```

### Verify every pod's chain

No command reads the chains together, so run one `cigua audit verify` per pod
prefix, those of replaced pods included. Save this as a script and run it
with `sh` where the volume is mounted (or with the S3 lines instead, and the
`AWS_*` variables set):

```sh
#!/bin/sh
# A volume has one directory per pod.
chains=$(ls -d /var/lib/cigua/audit/cigua-guard-*)
# S3 has one prefix per pod. Use these two lines instead:
# base=s3://audit-bucket/cigua/prod
# chains=$(aws s3 ls "$base/" | awk -v base="$base" '$1 == "PRE" {sub("/$", "", $2); print base "/" $2 "?region=eu-west-1"}')
status=0
set -f # the ? of an S3 location is not a file pattern
[ -n "$chains" ] || status=1
for chain in $chains; do
  out=$(cigua audit verify --log "$chain" --key signer.pub) || status=1
  printf '%s\n' "$out"
  case $out in *": 0 entries,"*) status=1 ;; esac
done
exit $status
```

It exits 1 when a chain fails, when it finds no chain, and when a chain has
no entry: `audit verify` answers `OK` with `0 entries` for a location that
does not exist, so a wrong path must not pass. Read two things in the output:

- `signed up to entry N`: entries after `N` have no signed checkpoint yet.
  Without `guard.auditLog.keySecret` there are none at all (`N` is 0), and
  the check covers only that each chain is consistent with itself, which
  someone who can write the log can rebuild.
- the list of chains: a chain removed as a whole leaves nothing to fail, so
  compare the list with the one of the previous run.

If the chart runs with `guard.auditLog.rekor`, add `--rekor URL` (and
`--rekor-key FILE`) to the `verify` line.

Set `location` or `volume`, not both; a directory `location` is refused
because the guard's root filesystem is read-only. Without `keySecret` the
log has no signed checkpoints, so anyone who can write it can rewrite the
whole chain: set a key. S3 and Rekor are reached on port 443, which the
guard's NetworkPolicy allows while `guard.networkPolicy.apiServerTo` is
empty; when you narrow it, add them to `guard.networkPolicy.egressTo`.

## Try it

```sh
hack/e2e/phase20-compliance.sh
```
