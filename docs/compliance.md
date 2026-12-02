# Governance, risk and compliance (Phase 20)

Thureon turns what it already produces into evidence for auditors and risk
teams: detections, Thureon Bench scorecards, red-team reports, AI-BOMs,
posture results, runtime policy and a tamper-evident audit log. It never
certifies anything. Every control shows **evidence**, a **named gap** or
**not-applicable** with a reason. The design is in
[ADR-0021](adr/0021-oscal-compliance-evidence.md).

> Reports are not a certification, an audit opinion or a statement of
> conformity. A qualified assessor must review the evidence and the scope.

## Frameworks

```sh
thureon compliance frameworks            # list frameworks
thureon compliance frameworks --controls # and every control
```

| Id | Framework |
|---|---|
| `owasp-llm-2025` | OWASP Top 10 for LLM Applications 2025 |
| `owasp-agentic` | OWASP Top 10 for Agentic Applications |
| `mitre-atlas` | MITRE ATLAS techniques referenced by the detection catalog |
| `nist-ai-rmf` | NIST AI RMF 1.0 |
| `nist-ai-600-1` | NIST AI 600-1 Generative AI profile |
| `iso-42001` | ISO/IEC 42001:2023 Annex A |
| `eu-ai-act` | EU AI Act (Arts. 5, 9–15, 50, 53, 55) |
| `soc2` | SOC 2 Trust Services Criteria, AI-relevant subset |

Controls live in [`catalog/controls.yaml`](../catalog/controls.yaml). A
control's detection ids are derived from the tags and categories in
`catalog/detections.yaml`, and a drift test fails the build when a detection
id maps to no control.

## Evidence

| Kind | Source | Flag |
|---|---|---|
| detection | built-in rules, posture and agent-policy rules, the CLI's reference scanners, and the plugins in the deployment's plugins file (resolved through `plugins/index.yaml`); ids a SecurityProfile disables do not count | `--plugins`, `--plugin-index`, `--config` |
| policy | SecurityProfiles, AgentPolicies (tool rules, human approvals, A2A peers), GatewayPolicy token budgets | `--config` |
| scorecard | Thureon Bench scorecards (ids with at least one true positive) | `--bench` |
| redteam | `thureon redteam run --out` reports; a failed gate is a gap | `--redteam` |
| aibom | CycloneDX AI-BOM (`thureon bom`) | `--bom` |
| register | AIAssets with `spec.register`; every entry complete | `--register` |
| posture | posture rules on the registered assets, including `TH-POS-017` | `--register` |
| audit | a verified audit log with a signed checkpoint | `--audit`, `--audit-key` |
| signing | verified model signatures and DSSE attestations | `--signed-model`, `--attestation`, `--trusted-key` |

Evidence records ids, counts, file paths and SHA-256 digests, never prompts,
findings' content or model data.

## Evidence report

```sh
thureon keygen --out signer
thureon compliance report --framework eu-ai-act \
  --register register.yaml --config guard-config/ --plugins plugins.yaml \
  --bench bench/scorecards --redteam redteam-report.json --bom aibom.json \
  --audit audit/ --audit-key signer.pub \
  --key signer.key -o out/eu-ai-act
thureon compliance verify out/eu-ai-act --key signer.pub
```

| File | Content |
|---|---|
| `assessment-results.json` | OSCAL 1.1.3 assessment-results, validated against the vendored NIST schema before it is written |
| `assessment-results.intoto.json` | DSSE-signed in-toto statement over the OSCAL file (predicate `https://thureon.dev/attestation/compliance/v1`) |
| `report.md` | the same results for people |

Without `-o`, the Markdown summary goes to stdout. `--fail-on-gap` exits 1
when any control has a gap (for CI).

How statuses map to OSCAL: `evidence` is a finding with objective state
`satisfied` (reason `pass`); `gap` is `not-satisfied` (reason `fail`) with
each gap in the description; `not-applicable` controls are in
`exclude-controls` with an observation giving the reason. Every finding has a
`thureon-status` property. In this output `satisfied` means Thureon found the
evidence, not that an assessor concluded anything.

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

Posture rule `TH-POS-017` reports a missing field, an expired approval, a
system in the prohibited tier (critical), or a control its tier requires:

| Tier | Required controls |
|---|---|
| high | `risk_management`, `data_governance`, `logging`, `transparency`, `human_oversight`, `accuracy_robustness` |
| limited | `transparency` |
| gpai | `technical_documentation` |
| gpai-systemic | `technical_documentation`, `adversarial_testing`, `incident_reporting`, `cybersecurity` |

## System cards

```sh
thureon compliance cards --register register.yaml --bom aibom.json \
  --bench bench/scorecards --redteam redteam-report.json -o cards/
```

One Markdown and one JSON card per registered system: register fields,
AI-BOM components, Bench results, red-team campaigns, open posture findings,
and the documentation gaps.

## Audit log

```sh
thureon audit append --log audit/ --actor alice --action approve --subject refund-42 --detail amount=500
thureon audit checkpoint --log audit/ --key signer.key
thureon audit verify --log audit/ --key signer.pub
```

Each entry hashes its sequence number, the previous entry's hash and the
record. A checkpoint signs the chain head. `audit verify` detects a modified,
inserted, reordered or deleted entry, a rewritten chain (the checkpoint no
longer matches) and a checkpoint from an untrusted key.

| Store | Guarantee |
|---|---|
| File (`entries.jsonl`, `checkpoints.jsonl`, mode 0600) | tampering before the last checkpoint is detected. **Residual:** truncation after the last checkpoint is not detectable from the file alone; keep a copy of the last checkpoint elsewhere or use a WORM store |
| WORM object store (`ObjectStore` interface, e.g. S3 Object Lock in compliance mode) | entries and checkpoints cannot be overwritten or deleted within the retention period (default 400 days) |

The audit log is not yet written automatically by the guard or the approval
API; `thureon audit append` is the interface for CI and scripts today.

## Try it

```sh
hack/e2e/phase20-compliance.sh
```
