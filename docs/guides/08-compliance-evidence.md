# Produce compliance evidence

Auditors and risk teams ask what protects your AI systems and how you know.
In this guide you turn what Cigua already records into a signed evidence
report for the EU AI Act: policies, detector scorecards, an AI-BOM, an AI
system register and a tamper-evident audit log. You check the signature,
make Cigua fail a CI job when a control has a gap, write system cards, and
see tampering get caught.

> **Note:** A Cigua report lists **evidence and named gaps**. It is not a
> certification, an audit opinion or a statement of conformity. A qualified
> assessor reviews the evidence and its scope. Cigua never says "compliant".

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 15 minutes
>
> **You need:** A clone of the repository and `make build` run once. No network, Docker or cluster
>
> **You'll learn:**
> - how to write and verify a signed OSCAL evidence report
> - how to close a gap and gate CI on gaps
> - how the audit log detects tampering

All commands run from the repository root. They write to one scratch
directory, so set it once in your shell:

```sh
export D=/tmp/cigua-evidence
mkdir -p $D
```

## 1. List the frameworks

```sh
./bin/cigua compliance frameworks
```

You should see:

```
owasp-llm-2025  OWASP Top 10 for LLM Applications                   2025                                                      10 controls
owasp-llm-2026  OWASP Top 10 for LLM Applications                   2026                                                      10 controls
owasp-agentic   OWASP Top 10 for Agentic Applications               2026                                                      8 controls
mitre-atlas     MITRE ATLAS                                         2026.11 (techniques referenced by the detection catalog)  27 controls
nist-ai-rmf     NIST AI Risk Management Framework                   AI RMF 1.0 (AI 100-1)                                     9 controls
nist-ai-600-1   NIST AI RMF Generative AI Profile                   NIST AI 600-1                                             5 controls
iso-42001       ISO/IEC 42001 AI management system (Annex A)        2023                                                      6 controls
eu-ai-act       EU Artificial Intelligence Act                      Regulation (EU) 2024/1689                                 11 controls
soc2            SOC 2 Trust Services Criteria (AI-relevant subset)  2017 (revised points of focus 2022)                       6 controls
```

The first column is the id you pass to `--framework`. Add `--controls` to
see every control and how many detections serve it:

```sh
./bin/cigua compliance frameworks --controls
```

```
owasp-llm-2025              OWASP Top 10 for LLM Applications                                                        2025                                                      10 controls
  owasp-llm-01              LLM01:2025 Prompt injection                                                              13 detection(s)
  owasp-llm-02              LLM02:2025 Sensitive information disclosure                                              10 detection(s)
...
```

## 2. Create a signing key

The report and the audit log are signed so that nobody can edit them
unnoticed. Create an ECDSA P-256 key pair:

```sh
./bin/cigua keygen --out $D/signer
```

You should see:

```
wrote /tmp/cigua-evidence/signer.key (keep secret) and /tmp/cigua-evidence/signer.pub
```

Keep `signer.key` private. Give `signer.pub` to whoever verifies your
evidence. The key works with cosign and Kyverno too.

## 3. Start an audit log

Record-keeping (EU AI Act Art. 12) needs a log of who did what. In
production the guard writes this log for every approval, grant and
quarantine (`cigua-guard -audit-log`). Here you add two records by hand,
then sign a checkpoint over them:

```sh
./bin/cigua audit append --log $D/audit --actor alice --action approve --subject refund-42 --detail amount=500
./bin/cigua audit append --log $D/audit --actor bob --action quarantine --subject spiffe://acme.dev/ns/support/bot-7 --detail reason=exfil-attempt
./bin/cigua audit checkpoint --log $D/audit --key $D/signer.key
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

You should see:

```
appended entry 1 (a98e5eb6b0260677)
appended entry 2 (27be141152bc63c0)
signed checkpoint at entry 2 (27be141152bc63c0)
OK /tmp/cigua-evidence/audit: 2 entries, 1 signed checkpoint(s), signed up to entry 2
```

Your hashes differ, because each entry includes its time. Every entry hashes
the one before it, so the log is a chain. The checkpoint signs the head of
the chain.

## 4. Write the first evidence report

Point Cigua at the evidence you have and ask for the EU AI Act:

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

You should see:

```
eu-ai-act: 3 evidence, 5 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

What each input proves:

| Flag | Evidence |
|---|---|
| `--register` | Your AI system register: owner, purpose, risk tier, approval and controls per system |
| `--config` | SecurityProfiles and AgentPolicies: the rules the guard enforces, including human approvals |
| `--plugins` | Which detectors the deployment runs |
| `--bench` | Bench scorecards: how well those detectors are measured |
| `--audit`, `--audit-key` | The verified audit log from step 3 |
| `--key` | Signs the report |

The output directory holds three files:

| File | For |
|---|---|
| `assessment-results.json` | Machines: OSCAL 1.1.3, checked against the NIST schema before it is written |
| `assessment-results.intoto.json` | Verifiers: a DSSE-signed in-toto statement over the OSCAL file |
| `report.md` | People: the same results as a table |

Open `$D/eu-ai-act/report.md`. Each control is **evidence**, **gap** or
**not-applicable**, and each gap says exactly what is missing:

```
| eu-ai-act-art-9 | Art. 9 Risk management system | gap | posture: CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness [examples/compliance/register.yaml]; no redteam evidence |
| eu-ai-act-art-10 | Art. 10 Data and data governance | gap | no detection evidence for CG-DLP-003 |
| eu-ai-act-art-11 | Art. 11 Technical documentation | gap | no aibom evidence |
| eu-ai-act-art-12 | Art. 12 Record-keeping (automatic event logs) | evidence | 1 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | gap | no aibom evidence |
| eu-ai-act-art-14 | Art. 14 Human oversight | evidence | 2 evidence item(s) |
...
```

The Art. 9 gap is real and deliberate: the example register marks
`support-bot` as high risk but leaves out the `accuracy_robustness` control
that the tier requires. Fix gaps like this in your register or your
deployment, never by hiding them.

## 5. Close a gap with an AI-BOM

Art. 11 and Art. 13 need an inventory of the AI components. Write a
CycloneDX AI-BOM and add it to the report. Here the example agent repository
stands in for your system:

```sh
./bin/cigua bom --path examples/clean-agent-repo > $D/aibom.json
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --key $D/signer.key -o $D/eu-ai-act
```

You should see two more controls with evidence:

```
eu-ai-act: 5 evidence, 3 gap, 3 not applicable -> /tmp/cigua-evidence/eu-ai-act/assessment-results.json (OSCAL 1.1.3, schema-valid)
signed -> /tmp/cigua-evidence/eu-ai-act/assessment-results.intoto.json
```

```
| eu-ai-act-art-11 | Art. 11 Technical documentation | evidence | 2 evidence item(s) |
| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | evidence | 2 evidence item(s) |
```

The other inputs work the same way: `--redteam` takes a
`cigua redteam run --out` report ([red teaming guide](05-red-team.md)), and
`--signed-model` takes a model signed with `cigua sign`.

## 6. Verify the report

Whoever receives the report checks it with your public key:

```sh
./bin/cigua compliance verify $D/eu-ai-act --key $D/signer.pub
```

You should see:

```
OK /tmp/cigua-evidence/eu-ai-act: signature, digest and OSCAL 1.1.3 schema verified (framework eu-ai-act: 5 evidence, 3 gap, 3 not applicable)
```

![Terminal: the evidence report is written, signed and verified, and the three remaining gaps are listed](../assets/guides/08-report.png)

Now see what happens if someone turns a gap into a pass. Edit a copy of the
report:

```sh
cp -r $D/eu-ai-act $D/tampered
sed -i.bak 's/"not-satisfied"/"satisfied"/' $D/tampered/assessment-results.json
./bin/cigua compliance verify $D/tampered --key $D/signer.pub
```

You should see:

```
FAIL /tmp/cigua-evidence/tampered: assessment-results.json was modified after signing (digest mismatch)
```

The command exits with code 1.

## 7. Fail a CI job when a control has a gap

Add `--fail-on-gap` to make the report a gate. Without `-o`, the Markdown
report goes to standard output:

```sh
./bin/cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom $D/aibom.json \
  --audit $D/audit --audit-key $D/signer.pub \
  --fail-on-gap > $D/ci-report.md
echo "exit code: $?"
```

You should see:

```
exit code: 1
```

`$D/ci-report.md` starts with the disclaimer and the counts:

```
# Evidence report: EU Artificial Intelligence Act (Regulation (EU) 2024/1689)

> This report lists evidence collected by Cigua and the gaps it found. It is not a certification, an audit opinion or a statement of conformity with any framework or law. A qualified assessor must review the evidence and the scope.
...
| evidence | 5 |
| gap | 3 |
| not-applicable | 3 |
```

Publish the file as a CI artifact so reviewers see which gap failed the job.

## 8. Write system cards

A system card describes one AI system for the people who own, approve or
use it. Write one per system in the register:

```sh
./bin/cigua compliance cards --register examples/compliance/register.yaml \
  --bom $D/aibom.json --bench bench/scorecards -o $D/cards
```

You should see:

```
2 system card(s) written to /tmp/cigua-evidence/cards
```

`$D/cards` holds a Markdown and a JSON card for `support-bot` and for
`code-review-agent`. Each card has the register fields, AI-BOM components,
Bench results, red-team campaigns, open posture findings and documentation
gaps. The end of `support-bot.md`:

```
## Red teaming

No campaign.

## Open posture findings

- CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness

## Documentation gaps

- no red-team campaign
```

## 9. Catch a tampered audit record

Change Alice's approval from 500 to 5000, as someone covering their tracks
might:

```sh
sed -i.bak 's/"amount":"500"/"amount":"5000"/' $D/audit/entries.jsonl
./bin/cigua audit verify --log $D/audit --key $D/signer.pub
```

You should see:

```
FAIL /tmp/cigua-evidence/audit:
  - entry 1 was modified (hash mismatch)
```

`audit verify` also catches inserted, reordered and deleted entries, a
rewritten chain and a checkpoint signed by a key you don't trust.

> **Warning:** In a local file, entries added after the last checkpoint can
> be cut off without a trace. In production, store the log on S3 Object Lock
> (`--log s3://...`) or anchor checkpoints in a transparency log (`--rekor`).
> See [Audit log](../compliance.md#audit-log).

## Clean up

```sh
rm -rf /tmp/cigua-evidence
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `flag provided but not defined: -o` from `cigua bom` | `bom` writes to standard output. Redirect it: `cigua bom --path DIR > aibom.json` |
| Art. 12 shows `no audit evidence` | Pass both `--audit` and `--audit-key` |
| Art. 12 shows `audit log has N entries but no valid signed checkpoint` | Sign a checkpoint first: `cigua audit checkpoint --log DIR --key signer.key`. An unsigned log is not evidence |
| `compliance verify` fails with `digest mismatch` | The OSCAL file changed after signing. Write the report again with `--key` |
| `compliance verify` fails on the signature | You passed the wrong public key. Use the `.pub` that matches the `.key` that signed |
| Every detection control is a gap | Pass `--plugins` with your deployment's plugins file, and `--config` with your profiles. Detections a profile disables don't count |

## What you learned

- A Cigua evidence report maps each control to evidence, a named gap or a
  reason it doesn't apply. It is signed, schema-valid OSCAL, not a claim of
  conformity.
- You close gaps by adding real evidence (`--bom`, `--redteam`, a complete
  register), and `--fail-on-gap` turns the report into a CI gate.
- The audit log and the report both detect tampering with your public key.

## Next steps

- See the same report and audit log in the web console: [Use the web console](07-console.md).
- Keep the threat data behind your posture evidence fresh:
  [Keep threat intel current](09-keep-threat-intel-current.md).
- Reference: [Governance, risk and compliance](../compliance.md) covers every
  evidence kind, the register fields, the tier rules and audit log storage.
- Design: [ADR-0021](../adr/0021-oscal-compliance-evidence.md).
