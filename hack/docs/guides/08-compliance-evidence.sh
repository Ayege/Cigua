#!/usr/bin/env bash
# Tests docs/guides/08-compliance-evidence.md: runs its commands in order and
# checks the output the guide shows.
source "$(dirname "$0")/lib.sh"
D="$WORK/cigua-evidence"
mkdir -p "$D"

step "1. list the frameworks"
run_expect 0 cigua compliance frameworks
contains "eu-ai-act       EU Artificial Intelligence Act"
contains "11 controls"
run_expect 0 cigua compliance frameworks --controls
contains "owasp-llm-01              LLM01:2025 Prompt injection"

step "2. create a signing key"
run_expect 0 cigua keygen --out "$D/signer"
contains "signer.key (keep secret) and"

step "3. start an audit log"
run_expect 0 cigua audit append --log "$D/audit" --actor alice --action approve --subject refund-42 --detail amount=500
contains "appended entry 1"
run_expect 0 cigua audit append --log "$D/audit" --actor bob --action quarantine --subject spiffe://acme.dev/ns/support/bot-7 --detail reason=exfil-attempt
contains "appended entry 2"
run_expect 0 cigua audit checkpoint --log "$D/audit" --key "$D/signer.key"
contains "signed checkpoint at entry 2"
run_expect 0 cigua audit verify --log "$D/audit" --key "$D/signer.pub"
contains "2 entries, 1 signed checkpoint(s), signed up to entry 2"

step "4. write the first evidence report"
run_expect 0 cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards \
  --audit "$D/audit" --audit-key "$D/signer.pub" \
  --key "$D/signer.key" -o "$D/eu-ai-act"
contains "eu-ai-act: 3 evidence, 5 gap, 3 not applicable"
contains "(OSCAL 1.1.3, schema-valid)"
contains "eu-ai-act/assessment-results.intoto.json"
for f in assessment-results.json assessment-results.intoto.json report.md; do
  [ -s "$D/eu-ai-act/$f" ] || fail "missing $f"
done
OUT="$(cat "$D/eu-ai-act/report.md")"
contains "It is not a certification, an audit opinion or a statement of conformity"
contains "| eu-ai-act-art-9 | Art. 9 Risk management system | gap | posture: CG-POS-017 AI system support-bot (risk tier high) lacks required controls: accuracy_robustness"
contains "| eu-ai-act-art-11 | Art. 11 Technical documentation | gap | no aibom evidence |"
contains "| eu-ai-act-art-12 | Art. 12 Record-keeping (automatic event logs) | evidence | 1 evidence item(s) |"

step "5. close a gap with an AI-BOM"
cigua bom --path examples/clean-agent-repo > "$D/aibom.json"
grep -q '"bomFormat": "CycloneDX"' "$D/aibom.json" || fail "aibom.json is not CycloneDX"
run_expect 0 cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom "$D/aibom.json" \
  --audit "$D/audit" --audit-key "$D/signer.pub" \
  --key "$D/signer.key" -o "$D/eu-ai-act"
contains "eu-ai-act: 5 evidence, 3 gap, 3 not applicable"
OUT="$(grep -E 'art-11 |art-13 ' "$D/eu-ai-act/report.md")"
contains "| eu-ai-act-art-11 | Art. 11 Technical documentation | evidence | 2 evidence item(s) |"
contains "| eu-ai-act-art-13 | Art. 13 Transparency and information to deployers | evidence | 2 evidence item(s) |"

step "6. verify the report, then a tampered copy"
run_expect 0 cigua compliance verify "$D/eu-ai-act" --key "$D/signer.pub"
contains "signature, digest and OSCAL 1.1.3 schema verified (framework eu-ai-act: 5 evidence, 3 gap, 3 not applicable)"
cp -r "$D/eu-ai-act" "$D/tampered"
sed -i.bak 's/"not-satisfied"/"satisfied"/' "$D/tampered/assessment-results.json"
run_expect 1 cigua compliance verify "$D/tampered" --key "$D/signer.pub"
contains "assessment-results.json was modified after signing (digest mismatch)"

step "7. gate CI on gaps"
set +e
cigua compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --bom "$D/aibom.json" \
  --audit "$D/audit" --audit-key "$D/signer.pub" \
  --fail-on-gap > "$D/ci-report.md"
rc=$?
set -e
[ "$rc" = 1 ] || fail "--fail-on-gap exited $rc, want 1"
OUT="$(cat "$D/ci-report.md")"
contains "# Evidence report: EU Artificial Intelligence Act"
contains "| gap | 3 |"

step "8. write system cards"
run_expect 0 cigua compliance cards --register examples/compliance/register.yaml \
  --bom "$D/aibom.json" --bench bench/scorecards -o "$D/cards"
contains "2 system card(s) written to"
for f in support-bot.md support-bot.json code-review-agent.md code-review-agent.json; do
  [ -s "$D/cards/$f" ] || fail "missing card $f"
done
OUT="$(cat "$D/cards/support-bot.md")"
contains "# System card: support-bot 1.4"
contains "| Risk tier (EU AI Act) | high |"

step "9. detect a tampered audit record"
sed -i.bak 's/"amount":"500"/"amount":"5000"/' "$D/audit/entries.jsonl"
run_expect 1 cigua audit verify --log "$D/audit" --key "$D/signer.pub"
contains "entry 1 was modified (hash mismatch)"

pass
