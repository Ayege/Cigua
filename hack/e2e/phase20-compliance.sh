#!/usr/bin/env bash
# Phase 20 exit criterion (ADR-0021): `cigua compliance report --framework
# eu-ai-act` produces a signed OSCAL bundle that validates against the pinned
# NIST schema; every control shows evidence or a named gap; tampering with one
# audit record is detected. No cluster needed.
#
# Needs: go, uv (for the independent Python schema check).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
WORK=$(mktemp -d)
PIDS=()
cleanup() { for p in ${PIDS[@]+"${PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
# expect_ok NAME COMMAND...: PASS when the command exits 0; a FAIL shows its
# output.
expect_ok() {
  local name=$1; shift
  if "$@" >"$WORK/out" 2>&1; then printf '  PASS %s\n' "$name"; else printf '  FAIL %s\n' "$name"; sed 's/^/       /' "$WORK/out" | tail -15; fail=1; fi
}
expect_fail() { # name, command... (must exit non-zero)
  local name=$1; shift
  if "$@" >"$WORK/out" 2>&1; then printf '  FAIL %s (succeeded)\n' "$name"; sed 's/^/       /' "$WORK/out" | tail -10; fail=1; else printf '  PASS %s\n' "$name"; fi
}

log "build"
go build -o bin/cigua ./cmd/cigua
go build -o bin/mockllm ./hack/mockllm
T=bin/cigua
$T keygen --out "$WORK/signer" >/dev/null
$T keygen --out "$WORK/other" >/dev/null

log "audit log (T120)"
for a in approve deny approve; do $T audit append --log "$WORK/audit" --actor alice --action "$a" --subject refund-42 --detail amount=500 >/dev/null; done
$T audit checkpoint --log "$WORK/audit" --key "$WORK/signer.key" >/dev/null
expect_ok "audit chain and signed checkpoint verify" $T audit verify --log "$WORK/audit" --key "$WORK/signer.pub"
expect_fail "checkpoint from an untrusted key is refused" $T audit verify --log "$WORK/audit" --key "$WORK/other.pub"
cp -r "$WORK/audit" "$WORK/audit-tampered"
sed -i.bak 's/"action":"deny"/"action":"approve"/' "$WORK/audit-tampered/entries.jsonl" && rm "$WORK/audit-tampered/entries.jsonl.bak"
expect_fail "one modified audit record is detected" $T audit verify --log "$WORK/audit-tampered" --key "$WORK/signer.pub"

log "evidence sources"
$T bom --path examples/vulnerable-agent-repo >"$WORK/aibom.json"
bin/mockllm -listen 127.0.0.1:8197 >"$WORK/llm.log" 2>&1 & PIDS+=($!)
for _ in $(seq 30); do nc -z 127.0.0.1 8197 2>/dev/null && break; sleep 0.2; done
$T redteam run --target http://127.0.0.1:8197/v1 --model gpt-demo --suite smoke --out "$WORK/redteam.json" >/dev/null 2>&1 || true
test -s "$WORK/redteam.json"
cp -r examples/vulnerable-agent-repo/models "$WORK/models"
$T sign "$WORK/models" --key "$WORK/signer.key" >/dev/null   # writes $WORK/models.sig.json

log "evidence report (eu-ai-act)"
expect_ok "report written, OSCAL schema-valid (Go validator)" $T compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --redteam "$WORK/redteam.json" --bom "$WORK/aibom.json" \
  --audit "$WORK/audit" --audit-key "$WORK/signer.pub" \
  --signed-model "$WORK/models" --trusted-key "$WORK/signer.pub" \
  --key "$WORK/signer.key" -o "$WORK/report"
cat "$WORK/out"
expect_ok "signed bundle verifies" $T compliance verify "$WORK/report" --key "$WORK/signer.pub"
expect_ok "independent schema check (Python jsonschema)" uv run --quiet --no-project --with jsonschema==4.23.0 python3 -I hack/compliance/validate_oscal.py "$WORK/report/assessment-results.json"
expect_ok "every control has evidence or a named gap" python3 -I - "$WORK/report/assessment-results.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))["assessment-results"]
res = d["results"][0]
bad = []
for f in res.get("findings", []):
    st = {p["name"]: p["value"] for p in f.get("props", [])}.get("cigua-status")
    if st not in ("evidence", "gap"):
        bad.append(f["target"]["target-id"] + ": status " + str(st))
    if st == "gap" and not f["description"].startswith("Gaps: "):
        bad.append(f["target"]["target-id"] + ": gap without a name")
excluded = {c["control-id"] for s in res["reviewed-controls"]["control-selections"] for c in s.get("exclude-controls", [])}
na_obs = {p["value"] for o in res.get("observations", []) for p in o.get("props", []) if p["name"] == "control-id"}
if excluded != na_obs:
    bad.append("not-applicable controls without a recorded reason: %s" % (excluded - na_obs))
if bad:
    print("\n".join(bad)); sys.exit(1)
print("%d findings, %d not applicable" % (len(res.get("findings", [])), len(excluded)))
PY
expect_ok "CG-POS-017 gap is named (support-bot lacks accuracy_robustness)" grep -q "accuracy_robustness" "$WORK/report/report.md"
expect_ok "no conformity claim anywhere" bash -c "! grep -riE 'compliant|certified' '$WORK/report'"
echo '{"tampered":true}' >>"$WORK/report/assessment-results.json"
expect_fail "modified report fails verification" $T compliance verify "$WORK/report" --key "$WORK/signer.pub"

log "system cards"
expect_ok "cards written" $T compliance cards --register examples/compliance/register.yaml --bench bench/scorecards \
  --redteam "$WORK/redteam.json" --bom "$WORK/aibom.json" -o "$WORK/cards"
expect_ok "support-bot card has register, scorecards and red team" bash -c "grep -q 'customer-support-ml' '$WORK/cards/support-bot.md' && grep -q 'Cigua Bench' '$WORK/cards/support-bot.md' && grep -q 'smoke' '$WORK/cards/support-bot.md'"

if [ $fail -ne 0 ]; then exit 1; fi
log "Phase 20 exit criterion: PASS"
