#!/usr/bin/env bash
# Tests docs/guides/06-inventory-and-posture.md: runs its commands in order and
# checks the output the guide shows. Steps 1-5, 7 and 8 use an empty intel
# cache so the output does not depend on the machine. Step 6 needs network
# (api.osv.dev); offline, it is skipped with a message.
source "$(dirname "$0")/lib.sh"

EMPTY="$WORK/no-intel"; mkdir -p "$EMPTY"
V=examples/vulnerable-agent-repo

step "1. inventory"
run_expect 0 ./bin/cigua inventory --path "$V" --intel-dir "$EMPTY"
contains "mcp_server  github          .mcp.json#github        filesystem  [secrets_in_config=true transport=stdio]"
contains "model       classifier.pkl  models/classifier.pkl   filesystem  []"
contains "skill       pdf-helper      skills/pdf-helper       filesystem  [trust=unknown]"
contains "8 assets"
contains "cigua does not read them: source code files (1);"

step "2. inventory as JSON"
run_expect 0 bash -c "./bin/cigua inventory --format json --path $V --intel-dir $EMPTY | grep -A9 '\"Kind\": \"model\"'"
contains '"Name": "classifier.pkl",'
contains '"Digest": "sha256:d85f11d3b14c58d436e648dc17066b3f50bb66e9e7a11295a2942ec19a29d5ea",'
contains '"signed": "false"'

step "3. AI-BOM"
./bin/cigua bom --path "$V" --intel-dir "$EMPTY" >"$WORK/ai-bom.json"
run_expect 0 bash -c "grep -E '\"(specVersion|type)\"' $WORK/ai-bom.json | sort | uniq -c"
contains '1   "specVersion": "1.7",'
contains '5       "type": "application"'
contains '3       "type": "file"'
contains '1       "type": "machine-learning-model"'
grep -q '"aggregate": "incomplete"' "$WORK/ai-bom.json" && grep -q '"cigua:not_read"' "$WORK/ai-bom.json" || fail "the AI-BOM does not say what was not read"

step "4. posture"
run_expect 0 ./bin/cigua posture --path "$V" --intel-dir "$EMPTY"
contains "high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration"
contains "medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP"
contains "medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature"
contains 'medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")'
contains "8 assets, 4 posture findings"
contains "note: no threat-intel cache"
contains "cigua does not read them: source code files (1);"

step "5. trust a reviewed skill"
run_expect 0 ./bin/cigua posture --path examples/clean-agent-repo --trust-store "$WORK/trust.json" --intel-dir "$EMPTY"
contains 'CG-POS-007  skills/release-notes  posture  agent skill release-notes is not trusted (state "unknown")'
contains "6 assets, 1 posture findings"
run_expect 0 ./bin/cigua skill evaluate --store "$WORK/trust.json" examples/clean-agent-repo/skills/release-notes
contains "No findings."
contains "skill release-notes sha256:409305b01c86: trusted (scan passed)"
run_expect 0 ./bin/cigua posture --path examples/clean-agent-repo --trust-store "$WORK/trust.json" --intel-dir "$EMPTY"
contains "6 assets, 0 posture findings"
run_expect 1 ./bin/cigua skill evaluate --store "$WORK/trust-bad.json" "$V/skills/pdf-helper"
contains "revoked (scan failed: 3 finding(s))"

step "6. threat intel"
INTEL="$WORK/intel"
if ./bin/cigua intel sync --dir "$INTEL" --path "$V" --timeout 120s >"$WORK/sync.log" 2>&1; then
  OUT="$(head -3 "$WORK/sync.log")"; printf '%s\n' "$OUT"
  contains "packages checked;"
  contains "advisories cached in"
  mkdir -p "$WORK/app"
  printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' >"$WORK/app/requirements.txt"
  run_expect 0 ./bin/cigua posture --path "$WORK/app" --intel-dir "$INTEL"
  contains "CG-POS-012  requirements.txt#transformers  posture  PyPI transformers 4.30.0 has"
  contains "CG-POS-012  requirements.txt#litellm       posture  PyPI litellm 1.82.7 has"
  contains "CG-POS-013  requirements.txt#litellm       posture  PyPI package litellm is reported malicious (MAL-2026-2144)"
  contains "2 assets, 3 posture findings"
  lacks "requests"
  run_expect 0 ./bin/cigua intel list --dir "$INTEL" --package litellm --malicious
  contains "MAL-2026-2144  critical  MALICIOUS  PyPI:litellm  Malicious code in litellm (PyPI)"
else
  cat "$WORK/sync.log"
  echo "SKIP step 6: intel sync failed (offline?)"
fi

step "7. gate"
run_expect 1 ./bin/cigua posture --path "$V" --fail-on high --intel-dir "$EMPTY"
contains "8 assets, 4 posture findings"

step "8. PolicyReports"
run_expect 0 ./bin/cigua posture --path "$V" --intel-dir "$EMPTY" --policyreport "$WORK/policyreport.yaml"
contains "PolicyReports written to $WORK/policyreport.yaml"
run_expect 0 head -16 "$WORK/policyreport.yaml"
contains "apiVersion: wgpolicyk8s.io/v1alpha2"
contains "kind: ClusterPolicyReport"
contains "  name: cigua-ai-posture"
contains "  policy: CG-POS-003"
contains "    remediation: Move secrets to a secret store and reference them."
contains "  rule: Plaintext secrets in AI workload configuration"

pass
