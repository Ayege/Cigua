#!/usr/bin/env bash
# Tests docs/guides/02-scan-in-ci.md: runs its commands in order and checks
# the output the guide shows. The guide uses /tmp/my-agent; this test uses
# a private directory instead. Step 8 (pre-commit) runs when pre-commit or
# uvx is installed and is skipped otherwise.
source "$(dirname "$0")/lib.sh"
D="$WORK/my-agent"

step "1. create a sample repository"
mkdir -p "$D"
cat > "$D/.mcp.json" <<'EOF'
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]
    }
  }
}
EOF

step "2. run the CI scan"
run_expect 0 ./bin/cigua ci "$D" --sarif "$D/cigua.sarif"
contains "| profile default | plugins built-in | fail on high"
contains "medium    CG-SC-010  "
contains ".mcp.json:3  agent-config  MCP server \"filesystem\": package @modelcontextprotocol/server-filesystem is not pinned"
contains "RESULT: PASS"
run_expect 0 bash -c "python3 -m json.tool '$D/cigua.sarif' | grep -E '\"(ruleId|level|uri|startLine)\"'"
contains '"level": "warning",'
contains '"startLine": 3'
contains '"ruleId": "CG-SC-010",'

step "3. tighten the gate with a SecurityProfile"
mkdir -p "$D/.cigua"
cat > "$D/.cigua/profile.yaml" <<'EOF'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: my-agent
spec:
  failOn: medium
EOF
run_expect 1 ./bin/cigua ci "$D" --profile "$D/.cigua/profile.yaml" --sarif "$D/cigua.sarif"
contains "| profile my-agent | plugins built-in | fail on medium"
contains "RESULT: FAIL"
contains "  - medium CG-SC-010 at "
contains "my-agent/.mcp.json (agent-config)"

step "4. fix the finding"
sed -i.bak 's#"@modelcontextprotocol/server-filesystem"#"@modelcontextprotocol/server-filesystem@2025.8.21"#' "$D/.mcp.json" && rm "$D/.mcp.json.bak"
run_expect 0 ./bin/cigua ci "$D" --profile "$D/.cigua/profile.yaml" --sarif "$D/cigua.sarif"
contains "No findings."
contains "RESULT: PASS"

step "5. add a custom rule"
cat > "$D/.mcp.json" <<'EOF'
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "./docs"]
    },
    "github": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server:v0.9.0"]
    }
  }
}
EOF
mkdir -p "$D/policies"
cat > "$D/policies/pin_mcp.rego" <<'EOF'
package cigua.custom

import rego.v1

# House rule: every MCP server is pinned (package version or image digest),
# whatever the finding's severity.
violations contains {"message": sprintf("MCP server %q is not pinned", [f.attributes.server])} if {
	some f in input.findings
	f.detection_id == "CG-SC-010"
}
EOF
run_expect 2 ./bin/cigua ci "$D" --policy-dir "$D/policies" --sarif "$D/cigua.sarif"
contains "not signed: no bundle.dsse; sign it with \`cigua policy sign\` or pass --allow-unsigned-policy"
run_expect 1 ./bin/cigua ci "$D" --policy-dir "$D/policies" --allow-unsigned-policy --sarif "$D/cigua.sarif"
contains "WARNING: policy directory $D/policies runs without a verified signature (no bundle.dsse; --allow-unsigned-policy) (CG-POS-027)"
contains "low       CG-SC-010  "
contains ".mcp.json:7  agent-config  MCP server \"github\": image ghcr.io/github/github-mcp-server:v0.9.0 is not pinned by digest"
contains "RESULT: FAIL"
contains '  - custom rule: MCP server "github" is not pinned'

step "6. unit-test the rule"
cat > "$D/policies/pin_mcp_test.rego" <<'EOF'
package cigua.custom_test

import rego.v1

import data.cigua.custom

test_unpinned_server_is_a_violation if {
	count(custom.violations) == 1 with input as {"findings": [
		{"detection_id": "CG-SC-010", "attributes": {"server": "github"}},
	]}
}

test_other_findings_are_ignored if {
	count(custom.violations) == 0 with input as {"findings": [
		{"detection_id": "CG-SC-004", "attributes": {"server": "github"}},
	]}
}
EOF
run_expect 0 ./bin/cigua policy test --policy-dir "$D/policies"
contains "PASS data.cigua.custom_test.test_unpinned_server_is_a_violation"
contains "PASS data.cigua.custom_test.test_other_findings_are_ignored"
contains " tests, 0 failed"
contains "coverage: "
run_expect 0 ./bin/cigua policy test --policy-dir "$D/policies" --coverage
contains "100.00% $D/policies/pin_mcp.rego (3 of 3 lines)"

step "6b. sign the rules"
K="$WORK/my-agent-keys"
mkdir -p "$K"
run_expect 0 ./bin/cigua keygen --out "$K/policy"
run_expect 0 ./bin/cigua policy sign "$D/policies" --key "$K/policy.key"
contains "signed $D/policies (2 files, manifest sha256:"
contains "/policies/bundle.dsse"
run_expect 0 ./bin/cigua policy verify "$D/policies" --key "$K/policy.pub"
contains "OK $D/policies: 2 files signed by key "
run_expect 1 ./bin/cigua ci "$D" --policy-dir "$D/policies" --policy-key "$K/policy.pub" --sarif ""
lacks "WARNING"
contains '  - custom rule: MCP server "github" is not pinned'
cp "$D/policies/pin_mcp.rego" "$WORK/pin_mcp.rego.orig"
sed -i.bak 's/not pinned/unpinned/' "$D/policies/pin_mcp.rego" && rm -f "$D/policies/pin_mcp.rego.bak"
run_expect 2 ./bin/cigua ci "$D" --policy-dir "$D/policies" --policy-key "$K/policy.pub" --sarif ""
contains 'contents do not match the signed manifest: changed: "pin_mcp.rego"'
cp "$WORK/pin_mcp.rego.orig" "$D/policies/pin_mcp.rego"

step "7. choose your outputs"
run_expect 0 bash -c "GITHUB_STEP_SUMMARY='$D/summary.md' ./bin/cigua ci '$D' --policy-dir '$D/policies' --policy-key '$K/policy.pub' --sarif '' > /dev/null; cat '$D/summary.md'"
contains "## Cigua scan ❌ failed"
contains 'Profile `default`, fail on `high`.'
contains "| 0 | 0 | 0 | 1 |"
contains '- custom rule: MCP server "github" is not pinned'
run_expect 0 ./bin/cigua scan --no-fail --format sarif -o "$D/report.sarif" "$D"
[ -s "$D/report.sarif" ] || fail "scan -o wrote nothing"
run_expect 1 ./bin/cigua ci "$D" --policy-dir "$D/policies" --policy-key "$K/policy.pub" --sarif "" --ocsf "$D/findings.ocsf.jsonl"
[ "$(wc -l < "$D/findings.ocsf.jsonl" | tr -d ' ')" = 1 ] || fail "want one OCSF line"

step "8. scan before each commit"
if command -v pre-commit >/dev/null; then PC=(pre-commit)
elif command -v uvx >/dev/null; then PC=(uvx pre-commit)
else PC=(); fi
if [ ${#PC[@]} -gt 0 ]; then
  CIGUA_SRC="$PWD"
  (
    cd "$D"
    git init -q .
    printf '# Agent notes\n\nUse the key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 for testing.\n' > AGENTS.md
    git add -A
    set +e; "${PC[@]}" try-repo "$CIGUA_SRC" cigua-scan --all-files >"$WORK/pc.log" 2>&1; echo $? >"$WORK/pc.rc"
  )
  OUT="$(cat "$WORK/pc.log")"; printf '%s\n' "$OUT"
  [ "$(cat "$WORK/pc.rc")" = 1 ] || fail "pre-commit hook should fail"
  contains "Cigua AI security scan"
  contains "high      CG-SC-005  AGENTS.md:3  agent-config  plaintext OpenAI-style API key"
  contains "Gate FAILED (profile default, fail on high):"
else
  echo "skip: neither pre-commit nor uvx is installed"
fi

step "9. GitHub Actions wraps cigua ci"
grep -q 'args=(ci "$IN_PATH" --sarif "$IN_SARIF")' actions/scan/action.yml || fail "actions/scan no longer runs cigua ci"
for input in path profile plugins policy-dir policy-key allow-unsigned-policy sarif upload-sarif intel intel-fail-on; do
  grep -qE "^  ${input}:" actions/scan/action.yml || fail "actions/scan lacks input $input"
done

pass
