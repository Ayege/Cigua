#!/usr/bin/env bash
# Tests docs/guides/01-getting-started.md: runs its commands in order and
# checks the output the guide shows.
source "$(dirname "$0")/lib.sh"

step "1. build"
run_expect 0 ./bin/cigua version
contains "cigua "

step "2. scan a vulnerable repository"
run_expect 1 ./bin/cigua scan examples/vulnerable-agent-repo
G=docs/guides/01-getting-started.md
agree "findings" "$(grep -c '^[a-z]' <<<"$OUT")" "$(guide_nums $G 'You should see ([0-9]+) findings')"
agree "findings in the image text" "$(grep -c '^[a-z]' <<<"$OUT")" "$(guide_nums $G 'a table of ([0-9]+) findings')"
contains_ws "critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl"
contains "pickle imports os.system: arbitrary code execution when loaded"
contains "Gate FAILED (profile default, fail on high):"

step "3. look up a detection id"
run_expect 0 bash -c "./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'"
shows $G '^CG-SC-00[18] '
run_expect 0 ./bin/cigua catalog
agree "catalog ids" "$(wc -l <<<"$OUT" | tr -d ' ')" "$(guide_nums $G 'list all ([0-9]+) ids')"

step "4. understand the gate"
run_expect 0 bash -c './bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"'
contains "exit code: 1"

step "5. scan a clean repository"
run_expect 0 bash -c './bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"'
contains "No findings."
contains "exit code: 0"

step "6. run the CI version of the scan"
run_expect 0 ./bin/cigua ci examples/clean-agent-repo --sarif "$WORK/cigua.sarif"
contains "| profile default | plugins built-in | fail on high"
contains "RESULT: PASS"
[ -s "$WORK/cigua.sarif" ] || fail "no SARIF written"

step "7. check what Cigua covers"
run_expect 0 ./bin/cigua coverage
shows $G '^[0-9]+ deterministic, ' 1
run_expect 0 ./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
shows $G '^[0-9]+ deterministic, ' 2
shows $G '^[0-9]+ more are configured only'
contains_ws "deterministic policy (AgentPolicy)"
summary="$(grep -oE '^[0-9]+ deterministic, [0-9]+ covered, [0-9]+ below target, [0-9]+ not covered' <<<"$OUT" | grep -oE '[0-9]+' | tr '\n' ' ')"
agree "coverage summary in the image text" "${summary% }" \
  "$(guide_nums $G 'summary of ([0-9]+) deterministic, ([0-9]+) covered, ([0-9]+) below target, ([0-9]+) not covered')"

step "8. scan your own project"
P="$WORK/my-project"; mkdir -p "$P"
cat > "$P/.mcp.json" <<'EOF2'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"}
    }
  }
}
EOF2
run_expect 1 ./bin/cigua scan "$P"
contains_ws "high      CG-SC-005"
contains_ws "agent-config  plaintext GitHub token"
contains_ws "medium    CG-SC-010"
contains "package @modelcontextprotocol/server-github is not pinned to a version"
contains "Gate FAILED (profile default, fail on high):"
cat > "$P/.mcp.json" <<'EOF2'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"}
    }
  }
}
EOF2
run_expect 0 ./bin/cigua scan "$P"
contains "No findings."

pass
