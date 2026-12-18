#!/usr/bin/env bash
# Tests docs/guides/01-getting-started.md: runs its commands in order and
# checks the output the guide shows.
source "$(dirname "$0")/lib.sh"

step "1. build"
run_expect 0 ./bin/cigua version
contains "cigua "

step "2. scan a vulnerable repository"
run_expect 1 ./bin/cigua scan examples/vulnerable-agent-repo
[ "$(grep -c '^[a-z]' <<<"$OUT")" = 20 ] || fail "want 20 findings"
contains "critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl"
contains "pickle imports os.system: arbitrary code execution when loaded"
contains "Gate FAILED (profile default, fail on high):"

step "3. look up a detection id"
run_expect 0 bash -c "./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'"
contains "CG-SC-001   critical  supply_chain     Unsafe deserialization in model file  [LLM03:2025 LLM04:2025 LLM04:2026 LLM05:2026 ASI04 AML.T0011.000 AML.T0010 AML.T0148]"
contains "CG-SC-008   critical  supply_chain     MCP tool poisoning (instructions hidden in tool metadata)  [LLM01:2025 LLM01:2026 ASI04 AML.T0110.000]"
run_expect 0 ./bin/cigua catalog
[ "$(wc -l <<<"$OUT" | tr -d ' ')" = 69 ] || fail "want 69 catalog ids"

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
contains "2 deterministic, 10 covered, 9 below target, 22 not covered."
run_expect 0 ./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
contains "6 deterministic, 10 covered, 6 below target, 13 not covered."
contains "8 more are configured only"
contains "deterministic  policy (AgentPolicy)"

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
contains "high      CG-SC-005"
contains "agent-config  plaintext GitHub token"
contains "medium    CG-SC-010"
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
