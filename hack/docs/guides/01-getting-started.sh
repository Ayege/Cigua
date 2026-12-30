#!/usr/bin/env bash
# Tests docs/guides/01-getting-started.md: runs its commands in order and
# checks the output the guide shows.
source "$(dirname "$0")/lib.sh"

G=docs/guides/01-getting-started.md

step "1. install (from a clone)"
run_expect 0 ./bin/cigua version
contains "cigua "
# the commit differs per build: the guide shows the form the program prints
V='cigua [0-9]+\.[0-9]+\.[0-9]+-dev \(commit [0-9a-f]{40}(, modified)?\)'
grep -Eq "^$V\$" <<<"$OUT" || fail "cigua version does not print: $V"
grep -Eq "^$V\$" "$G" || fail "the guide does not show: $V"

step "2. doctor"
run_expect 0 ./bin/cigua doctor
contains_ws "ok version cigua "
contains_ws "ok agent-config"
contains_ws "ok pickle"
shows $G '^ok +profile '
shows $G '^ok +network '
shows $G '^All checks passed'
# a machine without python3: the failure and its fix are the ones the guide shows
nopy="$WORK/nopy"; mkdir -p "$nopy"
for t in env sh git; do ln -s "$(command -v $t)" "$nopy/$t"; done
run_expect 1 env PATH="$nopy" ./bin/cigua doctor
contains "FAIL  pickle"
contains "python3 not found"
contains "fix: install Python 3"

step "3. scan a vulnerable repository"
run_expect 1 ./bin/cigua scan examples/vulnerable-agent-repo
agree "findings" "$(grep -cE '^(critical|high|medium|low) ' <<<"$OUT")" "$(guide_nums $G 'You should see ([0-9]+) findings')"
agree "findings in the image text" "$(grep -cE '^(critical|high|medium|low) ' <<<"$OUT")" "$(guide_nums $G 'a table of ([0-9]+) findings')"
contains_ws "critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl"
contains "pickle imports os.system: arbitrary code execution when loaded"
contains "Gate FAILED (profile default, fail on high):"

step "4. look up a detection id"
run_expect 0 bash -c "./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'"
shows $G '^CG-SC-00[18] '
run_expect 0 ./bin/cigua catalog
agree "catalog ids" "$(wc -l <<<"$OUT" | tr -d ' ')" "$(guide_nums $G 'list all ([0-9]+) ids')"

step "5. understand the gate"
run_expect 0 bash -c './bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"'
contains "exit code: 1"

step "6. scan a clean repository"
run_expect 0 bash -c './bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"'
contains "No findings."
shows $G '^note: there is no skill indicator feed' 1
contains "exit code: 0"

step "7. read a finding in your own project, and fix it"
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


step "8. init, in a repository of your own"
R="$WORK/my-repo"; mkdir -p "$R"; git -C "$R" init -q
in_r() { (cd "$R" && "$@"); }
run_expect 0 in_r "$ROOT/bin/cigua" init --dry-run
contains "--- would write .cigua/profile.yaml"
contains "--- would write .github/workflows/cigua.yml"
contains "Dry run: nothing was written"
shows $G '^--- would write .github/workflows/cigua.yml$'
shows $G '^# No token permission by default; the job asks for what it needs\.$'
[ -z "$(ls -A "$R" | grep -v '^\.git$' || true)" ] || fail "init --dry-run wrote files"
SHA=0123456789abcdef0123456789abcdef01234567
run_expect 0 in_r "$ROOT/bin/cigua" init --action-ref "$SHA"
contains "wrote .cigua/profile.yaml"
contains "wrote .github/workflows/cigua.yml"
shows $G '^wrote \.cigua/profile\.yaml$'
shows $G '^wrote \.github/workflows/cigua\.yml$'
contains "Next: cigua scan --profile .cigua/profile.yaml ."
grep -q "Ayege/Cigua/actions/scan@$SHA" "$R/.github/workflows/cigua.yml" || fail "the workflow is not pinned to the commit"
echo "mine" > "$R/.cigua/profile.yaml"
run_expect 0 in_r "$ROOT/bin/cigua" init --action-ref "$SHA"
contains "kept  .cigua/profile.yaml"
[ "$(cat "$R/.cigua/profile.yaml")" = mine ] || fail "init overwrote a file without --force"
run_expect 0 in_r "$ROOT/bin/cigua" init --action-ref "$SHA" --force
run_expect 0 in_r "$ROOT/bin/cigua" scan --profile .cigua/profile.yaml .
contains "No findings."

step "9. accept the findings a repository already has"
run_expect 0 ./bin/cigua baseline examples/vulnerable-agent-repo -o "$WORK/baseline.json"
run_expect 0 ./bin/cigua ci examples/vulnerable-agent-repo --baseline "$WORK/baseline.json" --sarif ''
contains "RESULT: PASS"
shows $G '^RESULT: PASS$' 1

step "10. run the CI version of the scan"
run_expect 0 ./bin/cigua ci examples/clean-agent-repo --sarif "$WORK/cigua.sarif"
contains "| profile default | plugins built-in | fail on high"
contains "RESULT: PASS"
[ -s "$WORK/cigua.sarif" ] || fail "no SARIF written"

step "11. check what Cigua covers"
run_expect 0 ./bin/cigua coverage
shows $G '^[0-9]+ deterministic, ' 1
run_expect 0 ./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
shows $G '^[0-9]+ deterministic, ' 2
shows $G '^[0-9]+ more are configured only'
contains_ws "deterministic policy (AgentPolicy)"
summary="$(grep -oE '^[0-9]+ deterministic, [0-9]+ covered, [0-9]+ below target, [0-9]+ not covered' <<<"$OUT" | grep -oE '[0-9]+' | tr '\n' ' ')"
agree "coverage summary in the image text" "${summary% }" \
  "$(guide_nums $G 'summary of ([0-9]+) deterministic, ([0-9]+) covered, ([0-9]+) below target, ([0-9]+) not covered')"


pass
