#!/usr/bin/env bash
# Runs docs/guides/16-write-a-posture-rule.md in order and checks the output
# the guide shows. The guide edits the Rego bundle in the clone; this test
# edits copies (lib.sh `overlay`) and builds and tests with `go -overlay`,
# so the clone stays clean. The rule and its tests come from the guide's
# own blocks. Posture runs with an empty intel cache, as in guide 6.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/16-write-a-posture-rule.md
RULES=policies/rego/cigua/posture.rego TESTS=policies/rego/cigua/posture_test.rego
V=examples/vulnerable-agent-repo
EMPTY="$WORK/no-intel"; mkdir -p "$EMPTY"

step "1. look at the facts"
run_expect 0 bash -c "./bin/cigua inventory --format json --path $V --intel-dir $EMPTY | grep -B3 -A12 '\"Name\": \"filesystem\"'"
contains '"command": "npx -y @modelcontextprotocol/server-filesystem /",'
contains '"package": "@modelcontextprotocol/server-filesystem",'

step "2-3. write the rule and its tests, run the bundle tests"
overlay "$RULES"
guide_heredoc "$MD" "$RULES" >>"$WORK/overlay/$RULES"
overlay "$TESTS"
guide_heredoc "$MD" "$TESTS" >>"$WORK/overlay/$TESTS"
# make policy-test, against the copies.
run_expect 0 go test -overlay "$OVERLAY" ./adapters/outbound/opa/ -run TestBundleUnitTests -v
contains "--- PASS: TestBundleUnitTests"
contains "ok  	github.com/ayege/cigua/adapters/outbound/opa"

step "4. see it fire"
go build -overlay "$OVERLAY" -o "$WORK/cigua" ./cmd/cigua
run_expect 0 bash -c "'$WORK/cigua' policy test | grep -E 'filesystem|tests,'"
contains "PASS data.cigua.posture_test.test_filesystem_server_on_the_whole_disk"
contains "PASS data.cigua.posture_test.test_filesystem_server_on_a_project_directory"
contains " tests, 0 failed"
run_expect 0 "$WORK/cigua" posture --path "$V" --intel-dir "$EMPTY"
contains "high      CG-POS-006  .mcp.json#filesystem   posture  MCP server filesystem can read and write all of /"
contains "high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration"
contains "8 assets, 5 posture findings"
contains "note: no threat-intel cache"

git diff --quiet -- "$RULES" "$TESTS" || fail "the test changed tracked files"
pass
