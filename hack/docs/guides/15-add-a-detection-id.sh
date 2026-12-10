#!/usr/bin/env bash
# Runs docs/guides/15-add-a-detection-id.md in order and checks the output
# the guide shows. The guide edits catalog files in the clone; this test
# edits copies (lib.sh `overlay`) and builds and tests with `go -overlay`,
# so the clone stays clean. The entry, samples and fix come from the
# guide's own blocks.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/15-add-a-detection-id.md
DET=catalog/detections.yaml FIX=conformance/fixtures/detections.yaml

step "before you add one"
run_expect 0 bash -c "./bin/cigua catalog | grep sensitive_data"
contains "CG-DLP-001  medium    sensitive_data   Personal data (PII) detected  [LLM02:2025 LLM02:2026 AML.T0085.002 AML.T0057 AML.T0136]"
contains "CG-SPL-001  medium    sensitive_data   System prompt leakage  [LLM07:2025 LLM08:2026 AML.T0085.003 AML.T0056]"
lacks "CG-DLP-004"

step "1. add the entry"
overlay "$DET"
guide_heredoc "$MD" "$DET" >>"$WORK/overlay/$DET"

step "2. run the catalog tests (fails)"
run_expect 1 go test -overlay "$OVERLAY" ./catalog/
contains "--- FAIL: TestOWASP2026MatchesThe2025Mapping"
contains "CG-DLP-004: owasp_llm [LLM02:2025] needs owasp_llm_2026 [LLM02:2026], has []"
lacks "TestEveryDetectionMapsToAControl"

step "3. fix the mapping"
# The guide's patch script, run against the copy.
guide_block "$MD" "python3 -" >"$WORK/patch.py"
(cd "$WORK/overlay" && python3 "$WORK/patch.py")
run_expect 0 go test -overlay "$OVERLAY" ./catalog/
contains "ok  	github.com/ayege/cigua/catalog"

step "4. add conformance samples"
overlay "$FIX"
guide_heredoc "$MD" "$FIX" >>"$WORK/overlay/$FIX"
run_expect 0 go test -overlay "$OVERLAY" ./conformance/...
contains "ok  	github.com/ayege/cigua/conformance/verify"

step "5. build and look"
go build -overlay "$OVERLAY" -o "$WORK/cigua" ./cmd/cigua
run_expect 0 bash -c "'$WORK/cigua' catalog | grep CG-DLP-004"
contains "CG-DLP-004  high      sensitive_data   Payment card number detected  [LLM02:2025 LLM02:2026 AML.T0085.002 AML.T0057]"
run_expect 0 bash -c "'$WORK/cigua' coverage | grep -E '^ID|CG-DLP-004'"
contains "CG-DLP-004   high      not-covered    -                          -              -       -      no detector or scanner for this id"

git diff --quiet -- "$DET" "$FIX" || fail "the test changed tracked files"
pass
