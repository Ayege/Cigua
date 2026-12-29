#!/usr/bin/env bash
# Tests the helpers of lib.sh that compare a guide with the program: a count
# or a table line the guide gets wrong must fail the guide test, and padding
# must not. Needs no binary; make docs-test runs it first.
source "$(dirname "$0")/lib.sh"
GUIDE=lib-test

md="$WORK/guide.md"
cat >"$md" <<'MD'
You should see 22 findings and a failed gate.

```text
CG-DLP-004  high      sensitive_data   Payment card number detected  [LLM02:2025]
CG-SC-001   critical  supply_chain     Unsafe deserialization
6 deterministic, 10 covered, 6 below target, 13 not covered.
```
MD

# fails CMD...: the command must exit non-zero and say why on stderr.
fails() {
  local want="$1"; shift
  local err
  if err="$("$@" 2>&1 >/dev/null)"; then fail "'$*' passed, want a failure"; fi
  grep -qF -- "$want" <<<"$err" || fail "'$*' failed without '$want': $err"
}

step "a count the guide gets wrong is caught"
[ "$(guide_nums "$md" 'see ([0-9]+) findings')" = 22 ] || fail "guide_nums read the wrong count"
[ "$(guide_nums "$md" '^([0-9]+) deterministic, ([0-9]+) covered, ([0-9]+) below')" = "6 10 6" ] || fail "guide_nums joins groups with a space"
agree "findings" 22 "$(guide_nums "$md" 'see ([0-9]+) findings')"
fails "the program gives 20, the guide says 22" agree "findings" 20 "$(guide_nums "$md" 'see ([0-9]+) findings')"
fails "no match" guide_nums "$md" 'see ([0-9]+) catalog ids'

step "a table line is compared with white space collapsed"
OUT='CG-DLP-004   high         sensitive_data  Payment card number detected   [LLM02:2025]'
shows "$md" '^CG-DLP-004 '
OUT='CG-DLP-004  high      sensitive_data   Payment card number detected  [LLM02:2025 LLM02:2026]'
fails "output lacks" shows "$md" '^CG-DLP-004 '
OUT='CG-DLP-004  high      sensitive_data   Another title  [LLM02:2025]'
fails "output lacks" shows "$md" '^CG-DLP-004 '
fails "no line of" shows "$md" '^CG-XX-999 '

step "a line found early in a long output"
# grep -q stops at its match, and under pipefail a writer it leaves behind
# fails the pipe: on Linux a line that is there was reported missing.
OUT="$(echo 'deterministic      policy (AgentPolicy)'; seq 200000)"
contains_ws "deterministic policy (AgentPolicy)"
fails "output lacks" contains_ws "no such line"

step "one of several matching lines"
OUT='6 deterministic, 10 covered, 6 below target, 13 not covered. Nothing is shown'
shows "$md" '^[0-9]+ deterministic' 1
fails "has 1 line" shows "$md" '^[0-9]+ deterministic' 2

pass
