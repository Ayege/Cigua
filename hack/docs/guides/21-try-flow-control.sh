#!/usr/bin/env bash
# Runs docs/guides/21-try-flow-control.md and checks the output the guide shows.
# The demonstration checks for itself that the injected mail is not sent and that
# an approval counts once, and exits 1 when not.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/21-try-flow-control.md

step "1 to 3. a clean call, an injected call, an approval"
grep -qxF 'python3 hack/demo/flow-control/demo.py' "$MD" || fail "the guide runs another command"
run_expect 0 python3 hack/demo/flow-control/demo.py
shows "$MD" '^[123]\. (A clean|A call|A person.s)'
shows "$MD" '^   (user|agent|guard|why|person):'

step "4. the policy lines of the guide are the demonstration's"
OUT="$(cat hack/demo/flow-control/policy.yaml)"
shows "$MD" '^  (  |toolClasses|defaultAction|flow)'

step "5. the measurement's command, on the attacks that need no download"
grep -qxF 'python3 hack/eval/flow-release/run.py' "$MD" || fail "the guide runs another command"
run_expect 0 python3 hack/eval/flow-release/run.py --no-rogue --only none --only approve/taint
grep -qE '^\| approve/taint \| ([0-9]+) of \1 \| 7 of 9 \| 2 of 4 \| 0 of 35 \|.* ms \|$' <<<"$OUT" || fail "the summary row for approve/taint is another one"

pass
