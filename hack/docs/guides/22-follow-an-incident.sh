#!/usr/bin/env bash
# Tests docs/guides/22-follow-an-incident.md: runs its commands in order over
# the made-up records of examples/incident-graph and checks the output the
# guide shows. No argument value of the approval may reach any output.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/22-follow-an-incident.md
E=examples/incident-graph
IN=(--findings "$E/findings.ocsf.jsonl" --decisions "$E/decisions.jsonl" --approvals "$E/approvals.json" --inventory "$E/inventory.json")
CMD="./bin/cigua correlate ${IN[*]}"
SECRET=ACC-0042

# in_guide LINE: the guide runs exactly this command.
in_guide() { grep -qxF -- "$1" "$MD" || fail "the guide does not run: $1"; }

grep -qF "$SECRET" "$E/approvals.json" || fail "the example approval no longer holds the argument value the test looks for"

step "1 and 2. the incidents and why each has its priority"
in_guide "$CMD"
run_expect 0 ./bin/cigua correlate "${IN[@]}"
shows "$MD" '^(INCIDENT |473567a22aacf7a9 |8142cda3afb274d6 )'
shows "$MD" '^  (A held call|Priority critical|Members:|Possibly related asset|2 more records)'
shows "$MD" '^    (\+40|2030-03-04T)'
shows "$MD" '^     – '
lacks "$SECRET"

step "3. from an asset"
in_guide "$CMD --graph asset:agent-c074e37c358f"
run_expect 0 ./bin/cigua correlate "${IN[@]}" --graph asset:agent-c074e37c358f
shows "$MD" '^(Asset agent-|  asset:agent-|  finding:f-1001 )'
shows "$MD" '^  (Asset support-agent has|Incident Untrusted content, then a held call to refund may relate)'
lacks "$SECRET"

step "4. back from a finding"
in_guide "$CMD --graph finding:f-2001 --depth 1"
run_expect 0 ./bin/cigua correlate "${IN[@]}" --graph finding:f-2001 --depth 1
shows "$MD" '^(Finding f-2001|  finding:f-2001 |  inspection:d-3001 |  call:d-3002 |  incident:473567a22aacf7a9 )'
lacks "$SECRET"

step "5. OCSF 2005"
in_guide "$CMD --format ocsf -o incidents.ocsf.jsonl"
run_expect 0 ./bin/cigua correlate "${IN[@]}" --format ocsf -o "$WORK/incidents.ocsf.jsonl"
JQ="$(grep -E '^jq -c ' "$MD")" || fail "the guide has no jq line"
run_expect 0 bash -c "cd $WORK && $JQ"
shows "$MD" '^\{"class_uid":2005'
! grep -qF "$SECRET" "$WORK/incidents.ocsf.jsonl" || fail "the export holds an argument value"

pass
