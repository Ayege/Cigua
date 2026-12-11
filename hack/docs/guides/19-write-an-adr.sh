#!/usr/bin/env bash
# Tests docs/guides/19-write-an-adr.md. Runs the guide's index check on the
# repository (every ADR has an index row, every ADR-NNNN mentioned has a
# file), then follows steps 3 to 5 in a scratch git repository holding a copy
# of docs/adr, so the clone is not touched: the check must fail without the
# index row, and on a reference to a missing ADR, and pass once both are
# fixed.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/19-write-an-adr.md
guide_heredoc "$MD" /tmp/check-adrs.sh >"$WORK/check-adrs.sh"
# guideline LINE-START: the first line of the guide that starts with it.
guideline() { grep -m1 -F -- "$1" "$MD" || fail "no line starting $1 in the guide"; }

step "5. the check on this repository"
run_expect 0 bash "$WORK/check-adrs.sh"
contains "ADR index and references: ok"

step "4. the template"
run_expect 0 cat docs/adr/0000-template.md
for l in "# ADR-NNNN: Title" "- Status: Proposed | Accepted | Superseded by ADR-XXXX" "- Date: YYYY-MM-DD" \
  "## Context" "## Decision" "## Consequences" "## Alternatives considered"; do
  contains "$l"
done

step "3 to 5 in a scratch repository"
S="$WORK/repo"
mkdir -p "$S/docs" && cp -R docs/adr "$S/docs/" && git -C "$S" init -q
NUM="$(guideline 'n=$(ls docs/adr')"
INC="$(guideline 'n=$(printf')"
CP="$(guideline 'cp docs/adr/0000-template.md')"
ROW="$(guideline "printf '| [%s]")"
n="$(cd "$S" && eval "$NUM" && eval "$INC" && echo "$n")"
[[ "$n" =~ ^[0-9]{4}$ ]] || fail "next number is '$n', want four digits"
! compgen -G "$S/docs/adr/$n-*" >/dev/null || fail "number $n is taken"
(cd "$S" && eval "$CP")
run_expect 1 bash -c "cd '$S' && bash '$WORK/check-adrs.sh'"
contains "not in docs/adr/README.md: docs/adr/$n-short-title.md"

(cd "$S" && eval "$ROW")
# split, so the check on the clone does not find this id in this file
missing="ADR-""0999"
echo "see $missing" >"$S/notes.md"
run_expect 1 bash -c "cd '$S' && bash '$WORK/check-adrs.sh'"
contains "no file for $missing: notes.md"
lacks "not in docs/adr/README.md"

rm "$S/notes.md"
run_expect 0 bash -c "cd '$S' && bash '$WORK/check-adrs.sh'"
contains "ADR index and references: ok"

step "the facts the guide cites"
cites GOVERNANCE.md "approved by a majority of maintainers, open for at least 5"
cites CONTRIBUTING.md "Open an issue, then add an ADR"
cites hack/maturity-gate/allowlist.txt "A-adr  = CNCF Incubating, approved by the ADR named in the note"
cites hack/maturity-gate/main.go "names no ADR-NNNN in its note"
cites hack/maturity-gate/main.go "which has no file in docs/adr"
cites hack/maturity-gate/allowlist.txt "# NATS (Incubating), approved in ADR-0001; first use ADR-0041"
cites core/app/query.go "// Query language (ADR-0028)."
cites core/app/window.go "// Windowed detection (threat T129, ADR-0015)."
cites docs/adr/0008-backstage-console.md "Accepted; amended by [ADR-0025](0025-built-in-console.md)"
grep -q "^## Amendment (20[0-9-]*): " docs/adr/0016-agent-information-flow-control.md || fail "no dated amendment heading in ADR-0016"

pass
