#!/usr/bin/env bash
# Runs every guide test (make docs-test), after the test of the helpers they
# share. Each guide's commands must still produce the output the guide shows.
set -uo pipefail
cd "$(dirname "$0")"
rc=0
for t in lib-test.sh [0-9][0-9]-*.sh; do
  if bash "$t" >"${TMPDIR:-/tmp}/cigua-guide-$t.log" 2>&1; then
    echo "PASS $t"
  else
    echo "FAIL $t (log: ${TMPDIR:-/tmp}/cigua-guide-$t.log)"; tail -20 "${TMPDIR:-/tmp}/cigua-guide-$t.log"; rc=1
  fi
done
exit $rc
