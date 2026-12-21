#!/usr/bin/env bash
# Runs every guide test (make docs-test), after the test of the helpers they
# share. Each guide's commands must still produce the output the guide shows.
set -uo pipefail
cd "$(dirname "$0")"

# The guides listen on fixed local ports, so two runs at once (two clones or
# worktrees on one machine) break each other: one run holds the lock and the
# other waits for it. A lock whose process is gone is taken over.
LOCK="${TMPDIR:-/tmp}/cigua-docs-test.lock"
waited=0
until mkdir "$LOCK" 2>/dev/null; do
  holder="$(cat "$LOCK/pid" 2>/dev/null || true)"
  if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
    rm -rf "$LOCK"; continue
  fi
  if [ "$waited" -ge 1200 ]; then
    echo "FAIL another docs-test run (pid ${holder:-unknown}) has held $LOCK for 20 minutes"; exit 1
  fi
  [ "$waited" = 0 ] && echo "waiting for another docs-test run (pid ${holder:-unknown})"
  sleep 2; waited=$((waited + 2))
done
echo $$ >"$LOCK/pid"
LOGS="$(mktemp -d "${TMPDIR:-/tmp}/cigua-guides.XXXXXX")"
trap 'rm -rf "$LOCK"' EXIT

rc=0
for t in lib-test.sh [0-9][0-9]-*.sh; do
  if bash "$t" >"$LOGS/$t.log" 2>&1; then
    echo "PASS $t"
  else
    echo "FAIL $t (log: $LOGS/$t.log)"; tail -20 "$LOGS/$t.log"; rc=1
  fi
done
[ "$rc" = 0 ] && rm -rf "$LOGS"
exit $rc
