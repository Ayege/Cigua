#!/usr/bin/env bash
# The console in a real browser: the states that handler
# and template tests cannot see. It starts a guard and a console on loopback
# with the example guard configuration, classes refund as privileged in a copy
# of it, and runs hack/console-check.mjs against them with headless Chrome:
# the Menu toggle closed and open, watch mode, the confirm page of a held
# privileged call, and that pages, menus and sections move smoothly. SHOTS=DIR also saves a picture of each state there.
# Needs Node 22 or later and Chrome (CHROME=path to override). It builds the
# binaries it runs. Not in CI.
source "$(dirname "$0")/docs/guides/lib.sh"

API=127.0.0.1:${CHECK_API_PORT:-19311}
EXTPROC=127.0.0.1:${CHECK_EXTPROC_PORT:-19312}
METRICS=127.0.0.1:${CHECK_METRICS_PORT:-19313}

go build -ldflags "-X main.version=0.0.0-dev" -o bin/cigua ./cmd/cigua
go build -o bin/cigua-guard ./cmd/cigua-guard

step "1. a copy of the example policy that classes refund as privileged"
cp -R examples/guard/config "$WORK/config"
awk '{print} $0 == "  toolClasses:" {print "    - {server: \"*\", tool: refund, class: privileged}"}' \
  examples/guard/config/profiles.yaml >"$WORK/config/profiles.yaml"
[ "$(grep -c 'tool: refund, class: privileged' "$WORK/config/profiles.yaml")" = 1 ] ||
  fail "examples/guard/config/profiles.yaml has no single toolClasses list to extend"

step "2. start the guard and the console"
busy() { (exec 3<>"/dev/tcp/${1%:*}/${1##*:}") 2>/dev/null; }
for a in "$API" "$EXTPROC" "$METRICS"; do
  # A guard of the run before may still be draining.
  for _ in $(seq 1 100); do busy "$a" || break; sleep 0.1; done
  ! busy "$a" || fail "something already listens on $a: set CHECK_API_PORT, CHECK_EXTPROC_PORT or CHECK_METRICS_PORT"
done
CIGUA_API_KEYS=app=app-key-change-me-0001 \
CIGUA_QUERY_KEYS=console=query-key-change-me-0001 \
CIGUA_APPROVER_KEYS=oncall=approver-key-change-me-0001 \
  cigua-guard --config "$WORK/config" --audit-log "$WORK/audit" --store-dir "$WORK/store" \
  --http "$API" --extproc "$EXTPROC" --metrics "$METRICS" >"$WORK/guard.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 300); do grep -q '"msg":"cigua-guard ready"' "$WORK/guard.log" && break; sleep 0.1; done
grep -q '"msg":"cigua-guard ready"' "$WORK/guard.log" || { cat "$WORK/guard.log"; fail "the guard did not start"; }
CIGUA_CONSOLE_QUERY_KEY=query-key-change-me-0001 \
CIGUA_CONSOLE_APPROVER_KEY=approver-key-change-me-0001 CIGUA_INTEL_DIR="$WORK/no-intel" \
  cigua ui --config "$WORK/config" --plugins examples/guard/plugins.yaml --scan-api "http://$API" --store-api "http://$API" \
  --inventory examples/vulnerable-agent-repo --listen 127.0.0.1:0 >"$WORK/ui.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 300); do grep -q 'Cigua console: ' "$WORK/ui.log" && break; sleep 0.1; done
LINK="$(grep -o 'http://127\.0\.0\.1:[0-9]*/?token=[0-9a-f]*' "$WORK/ui.log")" ||
  { cat "$WORK/ui.log"; fail "the console printed no link"; }

step "3. check the pages in the browser"
CONSOLE_LINK="$LINK" GUARD_URL="http://$API" APP_KEY=app-key-change-me-0001 \
  APPROVER_KEY=approver-key-change-me-0001 BROWSER_PROFILE="$WORK/chrome" SHOTS="${SHOTS:-}" \
  node hack/console-check.mjs

pass
