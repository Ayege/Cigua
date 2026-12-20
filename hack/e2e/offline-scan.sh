#!/usr/bin/env bash
# One scan, with the network denied, of a repository that holds a model file
# that runs code, an MCP server that pipes a download into a shell and a
# malicious Agent Skill:
#
#   hack/e2e/offline-scan.sh
#
# Checks:
#   - the scan runs with no network at all (it reads files and calls no
#     service);
#   - one run reports the three kinds: CG-SC-001 from the model file,
#     CG-SC-004 from the MCP configuration and CG-SC-006 from the skill;
#   - the gate fails (exit 1) on that repository and passes (exit 0) on the
#     clean one, with the network denied in both runs.
#
# The network is denied by the operating system: `sandbox-exec` on macOS,
# a new network namespace (`unshare -n`) on Linux. A probe that must fail
# runs first, so a sandbox that denies nothing fails the script.
#
# Needs: go, python3, and sandbox-exec or unshare.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

cd "$root"
go build -o "$work/bin/cigua" ./cmd/cigua
go build -o "$work/bin/cigua-agent-config-scanner" ./plugins/agent-config-scanner
install -m 0755 plugins/pickle-scanner/scanner.py "$work/bin/cigua-pickle-scanner"

case $(uname -s) in
  Darwin)
    printf '(version 1)\n(allow default)\n(deny network*)\n' > "$work/nonet.sb"
    offline() { sandbox-exec -f "$work/nonet.sb" "$@"; } ;;
  Linux)
    if unshare -rn true 2>/dev/null; then offline() { unshare -rn "$@"; }
    else offline() { sudo -n unshare -n sudo -n -u "$(id -un)" env PATH="$PATH" "$@"; }
    fi ;;
  *) echo "no way to deny the network on $(uname -s)" >&2; exit 2 ;;
esac

probe='import socket,sys
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3)
except OSError:
    sys.exit(0)
sys.exit(1)'
offline python3 -c "$probe" || { echo "FAIL: the sandbox does not deny the network" >&2; exit 1; }

export PATH="$work/bin:$PATH"
scan() { # directory, output file; prints the exit code
  set +e
  offline "$work/bin/cigua" scan -format json -o "$2" "$1" >"$2.out" 2>"$2.err"
  local code=$?
  set -e
  echo "$code"
}

code=$(scan examples/vulnerable-agent-repo "$work/bad.jsonl")
[ "$code" = 1 ] || { echo "FAIL: the vulnerable repository gave exit $code, want 1" >&2; cat "$work/bad.jsonl.err" >&2; exit 1; }
for want in 'CG-SC-001:models/' 'CG-SC-004:.mcp.json' 'CG-SC-006:skills/'; do
  id=${want%%:*} where=${want#*:}
  python3 - "$work/bad.jsonl" "$id" "$where" <<'PY' || { echo "FAIL: no $id finding at $where in the one run" >&2; exit 1; }
import json, sys
path, want, where = sys.argv[1:]
for line in open(path):
    if not line.strip():
        continue
    f = json.loads(line)
    uid = f["finding_info"]["analytic"]["uid"]
    at = (f.get("resources") or [{}])[0].get("uid", "")
    if uid == want and where in at:
        sys.exit(0)
sys.exit(1)
PY
done

code=$(scan examples/clean-agent-repo "$work/clean.jsonl")
[ "$code" = 0 ] || { echo "FAIL: the clean repository gave exit $code, want 0" >&2; cat "$work/clean.jsonl.err" >&2; exit 1; }

echo "PASS: with the network denied, one scan reports the model file, the MCP configuration and the skill, and the clean repository passes"
