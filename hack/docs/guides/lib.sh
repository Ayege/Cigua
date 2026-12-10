# Shared helpers for the guide tests in hack/docs/guides.
# Each NN-*.sh runs the commands of docs/guides/NN-*.md, in order, and
# asserts the output the guide shows. Source this file; run from the repo root.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT"
export PATH="$ROOT/bin:$PATH"

GUIDE="${GUIDE:-$(basename "$0" .sh)}"
# macOS sets TMPDIR with a trailing slash; drop it so $WORK matches the
# cleaned paths the tools print.
tmp="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${tmp%/}/cigua-guide.XXXXXX")"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s: %s\n' "$GUIDE" "$*"; }
fail() { printf 'FAIL %s: %s\n' "$GUIDE" "$*" >&2; exit 1; }

# run_expect CODE CMD...  runs CMD, stores output in $OUT, checks the exit code.
run_expect() {
  local want="$1"; shift
  set +e; OUT="$("$@" 2>&1)"; local got=$?; set -e
  printf '%s\n' "$OUT"
  [ "$got" = "$want" ] || fail "'$*' exited $got, want $want"
}

# contains NEEDLE: $OUT must contain NEEDLE (fixed string).
contains() { grep -qF -- "$1" <<<"$OUT" || fail "output lacks: $1"; }
lacks()    { ! grep -qF -- "$1" <<<"$OUT" || fail "output must not contain: $1"; }

# bg CMD...: start CMD in the background, logging to $WORK/<n>.log.
bg() { "$@" >"$WORK/bg.$#.$RANDOM.log" 2>&1 & PIDS+=($!); }

# wait_http URL: wait up to 15 s for URL to answer.
wait_http() {
  for _ in $(seq 1 150); do curl -fs -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.1; done
  fail "no answer from $1"
}
# wait_port HOST:PORT: wait up to 15 s for a TCP listener.
wait_port() {
  for _ in $(seq 1 150); do (exec 3<>"/dev/tcp/${1%:*}/${1##*:}") 2>/dev/null && return 0; sleep 0.1; done
  fail "nothing listening on $1"
}

# wait_log FILE TEXT: wait up to 10 s for TEXT to appear in FILE.
wait_log() {
  for _ in $(seq 1 100); do grep -qF -- "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  fail "no '$2' in $1"
}

pass() { printf '\nPASS %s\n' "$GUIDE"; }
