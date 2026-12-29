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

# Counts and table lines come from the program, not from this script: the
# script reads what the guide says and checks that the program says the same,
# so a new catalog id or a longer control name changes the guide's text and
# nothing here. A guide that disagrees with the program still fails.
# squash: each line of stdin with runs of white space as one space, trimmed.
squash() { sed -E -e 's/[[:space:]]+/ /g' -e 's/^ //' -e 's/ $//'; }

# contains_ws TEXT: a line of $OUT has TEXT in it, white space collapsed on
# both sides, so the padding of a table column never decides the result. No
# pipe into grep -q: it stops at the first match, the writer then dies of the
# closed pipe, and pipefail makes a match a failure.
contains_ws() {
  local want; want="$(squash <<<"$1")"
  grep -qF -- "$want" <<<"$(squash <<<"$OUT")" || fail "output lacks: $want"
}

# guide_nums MD REGEX: the capture groups of the first match of REGEX in the
# guide MD (multi-line mode), one space between them. REGEX holds only
# groups of digits when the result is compared with a count.
guide_nums() {
  python3 - "$@" <<'PY'
import re, sys
m = re.search(sys.argv[2], open(sys.argv[1]).read(), re.M)
if not m:
    sys.exit("no match for " + sys.argv[2] + " in " + sys.argv[1])
sys.stdout.write(" ".join(m.groups()) + "\n")
PY
}

# agree WHAT PROGRAM GUIDE: the number the program gives is the one the guide says.
agree() { [ "$2" = "$3" ] || fail "$1: the program gives $2, the guide says ${3:-nothing}"; }

# shows MD REGEX [N]: every line of the guide MD that matches REGEX (only the
# Nth when N is given) is in $OUT, white space collapsed: the output the
# guide shows is the output the program prints.
shows() {
  local lines
  lines="$(python3 - "$@" <<'PY'
import re, sys
lines = [l for l in open(sys.argv[1]).read().splitlines() if re.search(sys.argv[2], l)]
if not lines:
    sys.exit("no line of " + sys.argv[1] + " matches " + sys.argv[2])
if len(sys.argv) > 3:
    n = int(sys.argv[3])
    if n > len(lines):
        sys.exit(sys.argv[1] + " has " + str(len(lines)) + " lines matching " + sys.argv[2] + ", want line " + str(n))
    lines = [lines[n - 1]]
print("\n".join(lines))
PY
)" || fail "shows: no guide line for $2"
  while IFS= read -r l; do contains_ws "$l"; done <<<"$lines"
}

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

# pass: the guide passed. A guide that used overlay must have left the
# tracked files it copied unchanged.
pass() {
  [ -z "${OVERLAY_FILES[*]:-}" ] || git diff --quiet -- "${OVERLAY_FILES[@]}" || fail "the test changed tracked files"
  printf '\nPASS %s\n' "$GUIDE"
}

# cites FILE TEXT: FILE still holds TEXT, a function, table or type a
# guide names, so a how-to that maps the code fails when the code moves.
cites() { grep -qF -- "$2" "$1" || fail "$1 no longer has: $2"; }

# guide_heredoc MD TARGET: the body of the first `cat > TARGET <<'EOF'` (or
# `cat >>`) block in the guide MD, so a test runs the code the guide
# publishes. guide_block MD START: the body of the first heredoc whose
# command is START, e.g. `python3 -` for a patch script the guide runs.
guide_heredoc() { _guide_block "$1" cat "$2"; }
guide_block() { _guide_block "$1" line "$2"; }
_guide_block() {
  python3 - "$@" <<'PY'
import re, sys
md, kind, arg = open(sys.argv[1]).read(), sys.argv[2], sys.argv[3]
start = r"cat >>? " + re.escape(arg) if kind == "cat" else re.escape(arg)
m = re.search(start + r" <<'?EOF'?\n(.*?)\nEOF\n", md, re.S)
if not m:
    sys.exit("no heredoc for " + arg + " in " + sys.argv[1])
sys.stdout.write(m.group(1) + "\n")
PY
}

# Guides that change tracked files (a catalog entry, a Rego rule) edit
# copies instead, so a test run never touches the clone, and build or test
# with `go ... -overlay "$OVERLAY"`, which reads each copy in place of the
# tracked file (go:embed included).
# overlay FILE: copy the tracked FILE to "$WORK/overlay/FILE" (edit it there)
# and list the pair in $OVERLAY; pass checks that FILE is unchanged.
OVERLAY="$WORK/overlay.json"
OVERLAY_FILES=() OVERLAY_PAIRS=()
overlay() {
  local copy="$WORK/overlay/$1"
  mkdir -p "${copy%/*}" && cp "$1" "$copy"
  OVERLAY_FILES+=("$1")
  OVERLAY_PAIRS+=("\"$ROOT/$1\":\"$copy\"")
  (IFS=,; printf '{"Replace":{%s}}\n' "${OVERLAY_PAIRS[*]}") >"$OVERLAY"
}
