#!/bin/sh
# Tests for the scan step of actions/scan (actions/scan/scan.sh): the
# command line it builds from the inputs, and how new-only fetches the base
# commit of a pull request. cigua and git are stubs; no network.
#   sh actions/tests/scan_test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
script=$here/../scan/scan.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok() { printf '  PASS %s\n' "$1"; }
ko() { printf '  FAIL %s\n' "$1"; fail=1; }

mkdir -p "$work/stubs"
cat >"$work/stubs/cigua" <<'STUB'
#!/bin/sh
echo "$*" >"$WORK/cigua.args"
exit "${CIGUA_EXIT:-0}"
STUB
# git: the base commit is absent until it is fetched (rev-parse fails with
# GIT_MISSING set), fetch succeeds unless GIT_FETCH_FAILS is set, and the
# fetched commit is FETCH_HEAD.
cat >"$work/stubs/git" <<'STUB'
#!/bin/sh
echo "$*" >>"$WORK/git.log"
case $1 in
  rev-parse)
    case $* in
      *FETCH_HEAD*) echo fetchedfetchedfetchedfetchedfetchedfetch0; exit 0 ;;
    esac
    [ -z "${GIT_MISSING:-}" ] || exit 1
    exit 0 ;;
  fetch) [ -z "${GIT_FETCH_FAILS:-}" ] || exit 1; exit 0 ;;
esac
exit 0
STUB
chmod +x "$work/stubs/cigua" "$work/stubs/git"

# run NAME VAR=VALUE...: runs the script with the inputs; sets $args (what
# cigua got), $gitlog, $exit (what the step reported) and $rc.
run() {
  rm -f "$work/cigua.args" "$work/git.log" "$work/output"
  : >"$work/git.log"
  rc=0
  env -i PATH="$work/stubs:$PATH" WORK="$work" GITHUB_OUTPUT="$work/output" IN_PATH=. IN_SARIF=cigua.sarif "$@" \
    sh -c 'exec bash "$0"' "$script" >"$work/stdout" 2>"$work/stderr" || rc=$?
  args=$(cat "$work/cigua.args" 2>/dev/null || echo "(not run)")
  gitlog=$(cat "$work/git.log")
  exit_out=$(sed -n 's/^exit=//p' "$work/output")
}
want() { # NAME ACTUAL EXPECTED
  if [ "$2" = "$3" ]; then ok "$1"; else ko "$1: got [$2], want [$3]"; fi
}

echo "==> command line"
run
want "defaults" "$args" "ci . --sarif cigua.sarif"
want "defaults report exit 0" "$exit_out" "0"
run IN_BASELINE=.cigua/baseline.json IN_EXCEPTIONS=.cigua/exceptions.yaml IN_PROFILE=p.yaml
want "baseline and exceptions" "$args" "ci . --sarif cigua.sarif --profile p.yaml --baseline .cigua/baseline.json --exceptions .cigua/exceptions.yaml"
run CIGUA_EXIT=1
want "a failing scan is reported, and the step returns 0" "$exit_out/$rc" "1/0"

echo "==> new-only"
base=0123456789abcdef0123456789abcdef01234567
run IN_NEW_ONLY=true EVENT_NAME=pull_request BASE_SHA=$base GIT_MISSING=1
want "new-only on a pull request fetches the base commit" "$gitlog" "rev-parse --verify --quiet --end-of-options $base^{commit}
fetch --no-tags --depth=1 origin $base
rev-parse --verify --end-of-options FETCH_HEAD^{commit}"
want "and compares with it" "$args" "ci . --sarif cigua.sarif --new-since fetchedfetchedfetchedfetchedfetchedfetch0"
run IN_NEW_ONLY=true EVENT_NAME=pull_request BASE_SHA=$base
want "a base commit that is already there is not fetched" "$args/$gitlog" "ci . --sarif cigua.sarif --new-since $base/rev-parse --verify --quiet --end-of-options $base^{commit}"
run IN_NEW_ONLY=true EVENT_NAME=push BASE_SHA=$base
want "new-only on a push scans everything" "$args/$gitlog" "ci . --sarif cigua.sarif/"
run IN_NEW_ONLY=false EVENT_NAME=pull_request BASE_SHA=$base IN_INPUTS_FROM_BASE=false
want "new-only false does nothing" "$args" "ci . --sarif cigua.sarif"
run IN_NEW_ONLY=true EVENT_NAME=pull_request BASE_SHA=$base IN_NEW_SINCE=origin/release
want "an explicit new-since wins over new-only" "$args" "ci . --sarif cigua.sarif --new-since origin/release"
run IN_NEW_ONLY=true EVENT_NAME=pull_request
want "a pull request without a base commit fails, and cigua does not run" "$args/$exit_out" "(not run)/2"

echo "==> inputs-from-base"
run EVENT_NAME=pull_request BASE_SHA=$base GIT_MISSING=1
want "a pull request reads the gate files of its base, and fetches it" "$gitlog" "rev-parse --verify --quiet --end-of-options $base^{commit}
fetch --no-tags --depth=1 origin $base
rev-parse --verify --end-of-options FETCH_HEAD^{commit}"
want "and passes it as inputs-from" "$args" "ci . --sarif cigua.sarif --inputs-from fetchedfetchedfetchedfetchedfetchedfetch0"
run EVENT_NAME=pull_request BASE_SHA=$base
want "a base commit that is already there is not fetched" "$args" "ci . --sarif cigua.sarif --inputs-from $base"
run EVENT_NAME=pull_request BASE_SHA=$base IN_INPUTS_FROM_BASE=true
want "true is the default written out" "$args" "ci . --sarif cigua.sarif --inputs-from $base"
run EVENT_NAME=pull_request BASE_SHA=$base IN_INPUTS_FROM_BASE=false
want "false turns it off" "$args/$gitlog" "ci . --sarif cigua.sarif/"
run EVENT_NAME=pull_request_target BASE_SHA=$base
want "pull_request_target, which runs the base's workflow, reads the gate files of the base too" "$args" "ci . --sarif cigua.sarif --inputs-from $base"
run EVENT_NAME=pull_request_target BASE_SHA=$base IN_NEW_ONLY=true
want "and new-only compares with the base there" "$args" "ci . --sarif cigua.sarif --new-since $base"
run EVENT_NAME=pull_request_target
want "a pull_request_target without a base commit fails closed" "$args/$exit_out" "(not run)/2"
run EVENT_NAME=push BASE_SHA=$base
want "a push has no base: nothing is passed" "$args/$gitlog" "ci . --sarif cigua.sarif/"
run EVENT_NAME=schedule
want "nor a schedule" "$args" "ci . --sarif cigua.sarif"
run EVENT_NAME=pull_request BASE_SHA=$base IN_NEW_ONLY=true
want "new-only sets the revision, and inputs-from is not passed twice" "$args" "ci . --sarif cigua.sarif --new-since $base"
run EVENT_NAME=pull_request BASE_SHA=$base IN_NEW_SINCE=origin/release
want "an explicit new-since is the revision too" "$args" "ci . --sarif cigua.sarif --new-since origin/release"
run EVENT_NAME=pull_request BASE_SHA=$base IN_NEW_ONLY=true IN_INPUTS_FROM_BASE=false
want "turning it off does not turn new-only off" "$args" "ci . --sarif cigua.sarif --new-since $base"
run EVENT_NAME=pull_request
want "a pull request without a base commit fails closed, and cigua does not run" "$args/$exit_out" "(not run)/2"
run EVENT_NAME=pull_request BASE_SHA=$base GIT_MISSING=1 GIT_FETCH_FAILS=1
want "a base commit that cannot be fetched fails closed" "$args/$exit_out" "(not run)/2"
run EVENT_NAME=pull_request BASE_SHA=--output=/tmp/x
want "a base that is an option is refused" "$args/$exit_out" "(not run)/2"

echo "==> refusals"
run IN_NEW_SINCE=--output=/tmp/x
want "a revision that is an option is refused" "$args/$exit_out" "(not run)/2"
run IN_NEW_ONLY=true EVENT_NAME=pull_request BASE_SHA=$base GIT_MISSING=1 GIT_FETCH_FAILS=1
want "a base commit that cannot be fetched fails, and cigua does not run" "$args/$exit_out" "(not run)/2"

# The same with real git: a clone that holds one commit, as actions/checkout
# makes, gets the base commit of the pull request.
echo "==> real git"
mkdir -p "$work/origin" "$work/realstubs"
cp "$work/stubs/cigua" "$work/realstubs/cigua"
g() { git -C "$work/origin" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@"; }
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
g init -q -b main
echo one >"$work/origin/f"; g add f; g commit -q -m one
basesha=$(g rev-parse HEAD)
echo two >"$work/origin/f"; g commit -q -am two
g config uploadpack.allowAnySHA1InWant true
git clone -q --depth=1 "file://$work/origin" "$work/clone"
if git -C "$work/clone" cat-file -e "$basesha^{commit}" 2>/dev/null; then ko "the clone should not have the base commit"; else ok "the shallow clone lacks the base commit"; fi
rm -f "$work/cigua.args"
(cd "$work/clone" && env -i PATH="$work/realstubs:$PATH" HOME="$work" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null WORK="$work" GITHUB_OUTPUT="$work/output" IN_PATH=. IN_SARIF=s.sarif IN_NEW_ONLY=true EVENT_NAME=pull_request BASE_SHA="$basesha" bash "$script" >/dev/null 2>"$work/stderr") || true
want "new-only fetched it and passed its hash" "$(cat "$work/cigua.args" 2>/dev/null)" "ci . --sarif s.sarif --new-since $basesha"
# inputs-from-base is on without any input, as in a workflow that sets none.
rm -rf "$work/clone"
git clone -q --depth=1 "file://$work/origin" "$work/clone"
rm -f "$work/cigua.args"
(cd "$work/clone" && env -i PATH="$work/realstubs:$PATH" HOME="$work" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null WORK="$work" GITHUB_OUTPUT="$work/output" IN_PATH=. IN_SARIF=s.sarif IN_INPUTS_FROM_BASE=true EVENT_NAME=pull_request BASE_SHA="$basesha" bash "$script" >/dev/null 2>"$work/stderr") || true
want "inputs-from-base fetched it and passed its hash" "$(cat "$work/cigua.args" 2>/dev/null)" "ci . --sarif s.sarif --inputs-from $basesha"

echo "==> action.yml"
for input in baseline exceptions new-since new-only inputs-from-base; do
  if grep -qE "^  ${input}:" "$here/../scan/action.yml"; then ok "input $input"; else ko "input $input missing"; fi
done
for env in IN_BASELINE IN_EXCEPTIONS IN_NEW_SINCE IN_NEW_ONLY IN_INPUTS_FROM_BASE EVENT_NAME BASE_SHA; do
  if grep -qE "^ *${env}: " "$here/../scan/action.yml"; then ok "env $env"; else ko "env $env missing"; fi
done
grep -qF 'github.event.pull_request.base.sha' "$here/../scan/action.yml" && ok "base sha" || ko "base sha missing"

[ "$fail" = 0 ] || { echo FAIL; exit 1; }
echo PASS
