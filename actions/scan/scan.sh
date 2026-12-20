#!/usr/bin/env bash
# The scan step of actions/scan: builds the `cigua ci` command line from the
# action's inputs (IN_* in the environment) and runs it. It writes
# exit=<code> to $GITHUB_OUTPUT and returns 0, so that the later steps (SARIF
# upload, the gate) run whatever the scan said. Tested by
# actions/tests/scan_test.sh.
set -u

out=${GITHUB_OUTPUT:-/dev/stdout}
finish() { echo "exit=$1" >>"$out"; exit 0; }

args=(ci "$IN_PATH" --sarif "$IN_SARIF")
[ -n "${IN_PROFILE:-}" ] && args+=(--profile "$IN_PROFILE")
[ -n "${IN_PLUGINS:-}" ] && args+=(--plugins "$IN_PLUGINS")
[ -n "${IN_POLICY_DIR:-}" ] && args+=(--policy-dir "$IN_POLICY_DIR")
[ -n "${IN_POLICY_KEY:-}" ] && args+=(--policy-key "$IN_POLICY_KEY")
[ "${IN_ALLOW_UNSIGNED:-}" = "true" ] && args+=(--allow-unsigned-policy)
[ -n "${IN_BASELINE:-}" ] && args+=(--baseline "$IN_BASELINE")
[ -n "${IN_EXCEPTIONS:-}" ] && args+=(--exceptions "$IN_EXCEPTIONS")

# new-only compares a pull request with the commit it is based on. An explicit
# new-since wins, and new-only does nothing on other events: a push or a
# schedule has no base, and is scanned in full.
since=${IN_NEW_SINCE:-}
if [ -z "$since" ] && [ "${IN_NEW_ONLY:-}" = "true" ]; then
  if [ "${EVENT_NAME:-}" = "pull_request" ]; then
    since=${BASE_SHA:-}
    [ -n "$since" ] || { echo "new-only: the pull request has no base commit" >&2; finish 2; }
  else
    echo "new-only: ${EVENT_NAME:-this event} is not a pull request, so the whole tree is scanned"
  fi
fi

if [ -n "$since" ]; then
  case $since in
    -*) echo "new-since: $since is not a git revision" >&2; finish 2 ;;
  esac
  # actions/checkout fetches one commit, so the base is not there yet.
  if ! git rev-parse --verify --quiet --end-of-options "$since^{commit}" >/dev/null; then
    git fetch --no-tags --depth=1 origin "$since" || { echo "new-since: could not fetch $since" >&2; finish 2; }
    since=$(git rev-parse --verify --end-of-options FETCH_HEAD^{commit}) || finish 2
  fi
  args+=(--new-since "$since")
fi

cigua "${args[@]}"
finish $?
