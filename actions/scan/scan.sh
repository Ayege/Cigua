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

# A pull request is a pull_request or a pull_request_target event. The second
# runs the base's workflow, so it is the one where the pull request cannot
# turn these checks off: a workflow that checks out the pull request's head
# there must still read the gate's files from the base.
is_pr() { case ${EVENT_NAME:-} in pull_request | pull_request_target) return 0 ;; esac; return 1; }

# new-only compares a pull request with the commit it is based on. An explicit
# new-since wins, and new-only does nothing on other events: a push or a
# schedule has no base, and is scanned in full.
since=${IN_NEW_SINCE:-}
if [ -z "$since" ] && [ "${IN_NEW_ONLY:-}" = "true" ]; then
  if is_pr; then
    since=${BASE_SHA:-}
    [ -n "$since" ] || { echo "new-only: the pull request has no base commit" >&2; finish 2; }
  else
    echo "new-only: ${EVENT_NAME:-this event} is not a pull request, so the whole tree is scanned"
  fi
fi

# Without a revision to compare with, a pull request is still judged by the
# gate files of its base commit (inputs-from-base): the baseline, exceptions,
# profile, plugins file and policy that the pull request adds or edits would
# otherwise let its own findings through. No finding is subtracted.
inputs=""
if [ -z "$since" ] && [ "${IN_INPUTS_FROM_BASE:-true}" = "true" ] && is_pr; then
  inputs=${BASE_SHA:-}
  [ -n "$inputs" ] || { echo "inputs-from-base: the pull request has no base commit" >&2; finish 2; }
fi

# fetch_rev REV FLAG: sets $rev to a hash of a commit that this checkout has.
# actions/checkout fetches one commit, so the base is not there yet. It sets a
# variable and does not print the hash, so that finish ends the script.
fetch_rev() {
  rev=$1
  case $rev in
    -*) echo "$2: $rev is not a git revision" >&2; finish 2 ;;
  esac
  if ! git rev-parse --verify --quiet --end-of-options "$rev^{commit}" >/dev/null; then
    git fetch --no-tags --depth=1 origin "$rev" || { echo "$2: could not fetch $rev" >&2; finish 2; }
    rev=$(git rev-parse --verify --end-of-options FETCH_HEAD^{commit}) || finish 2
  fi
}

if [ -n "$since" ]; then
  fetch_rev "$since" new-since
  args+=(--new-since "$rev")
elif [ -n "$inputs" ]; then
  fetch_rev "$inputs" inputs-from-base
  args+=(--inputs-from "$rev")
fi

cigua "${args[@]}"
finish $?
