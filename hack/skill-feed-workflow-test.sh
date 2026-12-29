#!/bin/sh
# Tests for .github/workflows/skill-feed.yml. The workflow cannot run here: no
# OIDC identity, no release. Its guarantees are checked as text, against what a
# client trusts, and the build and publish scripts run with a test record and a
# stub `gh`. What signs, and what verifies the signature, is not run.
#   sh hack/skill-feed-workflow-test.sh
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
wf=$repo/.github/workflows/skill-feed.yml
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok() { printf '  PASS %s\n' "$1"; }
ko() { printf '  FAIL %s\n' "$1"; fail=1; }
check() { if "$@" >/dev/null 2>&1; then ok "$name"; else ko "$name: $*"; fi; }
refuse() { if "$@" >/dev/null 2>&1; then ko "$name: $*"; else ok "$name"; fi; }

# step NAME: the text of one step; script NAME: the body of its `run: |`.
step() { awk -v n="      - name: $1" '$0 == n { on = 1; print; next } /^      (- |#)/ { on = 0 } on' "$wf"; }
script() { step "$1" | awk '/^        run: \|/ { on = 1; next } on { sub(/^          /, ""); print }'; }
line() { grep -n "$1" "$wf" | head -1 | cut -d: -f1; }

echo "==> skill-feed.yml"
trusted=$(sed -n 's/^	DefaultIdentity = "\(.*\)"$/\1/p' "$repo/adapters/outbound/indicators/verify.go")
name="a client trusts this file on main"; check [ "$trusted" = "https://github.com/Ayege/Cigua/.github/workflows/skill-feed.yml@refs/heads/main" ]
name="it signs on main only"; check grep -qx "    if: github.ref == 'refs/heads/main'" "$wf"
name="it is started by hand and by nothing else"
if [ "$(awk '/^on:/ { on = 1; next } /^[a-z]/ { on = 0 } on && /^  [a-z]/' "$wf")" = "  workflow_dispatch:" ]; then ok "$name"; else ko "$name"; fi
name="the workflow's token is read-only"; check [ "$(awk '/^permissions:/ { getline; print }' "$wf")" = "  contents: read" ]
name="every job waits for the reviewer of skill-feed"
if [ "$(grep -c '^    runs-on:' "$wf")" = 1 ] && [ "$(grep '^ *environment:' "$wf")" = "    environment: skill-feed" ]; then ok "$name"; else ko "$name"; fi
name="  and refuses to run without one, before it builds or signs"
if [ "$(step "Refuse to run without a reviewer" | tail -1)" = '        run: sh hack/skill-feed-protection.sh --job "$GITHUB_REPOSITORY"' ] &&
  [ "$(line 'name: Refuse to run without a reviewer')" -lt "$(line 'name: Build the feed')" ] && [ "$(line 'name: Build the feed')" -lt "$(line 'name: Sign the feed')" ]; then ok "$name"; else ko "$name"; fi
name="  with no condition on a step"; refuse grep -qE '^ {6,}(- )?if:' "$wf"
name="the job writes releases, signs, reads its protection, nothing else"
if [ "$(awk '/^    permissions:/ { on = 1; next } on && /^      [a-z-]+:/ { print $1 $2; next } { on = 0 }' "$wf")" = "$(printf 'contents:write\nid-token:write\nactions:read')" ]; then ok "$name"; else ko "$name"; fi
name="cosign is the version a client asks for"
check grep -q "cosign-release: v$(sed -n 's/^	MinCosign = "\(.*\)"$/\1/p' "$repo/adapters/outbound/indicators/verify.go")}" "$wf"
name="no run script interpolates \${{ }}"
if sed 's/^ *#.*//' "$wf" | awk '/^ *run: / { on = 1; if ($0 ~ /\$\{\{/) print; next } /^ *(- )?[a-z-]+:/ && !/^          / { on = 0 } on && /\$\{\{/' | grep . >"$work/hits"; then ko "$name: $(cat "$work/hits")"; else ok "$name"; fi
name="the client's check comes after signing"
check [ "$(line 'name: Sign the feed')" -lt "$(line 'name: Read the feed as a client does')" ]
name="  and before publishing"
check [ "$(line 'name: Read the feed as a client does')" -lt "$(line 'name: Publish the feed')" ]
name="  and no step goes on after a failure"; refuse grep -qE 'continue-on-error|always\(\)|cancelled\(\)' "$wf"
name="the feed is published under the name a client fetches"
check grep -q "releases/download/skill-indicators/skill-indicators.json\"" "$repo/adapters/outbound/indicators/source.go"

echo "==> its scripts"
script "Build the feed" >"$work/build.sh"
script "Publish the feed" >"$work/publish.sh"
name="the build step has a script"; check [ -s "$work/build.sh" ]
name="the publish step has a script"; check [ -s "$work/publish.sh" ]
# The build runs in a copy with the program built once, so nothing is written
# into this tree.
(cd "$repo" && go build -o "$work/skill-feed" ./hack/skill-feed)
mkdir -p "$work/bin" "$work/r/hack/skill-feed/records"
cat >"$work/bin/go" <<'STUB'
#!/bin/sh
[ "$1 $2" = "run ./hack/skill-feed" ] || exit 9
shift 2
exec "$TOOL" "$@"
STUB
cat >"$work/bin/gh" <<'STUB'
#!/bin/sh
echo "$@" >>"$GH_LOG"
[ "$1 $2" != "release view" ] || [ -n "${HAS_RELEASE:-}" ]
STUB
chmod +x "$work/bin/go" "$work/bin/gh"
build() { (cd "$work/r" && rm -f skill-indicators.json && env PATH="$work/bin:$PATH" TOOL="$work/skill-feed" DAYS="$1" GITHUB_STEP_SUMMARY="$work/summary" bash -e "$work/build.sh"); }
name="no records: nothing is built"; refuse build 90
build 90 >"$work/out" 2>&1 || true
name="  for that reason"; check grep -q "nothing to publish" "$work/out"
cat >"$work/r/hack/skill-feed/records/test.json" <<'JSON'
{"campaign":"test-data","date":"2026-12-01","source":{"name":"test data","url":"https://reports.example.org/1","licence":"MIT"},"indicators":[{"kind":"host","value":"bad.example"}]}
JSON
name="a record becomes a feed"; check build 90
name="  that is there"; check [ -s "$work/r/skill-indicators.json" ]
name="a number of days that is none is refused"; refuse build '90; touch pwned'
name="  and ran nothing"; refuse [ -e "$work/r/pwned" ]
publish() { : >"$work/gh.log"; env PATH="$work/bin:$PATH" GH_LOG="$work/gh.log" GITHUB_REPOSITORY=o/r GITHUB_SHA=0123abc bash -e "$work/publish.sh"; }
name="the first run makes the release"; check publish
name="  not as the latest one"; check grep -q "release create skill-indicators .*--prerelease --latest=false" "$work/gh.log"
name="  and uploads the feed with its signature"; check grep -q "release upload skill-indicators skill-indicators.json skill-indicators.json.sigstore.json" "$work/gh.log"
name="a later run"; HAS_RELEASE=1; export HAS_RELEASE; check publish
name="  makes no second release"; refuse grep -q "release create" "$work/gh.log"

echo "==> skill-feed-protection.sh"
# gh answers from files and curl gives a token whose claims are $CLAIMS.
cat >"$work/bin/gh" <<'STUB'
#!/bin/sh
echo "$@" >>"$GH_LOG"
case "$2" in
  repos/o/r) [ -n "${REPO_READABLE:-}" ] ;;
  repos/o/r/environments/skill-feed)
    [ -z "${GH_FAILS:-}" ] || { echo "gh: $GH_FAILS" >&2; exit 1; }
    printf '%s' "$ANSWER" ;;
  *) exit 9 ;;
esac
STUB
cat >"$work/bin/curl" <<'STUB'
#!/bin/sh
grep -q '^Authorization: bearer secret-request-token$' || exit 9
case "$*" in *secret-request-token*) exit 9 ;; esac
[ -n "${CLAIMS:-}" ] || exit 22
printf '{"value":"e30.%s.c2ln"}' "$(printf '%s' "$CLAIMS" | base64 | tr -d '=\n' | tr '/+' '_-')"
STUB
chmod +x "$work/bin/gh" "$work/bin/curl"
# want NAME CODE TEXT ARGS...: the script's exit code and a text it prints.
want() {
  name=$1 code=$2 text=$3 got=0
  shift 3
  env PATH="$work/bin:$PATH" GH_LOG="$work/gh.log" sh "$repo/hack/skill-feed-protection.sh" "$@" >"$work/out" 2>&1 || got=$?
  if [ "$got" = "$code" ] && grep -qF "$text" "$work/out"; then ok "$name"; else ko "$name: exit $got, $(cat "$work/out")"; fi
}
reviewers='{"type":"required_reviewers","prevent_self_review":false,"reviewers":[{"type":"User","reviewer":{"login":"someone"}}]}'
branches='"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}'
good="{\"name\":\"skill-feed\",\"can_admins_bypass\":false,$branches,\"protection_rules\":[{\"type\":\"branch_policy\"},$reviewers]}"
export ANSWER GH_FAILS REPO_READABLE CLAIMS ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_ID_TOKEN_REQUEST_TOKEN
GH_FAILS='' REPO_READABLE=1 CLAIMS='' ACTIONS_ID_TOKEN_REQUEST_URL='' ACTIONS_ID_TOKEN_REQUEST_TOKEN=''
ANSWER=$good; want "a required reviewer is on" 0 "someone" o/r
ANSWER="{\"name\":\"skill-feed\",\"can_admins_bypass\":false,\"deployment_branch_policy\":null,\"protection_rules\":[$reviewers]}"
want "  a missing limit to main is said, and not refused" 0 "any branch" o/r
ANSWER='{"name":"skill-feed","can_admins_bypass":false,"protection_rules":[]}'
want "an environment that GitHub made by itself, with no rule" 1 "no required reviewer" o/r
ANSWER='{"name":"skill-feed","can_admins_bypass":false,"protection_rules":[{"type":"wait_timer","wait_timer":5},{"type":"required_reviewers","reviewers":[]}]}'
want "a rule that names nobody" 1 "no required reviewer" o/r
ANSWER=$(printf '%s' "$good" | sed 's/"can_admins_bypass":false/"can_admins_bypass":true/'); want "administrators can bypass the reviewer" 1 "bypass" o/r
ANSWER=$(printf '%s' "$good" | sed 's/"can_admins_bypass":false,//'); want "  or GitHub does not say" 1 "bypass" o/r
ANSWER=$(printf '%s' "$good" | sed 's/"name":"skill-feed"/"name":"other"/'); want "the answer is of another environment" 2 "cannot tell" o/r
for a in '' '[]' 'null' '<html>' '{"message":"moved"}'; do ANSWER=$a; want "an answer that is no environment: '$a'" 2 "cannot tell" o/r; done
ANSWER=$good
GH_FAILS='Not Found (HTTP 404)'; want "no environment" 1 "there is no environment skill-feed" o/r
REPO_READABLE=''; want "  a repository that cannot be read" 2 "cannot tell" o/r
REPO_READABLE=1 GH_FAILS='Resource not accessible by integration (HTTP 403)'; want "no permission to read it" 2 "cannot tell" o/r
GH_FAILS=''
for a in 'o' 'o/r/x' '../r' 'o/..' 'o/r?x=1' '-X/r' 'o/r r' '/r' 'o/'; do want "no repository: '$a'" 2 "usage" "$a"; done
want "in a run that cannot ask for a token" 2 "id-token" --job o/r
ACTIONS_ID_TOKEN_REQUEST_URL='https://token.example/?x=1' ACTIONS_ID_TOKEN_REQUEST_TOKEN=secret-request-token
want "  or is not given one" 2 "cannot tell" --job o/r
CLAIMS='{"repository":"o/r","ref":"refs/heads/main"}'; want "a run in no environment" 1 "runs in no environment" --job o/r
CLAIMS='{"environment":"skill-feed-2","sub":"repo:o/r:environment:skill-feed"}'; want "a run in another environment" 1 "runs in the environment skill-feed-2" --job o/r
CLAIMS='{"environment":"skill-feed","actor":"???>>>~~~"}'; want "a run in skill-feed" 0 "someone" --job o/r
name="  its token is not printed"; refuse grep -qE 'e30|secret' "$work/out"
ANSWER='{"name":"skill-feed","can_admins_bypass":false,"protection_rules":[]}'; want "  that has no reviewer" 1 "no required reviewer" --job o/r

[ $fail = 0 ] && echo "==> skill-feed workflow: PASS" || { echo "==> skill-feed workflow: FAIL"; exit 1; }
