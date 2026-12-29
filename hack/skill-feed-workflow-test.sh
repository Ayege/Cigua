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
name="the job writes releases and signs, nothing else"
if [ "$(awk '/^    permissions:/ { on = 1; next } on && /^      [a-z-]+:/ { print $1 $2; next } { on = 0 }' "$wf")" = "$(printf 'contents:write\nid-token:write')" ]; then ok "$name"; else ko "$name"; fi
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

[ $fail = 0 ] && echo "==> skill-feed workflow: PASS" || { echo "==> skill-feed workflow: FAIL"; exit 1; }
