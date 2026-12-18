#!/bin/sh
# Tests for .github/workflows/intel.yml (B517). The workflow cannot run here,
# so its guarantees are checked as text, and the script of the issue step is
# extracted and run with a stub `gh` for each outcome of the canary steps.
#   sh hack/intel-workflow-test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$here/..
wf=$repo/.github/workflows/intel.yml
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok() { printf '  PASS %s\n' "$1"; }
ko() { printf '  FAIL %s\n' "$1"; fail=1; }
check() { if "$@" >/dev/null 2>&1; then ok "$name"; else ko "$name: $*"; fi; }

# step NAME: the text of one step (from its "- name:" line to the next step).
step() { awk -v n="      - name: $1" '$0 == n { on = 1; print; next } /^      - / { on = 0 } on' "$wf"; }
# script NAME: the body of the step's `run: |` block, unindented.
script() { step "$1" | awk '/^        run: \|/ { on = 1; next } on { sub(/^          /, ""); print }'; }

echo "==> intel.yml"
canaries="Sync registry name lists|Check Bench dataset pins|Diff the catalog against MITRE ATLAS"
echo "$canaries" | tr '|' '\n' | while IFS= read -r n; do
  step "$n" >"$work/step"
  name="canary [$n] is continue-on-error"; check grep -q '^        continue-on-error: true' "$work/step"
  name="canary [$n] has an id the issue step reads"; check grep -q '^        id: [a-z]' "$work/step"
done
step "Sync advisories" >"$work/step"
name="the advisory sync itself is not continue-on-error"; if grep -q '^        continue-on-error' "$work/step"; then ko "$name"; else ok "$name"; fi
script "Sync registry name lists" >"$work/s"
name="the name-list step uses pipefail (sync | tee must not hide a failed sync)"; check grep -q 'set -o pipefail' "$work/s"

issue="Open an issue when something is new or a canary failed"
step "$issue" >"$work/step"
name="the issue step runs after a failed canary (not skipped by the default success())"; check grep -q "if: \${{ !cancelled() && steps.advisories.outcome == 'success' }}" "$work/step"
for c in names bench atlas; do
  name="the issue step takes the outcome of $c through env:"; check grep -qE "^          [A-Z]+_OUTCOME: \\$\\{\\{ steps\\.$c\\.outcome \\}\\}" "$work/step"
done
step "Fail when a canary failed" >"$work/step"
name="a last step turns the job red when a canary failed"; check grep -q "steps.names.outcome == 'failure'" "$work/step"
name="  for the bench and ATLAS canaries too"; check sh -c "grep -q \"steps.bench.outcome == 'failure'\" '$work/step' && grep -q \"steps.atlas.outcome == 'failure'\" '$work/step'"
name="  and it comes after the issue step"; check [ "$(grep -n 'name: Fail when a canary failed' "$wf" | cut -d: -f1)" -gt "$(grep -n "name: $issue" "$wf" | cut -d: -f1)" ]

# No ${{ }} inside any run script: step output and inputs reach a shell line
# only through env:.
name="no run script interpolates \${{ }}"
if sed 's/^ *#.*//' "$wf" | awk '/^ *run: / { on = 1; if ($0 ~ /\$\{\{/) print NR": "$0; next } /^ *[a-z-]+:/ && !/^          / { on = 0 } on && /\$\{\{/ { print NR": "$0 }' | grep . >"$work/hits"; then ko "$name: $(cat "$work/hits")"; else ok "$name"; fi

# --- the issue step, run with a stub gh ----------------------------------------
echo "==> the issue step's script"
script "$issue" >"$work/issue.sh"
name="the issue step has a script"; check [ -s "$work/issue.sh" ]
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'STUB'
#!/bin/sh
# records each call; the body file is copied because the script reuses its name
n=$(ls "$GH_DIR" | grep -c '^call' || true)
echo "$@" >"$GH_DIR/call$n"
while [ $# -gt 0 ]; do [ "$1" = --body-file ] && cp "$2" "$GH_DIR/body$n"; shift; done
[ -z "${GH_FAIL_FIRST:-}" ] || [ "$n" != 0 ] || exit 1
STUB
chmod +x "$work/bin/gh"
# run NAMES BENCH ATLAS HAD_CACHE NEW(0|1) DRIFT: run the script in a fresh directory.
run() {
  rm -rf "$work/r"; mkdir -p "$work/r/gh"; cd "$work/r"
  if [ "$5" = 1 ]; then printf 'advisories: **3 new**\n' >intel.md; else printf 'advisories: **0 new**\n' >intel.md; fi
  status=0
  env PATH="$work/bin:$PATH" GH_DIR="$work/r/gh" GITHUB_STEP_SUMMARY="$work/r/summary" GITHUB_REPOSITORY=o/r \
    NAMES_OUTCOME="$1" BENCH_OUTCOME="$2" ATLAS_OUTCOME="$3" RUN_URL=https://example.test/run/1 \
    ${4:+had_cache=$4} ${6:+drift=$6} ${GH_FAIL_FIRST:+GH_FAIL_FIRST=1} \
    bash -e "$work/issue.sh" >"$work/r/out" 2>&1 || status=$?
  cd "$repo"
}
issued() { [ -f "$work/r/gh/call0" ]; }
body_has() { grep -qF -- "$1" "$work/r/gh/body0"; }
nobody() { ! issued; }

run success success success true 0 ""
name="all canaries well and nothing new: no issue"; check nobody
run success success success true 1 ""
name="new advisories: an issue with them"; check issued; name="  carrying the advisory report"; check body_has "3 new"
name="  and no canary section"; if body_has "Canary steps"; then ko "$name"; else ok "$name"; fi
run success success success true 0 true
name="drift only: an issue"; check issued
run success success success "" 1 ""
name="first run (no cache): no issue"; check nobody
run success failure success true 0 ""
name="a failed Bench canary with nothing new: an issue"; check issued
name="  names the canary and its outcome"; check body_has "Bench dataset pins: failure"
name="  names the run"; check body_has "https://example.test/run/1"
name="  and does not list the canaries that passed"; if body_has "MITRE ATLAS diff"; then ko "$name"; else ok "$name"; fi
run failure success failure true 1 ""
name="two failed canaries and new advisories: both in one issue"; check issued
name="  both canaries named"; check sh -c "grep -qF 'Registry name lists (CG-CODE-004): failure' '$work/r/gh/body0' && grep -qF 'MITRE ATLAS diff: failure' '$work/r/gh/body0'"
name="  and the advisories"; check body_has "3 new"
run success success skipped "" 0 ""
name="a canary that was skipped is reported even on the first run"; check issued
name="  as skipped"; check body_has "MITRE ATLAS diff: skipped"
# a hostile outcome value stays data: it is printed, never run
run 'success$(touch /tmp/intel-pwned-$$)' success success true 0 ""
name="an outcome value with shell syntax is data"; check issued
name="  and ran nothing"; if ls /tmp/intel-pwned-* >/dev/null 2>&1; then ko "$name"; rm -f /tmp/intel-pwned-*; else ok "$name"; fi
GH_FAIL_FIRST=1 run success failure success true 0 ""
name="when the labelled issue cannot be made, one without the label is"; check [ -f "$work/r/gh/call1" ]
name="  and the retry does not carry the label"; if grep -q -- --label "$work/r/gh/call1"; then ko "$name"; else ok "$name"; fi
unset GH_FAIL_FIRST

[ $fail = 0 ] && echo "==> intel workflow: PASS" || { echo "==> intel workflow: FAIL"; exit 1; }
