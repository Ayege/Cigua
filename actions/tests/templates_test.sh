#!/bin/sh
# Tests for the CI templates (GitLab, Azure DevOps, Jenkins, Bitbucket,
# Tekton): the installer is fetched from the release tag and checked against
# the SHA-256 pinned in the template before it runs. No network.
#   sh actions/tests/templates_test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
actions=$here/..
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok() { printf '  PASS %s\n' "$1"; }
ko() { printf '  FAIL %s\n' "$1"; fail=1; }
check() { if "$@" >/dev/null 2>&1; then ok "$name"; else ko "$name: $*"; fi; }
sha256() { set -- "$(sha256sum "$1" 2>/dev/null || shasum -a 256 "$1")"; echo "${1%% *}"; }

# The steps every shell template runs, in this order and verbatim.
cat >"$work/steps" <<'STEPS'
mkdir -p .cigua
curl --fail --silent --show-error --location --proto =https --tlsv1.2 --retry 3 --output .cigua/install-cigua.sh "https://raw.githubusercontent.com/Ayege/Cigua/v${CIGUA_VERSION}/actions/install-cigua.sh"
sum=$(sha256sum .cigua/install-cigua.sh || shasum -a 256 .cigua/install-cigua.sh)
[ "${sum%% *}" = "${CIGUA_INSTALLER_SHA256:?}" ] || { echo "install-cigua.sh does not match the pinned SHA-256" >&2; exit 1; }
sh .cigua/install-cigua.sh
STEPS
shell_templates="gitlab/templates/scan.yml azure-devops/cigua-scan.yml jenkins/vars/ciguaScan.groovy bitbucket/bitbucket-pipelines.yml"
pin=$(sha256 "$actions/install-cigua.sh")

# in_order FILE: every step is in FILE, each after the one before.
in_order() {
  last=0
  while IFS= read -r step; do
    n=$(grep -nF -- "$step" "$1" | head -1 | cut -d: -f1)
    [ -n "$n" ] && [ "$n" -gt "$last" ] || return 1
    last=$n
  done <"$work/steps"
}

echo "==> templates"
for t in $shell_templates; do
  name="$t runs the checked install steps"; check in_order "$actions/$t"
  name="$t pins this tree's install-cigua.sh ($pin)"; check grep -q "$pin" "$actions/$t"
done
name="nothing downloaded is piped into a shell"
if grep -rnE '\|[[:space:]]*([A-Za-z_]+=[^[:space:]]*[[:space:]]+)*(sudo[[:space:]]+)?(ba|da|z)?sh([^[:alnum:]_.-]|$)' "$actions" --exclude-dir=tests >"$work/pipes"; then ko "$name: $(cat "$work/pipes")"; else ok "$name"; fi
name="the Tekton image has no default tag"
if grep -E 'name: image\b.*default' "$actions/tekton/cigua-scan-task.yaml" >/dev/null; then ko "$name"; else ok "$name"; fi
# The distroless cigua image has no pickle scanner (a Python script), so
# `cigua ci` there fails every scan; the worker image carries it (B127).
name="the Tekton step runs cigua from the worker image"
check grep -q 'command: \[/usr/local/bin/cigua\]' "$actions/tekton/cigua-scan-task.yaml"
name="the Tekton image is the worker image by digest"
check grep -q 'ghcr.io/ayege/cigua-worker@sha256' "$actions/tekton/cigua-scan-task.yaml"

# The steps themselves, run with a stub curl that serves $work/served.
mkdir -p "$work/stubs"
cat >"$work/stubs/curl" <<'STUB'
#!/bin/sh
echo "$*" >>"$CURL_LOG"
while [ $# -gt 1 ]; do [ "$1" = --output ] && out=$2; shift; done
[ -f "$SERVED" ] && cp "$SERVED" "$out"
STUB
chmod +x "$work/stubs/curl"
# steps [VAR=value ...]: status in $status; the fake installer leaves "ran".
steps() {
  rm -rf "$work/job"; mkdir -p "$work/job"; : >"$work/curl.log"
  status=0
  (cd "$work/job" && env PATH="$work/stubs:$PATH" CURL_LOG="$work/curl.log" SERVED="$work/served" "$@" sh -eu "$work/steps") >"$work/out" 2>&1 || status=$?
}
ran() { [ -f "$work/job/ran" ]; }
refused() { [ "$status" != 0 ] && [ ! -f "$work/job/ran" ]; }
printf '#!/bin/sh\n: >ran\n' >"$work/served"
good=$(sha256 "$work/served")

echo "==> install steps"
steps CIGUA_VERSION=1.2.3 CIGUA_INSTALLER_SHA256="$good"
name="the pinned installer runs"; check ran
name="it is fetched from the release tag"; check grep -q "https://raw.githubusercontent.com/Ayege/Cigua/v1.2.3/actions/install-cigua.sh" "$work/curl.log"
steps CIGUA_VERSION=1.2.3 CIGUA_INSTALLER_SHA256=
name="an empty pin runs nothing"; check refused
steps CIGUA_VERSION=1.2.3
name="a missing pin runs nothing"; check refused
echo ': >ran # changed upstream' >>"$work/served"
steps CIGUA_VERSION=1.2.3 CIGUA_INSTALLER_SHA256="$good"
name="a changed installer is not run"; check refused
name="a changed installer is reported"; check grep -q "does not match the pinned SHA-256" "$work/out"
rm "$work/served"
steps CIGUA_VERSION=1.2.3 CIGUA_INSTALLER_SHA256="$good"
name="a failed download runs nothing"; check refused

# A scan that could not run must fail the job, with the reason on screen.
echo "==> failures are not hidden"
templates="$shell_templates tekton/cigua-scan-task.yaml"
name="no template discards an error stream"
if (cd "$actions" && grep -nE '2>[[:space:]]*(/dev/null|&-)|&>[[:space:]]*/dev/null' $templates) >"$work/hits"; then ko "$name: $(cat "$work/hits")"; else ok "$name"; fi
name="no template ignores a failed command"
if (cd "$actions" && grep -nE '\|\|[[:space:]]*(true|:|exit 0)([[:space:]]|;|$)|set \+e|continueOnError|allow_failure|returnStatus|catchError|onError' $templates) >"$work/hits"; then ko "$name: $(cat "$work/hits")"; else ok "$name"; fi

# The Azure DevOps step as the agent runs it: macros replaced, then bash.
azure() {
  rm -rf "$work/job"; mkdir -p "$work/job/src" "$work/job/staging"; : >"$work/curl.log"
  awk '/^  - bash: \|/ { on = 1; next } /^    displayName:/ { on = 0 } on { sub(/^      /, ""); print }' "$actions/azure-devops/cigua-scan.yml" |
    sed -e "s|\$(Build.SourcesDirectory)|$work/job/src|g" -e "s|\$(Build.ArtifactStagingDirectory)|$work/job/staging|g" \
      -e 's|\${{ parameters.path }}|.|g' -e 's|\${{ parameters.[a-z]* }}||g' >"$work/azure.sh"
  status=0
  (cd "$work/job/src" && env PATH="$work/stubs:$PATH" CURL_LOG="$work/curl.log" SERVED="$work/served" "$@" bash "$work/azure.sh") >"$work/out" 2>&1 || status=$?
}
if command -v bash >/dev/null 2>&1; then
  printf '#!/bin/sh\nmkdir -p .cigua/bin\nprintf "#!/bin/sh\\n: >scanned\\n" >.cigua/bin/cigua\nchmod +x .cigua/bin/cigua\n' >"$work/served"
  azure CIGUA_VERSION=1.2.3 CIGUA_INSTALLER_SHA256="$(sha256 "$work/served")"
  name="Azure DevOps: a good install succeeds"; check [ "$status" = 0 ]
  name="Azure DevOps: the scan runs after a good install"; check [ -f "$work/job/src/scanned" ]
  printf '#!/bin/sh\necho "install-cigua: cosign is required" >&2\nexit 1\n' >"$work/served"
  azure CIGUA_VERSION=1.2.3 CIGUA_INSTALLER_SHA256="$(sha256 "$work/served")"
  name="Azure DevOps: a failed install fails the step"; check [ "$status" != 0 ]
  name="Azure DevOps: a failed install shows its error"; check grep -q "install-cigua: cosign is required" "$work/out"
  name="Azure DevOps: a failed install runs no scan"; check [ ! -f "$work/job/src/scanned" ]
  name="Azure DevOps: the SARIF folder exists for the publish step"; check [ -d "$work/job/staging/CodeAnalysisLogs" ]
fi

[ $fail = 0 ] && echo "==> templates: PASS" || { echo "==> templates: FAIL"; exit 1; }
