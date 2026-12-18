#!/bin/sh
# Tests for hack/release-check.sh, hack/release-image.sh and the shape of
# .github/workflows/release.yml (B126, B404, B463). No network, no docker, no
# GitHub: the workflow cannot run here, so the logic it calls is tested as
# scripts and the workflow's own guarantees (what the dry run can reach, what
# is pinned, where the tag is read) are checked as text.
#   sh hack/release-check-test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$here/..
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok() { printf '  PASS %s\n' "$1"; }
ko() { printf '  FAIL %s\n' "$1"; fail=1; }
check() { if "$@" >/dev/null 2>&1; then ok "$name"; else ko "$name: $*"; fi; }
sha256() { set -- "$(sha256sum "$1" 2>/dev/null || shasum -a 256 "$1")"; echo "${1%% *}"; }

# tree: a fresh copy of the files the check reads, in $work/tree.
tree() {
  rm -rf "$work/tree"; mkdir -p "$work/tree/deploy/helm/cigua" "$work/tree/sdk/python/src/cigua_sdk"
  cp -R "$repo/actions" "$work/tree/actions"
  cp "$repo/deploy/helm/cigua/Chart.yaml" "$work/tree/deploy/helm/cigua/"
  cp "$repo/sdk/python/pyproject.toml" "$work/tree/sdk/python/"
  cp "$repo/sdk/python/src/cigua_sdk/__init__.py" "$work/tree/sdk/python/src/cigua_sdk/"
}
# rc TAG: runs the check on $work/tree; stdout in $work/stdout, stderr in $work/stderr.
rc() { status=0; sh "$repo/hack/release-check.sh" "$1" "$work/tree" >"$work/stdout" 2>"$work/stderr" || status=$?; }
passes() { [ "$status" = 0 ]; }
refused() { [ "$status" != 0 ] && [ ! -s "$work/stdout" ]; }   # fails, and writes no output for $GITHUB_OUTPUT
said() { grep -qF -- "$1" "$work/stderr"; }

echo "==> this tree"
appv=$(sed -n 's/^appVersion: "\(.*\)"/\1/p' "$repo/deploy/helm/cigua/Chart.yaml" | head -1)
status=0; sh "$repo/hack/release-check.sh" "v$appv" "$repo" >"$work/stdout" 2>"$work/stderr" || status=$?
name="the tree passes for the tag its chart names (v$appv): $(cat "$work/stderr")"; check passes
# This is the check the release job makes; here it is a CI gate too, so a bump
# of the chart without the examples and the pins in actions/ fails before the tag.

echo "==> the tag is data"
tree
for bad in "" v v1 v1.2 1.2.3 vv1.2.3 v01.2.3 v1.2.3+meta v1.2.3- v1.2.3-rc..1 'v1.2.3 ' 'v1.2.3;id' 'v1.2.3$(id)' 'v1.2.3`id`' 'v1.2.3|x' 'v1.2.3"' "v1.2.3'" 'v1.2.3/../x' 'v1.2.3-a b' 'V1.2.3' 'refs/tags/v1.2.3' \
  "$(printf 'v1.2.3\nx')" "$(printf 'x\nv1.2.3')" "$(printf 'v1.2.3\nversion=9.9.9')" "v1.2.3-$(printf 'a%.0s' $(seq 1 70))"; do
  rc "$bad"
  name="a tag of shape [$(printf '%s' "$bad" | head -c 30 | tr '\n' '|')] is refused with no output"; check refused
  # by the shape check itself, not only because no file names that version
  name="  as a tag of the wrong shape"; check said "tag must look like"
done
name="a missing tag is refused"; status=0; sh "$repo/hack/release-check.sh" >"$work/stdout" 2>"$work/stderr" || status=$?; check refused

echo "==> versions"
tree
sed -i.bak 's/^appVersion: ".*"/appVersion: "7.8.9"/' "$work/tree/deploy/helm/cigua/Chart.yaml"
sed -i.bak "s/^version = \".*\"/version = \"7.8.9\"/" "$work/tree/sdk/python/pyproject.toml"
sed -i.bak 's/^__version__ = ".*"/__version__ = "7.8.9"/' "$work/tree/sdk/python/src/cigua_sdk/__init__.py"
grep -rl "$appv" "$work/tree/actions" | xargs sed -i.bak "s/$appv/7.8.9/g"
find "$work/tree" -name '*.bak' -delete
pin=$(sha256 "$work/tree/actions/install-cigua.sh")
rc v7.8.9
# the example edit changed the installer: re-pin it the way a maintainer would
old=$(grep -oE '[0-9a-f]{64}' "$work/tree/actions/azure-devops/cigua-scan.yml" | head -1)
grep -rl "$old" "$work/tree/actions" | xargs sed -i.bak "s/$old/$pin/g"; find "$work/tree" -name '*.bak' -delete
rc v7.8.9
name="a consistent tree passes"; check passes
name="it prints version and prerelease for GITHUB_OUTPUT"; check [ "$(cat "$work/stdout")" = "version=7.8.9
prerelease=false" ]
cp -R "$work/tree" "$work/good"
restore() { rm -rf "$work/tree"; cp -R "$work/good" "$work/tree"; pin=$(sha256 "$work/tree/actions/install-cigua.sh"); }

rc v7.8.8
name="a tag other than the chart's appVersion is refused"; check refused
name="  and the chart named"; check said "appVersion"
restore; sed -i.bak 's/^appVersion: ".*"/appVersion: "7.8.9-rc.1"/' "$work/tree/deploy/helm/cigua/Chart.yaml"; rc v7.8.9
name="a chart appVersion with a pre-release part does not match a stable tag"; check refused
restore; sed -i.bak 's/^version = ".*"/version = "7.8.8"/' "$work/tree/sdk/python/pyproject.toml"; rc v7.8.9
name="an SDK version other than the tag is refused for a stable tag"; check refused
name="  and the SDK named"; check said "pyproject.toml"
restore; rm "$work/tree/sdk/python/pyproject.toml"; rc v7.8.9
name="a missing pyproject is refused for a stable tag"; check refused
restore; sed -i.bak 's/^__version__ = ".*"/__version__ = "7.8.8"/' "$work/tree/sdk/python/src/cigua_sdk/__init__.py"; rc v7.8.9
name="an SDK __version__ other than the tag is refused for a stable tag"; check refused
name="  and the package named"; check said "__init__.py"
restore; rm "$work/tree/sdk/python/src/cigua_sdk/__init__.py"; rc v7.8.9
name="a missing SDK __init__.py is refused for a stable tag"; check refused

echo "==> pre-release tags"
restore
find "$work/tree/actions" -type f ! -path '*/tests/*' | while IFS= read -r f; do sed -i.bak 's/7\.8\.9/7.8.9-rc.1/g' "$f"; rm -f "$f.bak"; done
sed -i.bak 's/^appVersion: ".*"/appVersion: "7.8.9-rc.1"/' "$work/tree/deploy/helm/cigua/Chart.yaml"
sed -i.bak "s/^version = \".*\"/version = \"7.8.8\"/" "$work/tree/sdk/python/pyproject.toml"
old=$(grep -oE '[0-9a-f]{64}' "$work/tree/actions/azure-devops/cigua-scan.yml" | head -1); pin=$(sha256 "$work/tree/actions/install-cigua.sh")
grep -rl "$old" "$work/tree/actions" | xargs sed -i.bak "s/$old/$pin/g"; find "$work/tree" -name '*.bak' -delete
rc v7.8.9-rc.1
name="a pre-release tag passes without an SDK version that matches"; check passes
name="  and it says prerelease=true"; check grep -qx "prerelease=true" "$work/stdout"
name="  and version without the v"; check grep -qx "version=7.8.9-rc.1" "$work/stdout"
rc v7.8.9
name="the stable tag does not match a pre-release tree"; check refused

echo "==> the installer and the pinned hash"
restore
echo '# changed after the pins were taken' >>"$work/tree/actions/install-cigua.sh"
rc v7.8.9
name="a changed installer fails the release"; check refused
name="  and says which hash the installer has now"; check said "$(sha256 "$work/tree/actions/install-cigua.sh")"
for t in gitlab/templates/scan.yml azure-devops/cigua-scan.yml jenkins/vars/ciguaScan.groovy bitbucket/bitbucket-pipelines.yml; do
  restore; sed -i.bak "s/$pin/$(printf '0%.0s' $(seq 1 64))/" "$work/tree/actions/$t"; rm -f "$work/tree/actions/$t.bak"; rc v7.8.9
  name="$t with another hash fails the release"; check refused
  restore; sed -i.bak "s/$pin//" "$work/tree/actions/$t"; rm -f "$work/tree/actions/$t.bak"; rc v7.8.9
  name="$t with no hash fails the release"; check refused
  restore; sed -i.bak "s/$pin/${pin}0/" "$work/tree/actions/$t"; rm -f "$work/tree/actions/$t.bak"; rc v7.8.9
  name="$t with the hash and a character more fails the release"; check refused
  restore; echo "# also $(printf 'a%.0s' $(seq 1 64))" >>"$work/tree/actions/$t"; rc v7.8.9
  name="$t with a second, other hash fails the release"; check refused
done
restore; rm "$work/tree/actions/bitbucket/bitbucket-pipelines.yml"; rc v7.8.9
name="a missing template fails the release"; check refused

echo "==> the version examples in actions/"
for f in README.md install-cigua.sh gitlab/templates/scan.yml azure-devops/cigua-scan.yml jenkins/vars/ciguaScan.groovy bitbucket/bitbucket-pipelines.yml tekton/cigua-scan-task.yaml; do
  restore; sed -i.bak 's/7\.8\.9/0.2.0/' "$work/tree/actions/$f"; rm -f "$work/tree/actions/$f.bak"
  # an edit of the installer changes its hash, so restore the pins it carries
  now=$(sha256 "$work/tree/actions/install-cigua.sh")
  for t in gitlab/templates/scan.yml azure-devops/cigua-scan.yml jenkins/vars/ciguaScan.groovy bitbucket/bitbucket-pipelines.yml; do
    sed -i.bak "s/$pin/$now/" "$work/tree/actions/$t"; rm -f "$work/tree/actions/$t.bak"
  done
  rc v7.8.9
  name="$f with an example of another release fails the release"; check refused
  name="  and the file is named"; check said "$f"
done
restore
printf '      - uses: some/action@%s # v1.2.3\n' "$(printf 'a%.0s' $(seq 1 40))" >>"$work/tree/actions/scan/action.yml"
rc v7.8.9
name="the version comment of a pinned action in actions/ is not an example"; check passes
restore; printf '  - uses: ayege/cigua/actions/scan@v0.2.0\n' >>"$work/tree/actions/README.md"; rc v7.8.9
name="a uses: example that names another release by tag fails the release"; check refused
restore; mkdir -p "$work/tree/actions/new"; echo 'install 0.0.1' >"$work/tree/actions/new/x.yml"; rc v7.8.9
name="an example in a file added under actions/ is checked too"; check refused
restore; mkdir -p "$work/tree/actions/tests"; echo 'CIGUA_VERSION=1.2.3 in a fixture' >"$work/tree/actions/tests/x.sh"; rc v7.8.9
name="the tests of actions/ may use any version"; check passes

# --- release-archive-check.sh ---------------------------------------------------
echo "==> release-archive-check.sh (B369)"
arch() { sh "$repo/hack/release-archive-check.sh" "$work/dist" >"$work/stdout" 2>"$work/stderr"; }
# dist [OMIT]: archives as goreleaser writes them, without the path OMIT in the linux_amd64 one.
dist() {
  rm -rf "$work/dist" "$work/pl"; mkdir -p "$work/dist" "$work/pl/plugins/pickle-scanner"
  for os in linux darwin windows; do for a in amd64 arm64; do
    x=; [ "$os" = windows ] && x=.exe
    (cd "$work/pl" && : >"cigua$x" && : >"cigua-agent-config-scanner$x" && : >plugins/pickle-scanner/scanner.py)
    files="cigua$x cigua-agent-config-scanner$x plugins/pickle-scanner/scanner.py"
    if [ "$os-$a" = linux-amd64 ] && [ -n "${1:-}" ]; then files=$(printf '%s\n' $files | grep -vxF "$1" | tr '\n' ' '); fi
    (cd "$work/pl" && tar -czf "$work/dist/cigua_1.2.3_${os}_$a.tar.gz" $files)
  done; done
}
dist
name="an archive set with the required paths passes"; status=0; arch || status=$?; check [ "$status" = 0 ]
for p in cigua cigua-agent-config-scanner plugins/pickle-scanner/scanner.py; do
  dist "$p"; status=0; arch || status=$?
  name="an archive without $p fails"; check [ "$status" != 0 ]
  name="  and names it"; check grep -qF "does not contain $p" "$work/stderr"
done
dist; rm "$work/dist/cigua_1.2.3_darwin_arm64.tar.gz"; status=0; arch || status=$?
name="a missing platform archive fails"; check [ "$status" != 0 ]
name="  and names it"; check grep -qF "darwin_arm64" "$work/stderr"
dist; cp "$work/dist/cigua_1.2.3_linux_arm64.tar.gz" "$work/dist/cigua_1.2.4_linux_arm64.tar.gz"; status=0; arch || status=$?
name="two archives for one platform fail (the installer needs one)"; check [ "$status" != 0 ]
dist; rm "$work/dist/"*; status=0; arch || status=$?
name="an empty dist fails"; check [ "$status" != 0 ]
rm -rf "$work/dist"; status=0; arch || status=$?
name="a missing dist fails"; check [ "$status" != 0 ]
# "./cigua" or a wrapping directory is not what the installer extracts.
dist; rm -rf "$work/pl2"; mkdir -p "$work/pl2/cigua_1.2.3_linux_amd64/plugins/pickle-scanner"
(cd "$work/pl2/cigua_1.2.3_linux_amd64" && : >cigua && : >cigua-agent-config-scanner && : >plugins/pickle-scanner/scanner.py)
(cd "$work/pl2" && tar -czf "$work/dist/cigua_1.2.3_linux_amd64.tar.gz" cigua_1.2.3_linux_amd64)
status=0; arch || status=$?
name="archives wrapped in a directory fail"; check [ "$status" != 0 ]
dist; (cd "$work/pl" && tar -czf "$work/dist/cigua_1.2.3_linux_amd64.tar.gz" ./cigua ./cigua-agent-config-scanner ./plugins/pickle-scanner/scanner.py)
status=0; arch || status=$?
name="entries named with a leading ./ fail"; check [ "$status" != 0 ]
dist; printf 'not a tar' >"$work/dist/cigua_1.2.3_linux_amd64.tar.gz"; status=0; arch || status=$?
name="an archive that cannot be read fails"; check [ "$status" != 0 ]
# One list of paths: the installer extracts what the check requires.
inst=$repo/actions/install-cigua.sh
for p in $(sh "$repo/hack/release-archive-check.sh" --paths); do
  case $p in
    */*) name="the installer extracts $p"; check sh -c "grep -qxF 'pickle=$p' '$inst'" ;;
    *) name="the installer extracts $p"; check sh -c "grep -E '^tar -xzof .* $p( |\$)' '$inst' || grep -E '^tar -xzof .*[ ]$p[ ]' '$inst'" ;;
  esac
done
# ...and the check requires every path the installer extracts.
want=$(sh "$repo/hack/release-archive-check.sh" --paths | sort | tr '\n' ' ')
got=$(grep -E '^tar -xzof ' "$inst" | sed 's/.*-C "\$stage" //; s/ *||.*//; s/"\$pickle"/plugins\/pickle-scanner\/scanner.py/' | tr ' ' '\n' | grep . | sort | tr '\n' ' ')
name="the check requires each path the installer extracts"; check [ -n "$got" ] && [ "$got" = "$want" ]
name="goreleaser puts the scanner in the archive at the same path"; check sh -c "grep -qE 'files: \[.*plugins/pickle-scanner/scanner.py' '$repo/.goreleaser.yaml'"
for j in binaries snapshot; do
  job_text=$(awk -v n="$j" '$0 == "  " n ":" { on = 1; next } /^  [a-z][a-z-]*:/ { on = 0 } on' "$repo/.github/workflows/release.yml")
  gr=$(printf '%s\n' "$job_text" | grep -n 'goreleaser/goreleaser-action@' | head -1 | cut -d: -f1)
  ck=$(printf '%s\n' "$job_text" | grep -n 'release-archive-check.sh' | head -1 | cut -d: -f1)
  name="$j lists the archives after goreleaser built them"; check [ -n "$gr" ] && [ -n "$ck" ] && [ "$ck" -gt "$gr" ]
done
job_text=$(awk '$0 == "  binaries:" { on = 1; next } /^  [a-z][a-z-]*:/ { on = 0 } on' "$repo/.github/workflows/release.yml")
name="the release job checks the archives before it attests them"; check [ "$(printf '%s\n' "$job_text" | grep -n 'release-archive-check.sh' | tail -1 | cut -d: -f1)" -lt "$(printf '%s\n' "$job_text" | grep -n 'attest-build-provenance' | head -1 | cut -d: -f1)" ]
# goreleaser release publishes as it builds: a snapshot's archives are
# checked before the step that publishes.
pub=$(printf '%s\n' "$job_text" | grep -n 'args: release --clean}' | head -1 | cut -d: -f1)
snap=$(printf '%s\n' "$job_text" | grep -n 'args: "release --snapshot' | head -1 | cut -d: -f1)
ck=$(printf '%s\n' "$job_text" | grep -n 'release-archive-check.sh' | head -1 | cut -d: -f1)
name="the release job checks a snapshot's archives before it publishes"; check [ -n "$pub" ] && [ -n "$snap" ] && [ -n "$ck" ] && [ "$snap" -lt "$ck" ] && [ "$ck" -lt "$pub" ]

# --- release-image.sh, with a stub docker --------------------------------------
echo "==> release-image.sh"
mkdir -p "$work/stubs"
printf '#!/bin/sh\necho "$@" >"$DOCKER_LOG"\n' >"$work/stubs/docker"; chmod +x "$work/stubs/docker"
img() { PATH="$work/stubs:$PATH" DOCKER_LOG="$work/docker.log" sh "$repo/hack/release-image.sh" "$@"; }
img push plugins/x/Dockerfile "" 1.2.3 ghcr.io/o/n >/dev/null
name="push builds both platforms and pushes"; check grep -q -- "buildx build --platform linux/amd64,linux/arm64 -f plugins/x/Dockerfile --build-arg VERSION=1.2.3 -t ghcr.io/o/n:1.2.3 --push --sbom=true --provenance=mode=max --metadata-file meta.json ." "$work/docker.log"
img push Dockerfile worker 1.2.3 ghcr.io/o/n >/dev/null
name="push passes a target"; check grep -q -- "--target worker" "$work/docker.log"
img dry Dockerfile cigua 1.2.3-rc.1 local/cigua >/dev/null
name="dry builds both platforms with the same arguments"; check grep -q -- "buildx build --platform linux/amd64,linux/arm64 -f Dockerfile --build-arg VERSION=1.2.3-rc.1 -t local/cigua:1.2.3-rc.1 --target cigua ." "$work/docker.log"
name="dry never pushes, loads or writes an output"; if grep -qE -- '--push|--load|--output|-o |type=registry' "$work/docker.log"; then ko "$name"; else ok "$name"; fi
name="a mode other than push or dry builds nothing"; rm -f "$work/docker.log"; if img publish Dockerfile "" 1.2.3 x >/dev/null 2>&1 || [ -f "$work/docker.log" ]; then ko "$name"; else ok "$name"; fi
name="the wrong number of arguments builds nothing"; if img dry Dockerfile >/dev/null 2>&1 || [ -f "$work/docker.log" ]; then ko "$name"; else ok "$name"; fi
# A version with a space or a quote reaches docker as one argument, never as a flag.
img dry Dockerfile "" '1.2.3 --push' local/x >/dev/null
name="a hostile version stays one argument"; check grep -q -- "VERSION=1.2.3 --push -t local/x:1.2.3 --push" "$work/docker.log"

# --- release.yml ---------------------------------------------------------------
echo "==> release.yml"
wf=$repo/.github/workflows/release.yml
# job NAME: the text of one top-level job.
job() { awk -v n="$1" '$0 == "  " n ":" { on = 1; next } /^  [a-z][a-z-]*:/ { on = 0 } on' "$wf"; }
name="it can be started by hand with a tag input"; check grep -q "workflow_dispatch:" "$wf"
for j in snapshot snapshot-images; do
  job $j >"$work/job"
  name="$j has jobs of its own (not empty)"; check [ -s "$work/job" ]
  name="$j runs only on workflow_dispatch"; check grep -q "if: github.event_name == 'workflow_dispatch'" "$work/job"
  name="$j has read-only contents and nothing else"; check sh -c "grep -A3 '^    permissions:' '$work/job' | grep -q 'contents: read' && ! grep -E 'write|id-token|attestations|packages' '$work/job'"
  name="$j reaches no secret, token, environment or login"; if grep -qE 'secrets\.|GITHUB_TOKEN|GH_TOKEN|environment:|docker login|cosign|attest|--push|gh release|pypi' "$work/job"; then ko "$name"; else ok "$name"; fi
done
for j in binaries images chart-values; do
  job $j >"$work/job"
  name="$j (it publishes) runs only on a pushed tag"; check grep -q "if: github.event_name == 'push'" "$work/job"
done
# A job that does not need check runs whether or not check passed: every job
# but chart-values (which needs images) waits for it.
for j in binaries images python-sdk snapshot snapshot-images; do
  job $j >"$work/job"
  name="$j needs the check"; check grep -qE '^    needs: \[(check|check, .*|.*, check|.*, check, .*)\]' "$work/job"
done
job chart-values >"$work/job"
name="chart-values needs images, which needs the check"; check grep -q 'needs: \[images\]' "$work/job"
job python-sdk >"$work/job"
name="python-sdk runs only on a pushed stable tag"; check grep -q "if: github.event_name == 'push' && needs.check.outputs.prerelease == 'false'" "$work/job"
name="python-sdk needs the check"; check grep -q "needs: \[check\]" "$work/job"
job check >"$work/job"
name="check has read-only contents and no id-token"; check sh -c "grep -q 'contents: read' '$work/job' && ! grep -E 'write|id-token|secrets\.' '$work/job'"
name="check runs hack/release-check.sh with the tag from an env variable"; check grep -q 'run: sh hack/release-check.sh "\$TAG"' "$work/job"
# The tag is read in env: and if: lines only, never inside a run script.
name="no run script interpolates a tag, ref or input"
if grep -nE '\$\{\{[^}]*(github\.ref|ref_name|inputs\.|github\.event\.inputs|head_ref)' "$wf" | grep -vE '^[0-9]+:\s*(env: \{|[A-Z][A-Z_]*: |if: )' >"$work/hits"; then ko "$name: $(cat "$work/hits")"; else ok "$name"; fi
name="no workflow uses pull_request_target"; if grep -rn "pull_request_target" "$repo/.github/workflows" >/dev/null; then ko "$name"; else ok "$name"; fi
# The matrix of the dry run is the matrix of the release.
matrix() { job "$1" | grep -E '^\s+- \{name:' | sed -E 's/#.*//; s/[[:space:]]+/ /g; s/ $//' | sort; }
name="the dry run builds the images the release pushes"; check [ -n "$(matrix images)" ]
name="  with the same matrix"; check [ "$(matrix images)" = "$(matrix snapshot-images)" ]
# B463: the arm64 half needs binfmt before the build, in both jobs.
for j in images snapshot-images; do
  job $j >"$work/job"
  q=$(grep -n 'docker/setup-qemu-action@' "$work/job" | head -1 | cut -d: -f1); b=$(grep -n 'release-image.sh' "$work/job" | head -1 | cut -d: -f1)
  name="$j sets up QEMU for arm64 before it builds"; check [ -n "$q" ] && [ -n "$b" ] && [ "$q" -lt "$b" ] && grep -q 'platforms: arm64' "$work/job"
  # The action runs its binfmt image privileged, and the default is a mutable
  # :latest: pin the image by digest, and take it from the registry, not the
  # Actions cache.
  name="$j runs the binfmt image pinned by digest, not from the cache"
  check sh -c "grep -A1 'docker/setup-qemu-action@' '$work/job' | grep -qE 'image: \"?docker.io/tonistiigi/binfmt:[^@\" ]+@sha256:[0-9a-f]{64}' && grep -A1 'docker/setup-qemu-action@' '$work/job' | grep -q 'cache-image: false'"
done
# Every action in every workflow is pinned by commit SHA, as the repository's others are.
name="every external action is pinned by a 40-character commit"
if grep -rhE '^\s*-?\s*uses:' "$repo/.github/workflows" | grep -vE 'uses: *\./' | grep -vE 'uses: *[A-Za-z0-9._/-]+@[0-9a-f]{40}( |$)' >"$work/hits"; then ko "$name: $(cat "$work/hits")"; else ok "$name"; fi
name="every pinned action in release.yml names its version in a comment"
if grep -E '^\s*-?\s*uses:' "$wf" | grep -vE '@[0-9a-f]{40} # v[0-9]' >"$work/hits"; then ko "$name: $(cat "$work/hits")"; else ok "$name"; fi
# B404: a pre-release tag is a GitHub pre-release.
name="goreleaser marks a pre-release tag as a pre-release"; check grep -q 'prerelease: auto' "$repo/.goreleaser.yaml"
# The snapshot must not sign: keyless signing needs the id-token it does not have.
job snapshot >"$work/job"
name="the snapshot is a goreleaser --snapshot that skips signing"; check grep -q 'release --snapshot --clean --skip=sign' "$work/job"

[ $fail = 0 ] && echo "==> release-check: PASS" || { echo "==> release-check: FAIL"; exit 1; }
