#!/usr/bin/env bash
# Tests docs/guides/18-cut-a-release.md. A release cannot run here, so this
# runs the chart rehearsal from step 2 (helm; skipped when it is not
# installed) and checks that the workflow, goreleaser config, installer and
# chart still say what the guide says they do.
source "$(dirname "$0")/lib.sh"

MD=docs/guides/18-cut-a-release.md
R=.github/workflows/release.yml

step "2. rehearse the chart half"
if command -v helm >/dev/null; then
  guide_heredoc "$MD" /tmp/values-digests.yaml >"$WORK/values-digests.yaml"
  # the guide's own command line, reading the copy in $WORK
  CMD="$(grep -m1 '^helm template cigua deploy/helm/cigua -f /tmp/values-digests.yaml --set guard.replicas=1 |' "$MD")"
  [ -n "$CMD" ] || fail "no helm template line in the guide"
  run_expect 0 bash -c "set -o pipefail; ${CMD//\/tmp\//$WORK/}"
  contains "image: ghcr.io/ayege/cigua@sha256:1111"
  contains "image: ghcr.io/ayege/cigua-worker@sha256:2222"
  contains "image: ghcr.io/ayege/cigua-coraza@sha256:3333"
  lacks "image: ghcr.io/ayege/cigua:"

  step "2. the extractors are pinned too (B403)"
  CMD="$(grep -m1 '^helm template cigua deploy/helm/cigua -f /tmp/values-digests.yaml --set guard.replicas=1,' "$MD")"
  [ -n "$CMD" ] || fail "no extractor helm template line in the guide"
  run_expect 0 bash -c "set -o pipefail; ${CMD//\/tmp\//$WORK/}"
  for x in doc ocr asr; do contains "image: ghcr.io/ayege/cigua-$x-extractor@sha256:"; done
  contains "image: ghcr.io/ayege/cigua-ml-detectors@sha256:7777"
  lacks "-extractor:"
else
  echo "skip: helm not installed"
fi

step "3. the versions the release checks"
cites hack/release-check.sh 'bad "tag $tag but sdk/python/pyproject.toml version is'
cites sdk/python/pyproject.toml 'version = "'
# One version form everywhere: the tag without the v (B405). Images are
# tagged with it, which is the chart's appVersion and default image tag.
cites hack/release-check.sh 'bad "tag $tag but $chart appVersion is'
cites $R 'run: sh hack/release-check.sh "$TAG" >> "$GITHUB_OUTPUT"'
cites $R 'VERSION: ${{ needs.check.outputs.version }}'
cites hack/release-image.sh '-t "$image:$version"'
grep -qE '^appVersion: "[0-9]' deploy/helm/cigua/Chart.yaml || fail "Chart.yaml appVersion must not carry the v"
cites deploy/helm/cigua/templates/_helpers.tpl '$img.tag | default $root.Chart.AppVersion'
cites .goreleaser.yaml '{{.Version}}'

step "4. the jobs the tag starts"
cites $R 'tags: ["v*"]'
for job in binaries images chart-values python-sdk; do cites $R "  $job:"; done
for img in cigua-cli cigua-worker cigua-coraza cigua-cloud-guardrails cigua-ml-detectors cigua-doc-extractor cigua-ocr-extractor cigua-asr-extractor; do cites $R "{name: $img,"; done
cites $R 'image: {digest: "$(cat cigua.digest)", requireDigest: true}'
cites $R 'worker: {image: {digest: "$(cat cigua-worker.digest)"}}'
cites $R 'coraza: {image: {digest: "$(cat cigua-coraza.digest)"}}'
cites $R 'mlDetectors: {image: {digest: "$(cat cigua-ml-detectors.digest)"}}'
for x in doc ocr asr; do cites $R "  $x-extractor: {image: {digest: \"\$(cat cigua-$x-extractor.digest)\"}}"; done
cites $R 'environment: {name: pypi'
cites .goreleaser.yaml 'name_template: "cigua_{{ .Version }}_{{ .Os }}_{{ .Arch }}"'
cites .goreleaser.yaml 'plugins/pickle-scanner/scanner.py'
cites .goreleaser.yaml 'signature: "${artifact}.sigstore.json"'

step "5. the install paths: the scanning image, the Homebrew formula and the clean-machine test"
cites Dockerfile ' AS cli'
cites $R '{name: cigua-cli, target: cli, file: Dockerfile}'
cites .goreleaser.yaml 'name: homebrew-tap'
cites .goreleaser.yaml 'skip_upload: true'
cites .goreleaser.yaml 'include Language::Python::Shebang'
cites .goreleaser.yaml 'rewrite_shebang detected_python_shebang, bin/"cigua-pickle-scanner"'
cites $R 'HOMEBREW_TAP_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}'
cites Makefile 'e2e-install:'
[ -x hack/e2e/install-snapshot.sh ] || fail "hack/e2e/install-snapshot.sh is not executable"
cites hack/e2e/install-snapshot.sh 'GORELEASER_VERSION='
# the snapshot goes to the script's own folder, and nothing of the checkout
# is deleted: a dist/ of an earlier GoReleaser run stays
cites hack/e2e/install-snapshot.sh 'dist: %s'
! grep -nE 'rm -[a-z]*[rf][a-z]* .*\$repo' hack/e2e/install-snapshot.sh || fail "hack/e2e/install-snapshot.sh deletes files of the checkout"

step "6. the signer the installer and cosign expect"
cites actions/install-cigua.sh 'repo=Ayege/Cigua'
cites actions/install-cigua.sh 'identity="https://github.com/${repo}/.github/workflows/release.yml@refs/tags/v${version}"'
cites actions/install-cigua.sh 'dest=${CIGUA_BIN:-$PWD/.cigua/bin}'
cites .github/workflows/compat.yml 'cron: "0 4 * * 1"'

pass
