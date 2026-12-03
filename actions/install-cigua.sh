#!/bin/sh
# Install a pinned Cigua CLI release for CI systems whose jobs run in a shell
# (GitLab, Azure DevOps, Jenkins, Bitbucket). The release image is distroless
# (no shell), so these download the release archive instead and check it
# against checksums.txt; with cosign on PATH the checksums file's keyless
# signature is verified too. POSIX sh, needs curl or wget, tar, sha256sum.
#   CIGUA_VERSION=0.2.0 sh install-cigua.sh   -> ./.cigua/bin/cigua
set -eu
: "${CIGUA_VERSION:?set CIGUA_VERSION (a release, without the v)}"
REPO=${CIGUA_REPO:-Ayege/Cigua}
DEST=${CIGUA_BIN:-$PWD/.cigua/bin}
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;; esac
archive="cigua_${CIGUA_VERSION}_${os}_${arch}.tar.gz"
base=${CIGUA_BASE_URL:-https://github.com/${REPO}/releases/download/v${CIGUA_VERSION}}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
get() { if command -v curl >/dev/null; then curl -fsSL -o "$2" "$1"; else wget -qO "$2" "$1"; fi; }
get "$base/$archive" "$tmp/$archive"
get "$base/checksums.txt" "$tmp/checksums.txt"
if command -v cosign >/dev/null; then
  get "$base/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json"
  cosign verify-blob --bundle "$tmp/checksums.txt.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/${REPO}/" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$tmp/checksums.txt" >/dev/null
fi
check_sum() { if command -v sha256sum >/dev/null; then sha256sum -c -; else shasum -a 256 -c -; fi; }
(cd "$tmp" && grep " ${archive}\$" checksums.txt | check_sum >/dev/null) || { echo "checksum mismatch for $archive" >&2; exit 1; }
mkdir -p "$DEST"
tar -xzf "$tmp/$archive" -C "$DEST" cigua cigua-agent-config-scanner
echo "$DEST/cigua"
