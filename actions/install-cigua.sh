#!/bin/sh
# Install a pinned Cigua CLI release for CI systems whose jobs run in a shell
# (GitLab, Azure DevOps, Jenkins, Bitbucket). The release image is distroless
# (no shell), so these download the release archive instead. Nothing is
# installed unless the archive matches checksums.txt and checksums.txt carries
# the keyless signature of the release workflow at this tag (cosign).
# It installs cigua and the reference scanners it runs by default, as the
# GitHub Action does: cigua-agent-config-scanner and cigua-pickle-scanner (a
# Python script; `cigua ci` needs python3 to run it).
# POSIX sh; needs curl, tar, sha256sum or shasum, and cosign.
#   CIGUA_VERSION=0.1.0-rc.1 sh install-cigua.sh   -> ./.cigua/bin/cigua
# CIGUA_BIN                        install directory (default ./.cigua/bin)
# CIGUA_BASE_URL                   https mirror of the release assets
# CIGUA_INSECURE_SKIP_SIGNATURE=1  install without cosign, on the checksum alone
set -eu
die() { echo "install-cigua: $*" >&2; exit 1; }

# The repository and the signer are fixed: a variable must not be able to
# point the signature check at another identity.
repo=Ayege/Cigua
version=${CIGUA_VERSION:-}
case $version in
  ''|[!0-9]*|*[!0-9A-Za-z.+-]*) die "set CIGUA_VERSION to a release such as 0.1.0-rc.1 (without the v)" ;;
esac
identity="https://github.com/${repo}/.github/workflows/release.yml@refs/tags/v${version}"
case $(uname -s) in Linux) os=linux ;; Darwin) os=darwin ;; *) die "unsupported OS $(uname -s)" ;; esac
case $(uname -m) in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) die "unsupported architecture $(uname -m)" ;; esac
archive="cigua_${version}_${os}_${arch}.tar.gz"
upstream="https://github.com/${repo}/releases/download/v${version}"
base=${CIGUA_BASE_URL:-$upstream}
base=${base%/}
case $base in https://*) ;; *) die "CIGUA_BASE_URL must be an https URL" ;; esac
dest=${CIGUA_BIN:-$PWD/.cigua/bin}
skip_signature=${CIGUA_INSECURE_SKIP_SIGNATURE:-}

command -v curl >/dev/null 2>&1 || die "curl is required"
if command -v sha256sum >/dev/null 2>&1; then sha256() { sha256sum "$1"; }
elif command -v shasum >/dev/null 2>&1; then sha256() { shasum -a 256 "$1"; }
else die "sha256sum or shasum is required to verify the download"; fi
if command -v cosign >/dev/null 2>&1; then
  signed=1
elif [ "$skip_signature" != 1 ]; then
  die "cosign is required to verify the release signature; install it, or set CIGUA_INSECURE_SKIP_SIGNATURE=1 to trust the download host"
elif [ "$base" != "$upstream" ]; then
  die "a mirror (CIGUA_BASE_URL) is trusted only through the signature: install cosign"
else
  signed=0
  echo "install-cigua: WARNING: cosign not found and CIGUA_INSECURE_SKIP_SIGNATURE=1: the release signature is NOT verified" >&2
fi

tmp='' stage=''
cleanup() { [ -z "$tmp" ] || rm -rf "$tmp"; [ -z "$stage" ] || rm -rf "$stage"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
tmp=$(mktemp -d)

get() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 300 --output "$2" "$1" || die "download failed: $1"
}

get "$base/checksums.txt" "$tmp/checksums.txt"
if [ "$signed" = 1 ]; then
  get "$base/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json"
  # cosign 2.4 to 2.6 read a Sigstore bundle only with this flag; later
  # versions always do and no longer have it.
  format=''
  if cosign verify-blob --help 2>&1 | grep -q -- '--new-bundle-format'; then format=--new-bundle-format; fi
  cosign verify-blob ${format:+"$format"} --bundle "$tmp/checksums.txt.sigstore.json" \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$tmp/checksums.txt" >/dev/null || die "signature check failed for checksums.txt (expected signer $identity)"
fi

get "$base/$archive" "$tmp/$archive"
# Exactly one SHA-256 line for the archive, compared here: an empty or
# ambiguous match must not pass.
want=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$tmp/checksums.txt")
case $want in ''|*[!0-9a-f]*) die "checksums.txt has no single SHA-256 for $archive" ;; esac
[ "${#want}" = 64 ] || die "checksums.txt has no single SHA-256 for $archive"
got=$(sha256 "$tmp/$archive") || die "cannot hash $archive"
[ "${got%% *}" = "$want" ] || die "checksum mismatch for $archive"

# Unpack next to the target, then rename: a job never sees a partial binary.
# The pickle scanner ships as a script under its source path; the built-in
# scanner list runs it as cigua-pickle-scanner next to cigua.
mkdir -p "$dest"
stage=$(mktemp -d "$dest/.install.XXXXXX")
pickle=plugins/pickle-scanner/scanner.py
tar -xzof "$tmp/$archive" -C "$stage" cigua cigua-agent-config-scanner "$pickle" ||
  die "$archive does not contain cigua, cigua-agent-config-scanner and $pickle"
mv -f "$stage/$pickle" "$stage/cigua-pickle-scanner"
bins="cigua-pickle-scanner cigua-agent-config-scanner cigua"
for b in $bins; do
  [ -f "$stage/$b" ] && [ ! -L "$stage/$b" ] || die "$archive does not contain $b"
  chmod 0755 "$stage/$b"
done
for b in $bins; do mv -f "$stage/$b" "$dest/$b"; done
if ! command -v python3 >/dev/null 2>&1; then
  echo "install-cigua: WARNING: python3 not found: install Python 3.10 or later before running cigua ci, or every scan with the built-in scanners fails (the pickle scanner is a Python script)" >&2
elif ! python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
  echo "install-cigua: WARNING: python3 is older than 3.10: the pickle scanner needs Python 3.10 or later, or every scan with the built-in scanners fails" >&2
fi
echo "$dest/cigua"
