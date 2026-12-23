#!/bin/sh
# Tests for actions/install-cigua.sh. No network: curl and cosign are stubs
# on a PATH that holds only the tools the installer needs.
#   sh actions/tests/install_test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
installer=$here/../install-cigua.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
ok() { printf '  PASS %s\n' "$1"; }
ko() { printf '  FAIL %s\n' "$1"; fail=1; }
check() { if "$@" >/dev/null 2>&1; then ok "$name"; else ko "$name: $*"; fi; }

version=1.2.3
case $(uname -s) in Linux) os=linux ;; Darwin) os=darwin ;; *) echo "skip: unsupported OS"; exit 0 ;; esac
case $(uname -m) in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "skip: unsupported arch"; exit 0 ;; esac
archive=cigua_${version}_${os}_${arch}.tar.gz
identity="https://github.com/Ayege/Cigua/.github/workflows/release.yml@refs/tags/v$version"

# PATH: only what the installer may use, so cosign and the checksum tools are
# present exactly when a test adds them.
tools=$work/tools
mkdir -p "$tools" "$work/sums" "$work/stubs"
for t in sh tar gzip mktemp uname awk rm mv mkdir chmod cat tr sed grep dirname basename cp; do
  p=$(command -v "$t") && ln -s "$p" "$tools/$t"
done
for t in sha256sum shasum; do
  if p=$(command -v "$t"); then ln -s "$p" "$work/sums/$t"; [ "$t" = shasum ] && ln -s "$(command -v perl)" "$work/sums/perl"; fi
done
cat >"$work/stubs/curl" <<'STUB'
#!/bin/sh
# Serves files from $RELEASE_DIR by base name and records its arguments.
echo "$*" >>"$CURL_LOG"
out= url=
while [ $# -gt 0 ]; do
  case $1 in
    -o|--output) out=$2; shift ;;
    http://*|https://*) url=$1 ;;
  esac
  shift
done
[ -f "$RELEASE_DIR/${url##*/}" ] || exit 22
cp "$RELEASE_DIR/${url##*/}" "$out"
STUB
cat >"$work/cosign" <<'STUB'
#!/bin/sh
case "$*" in *--help*) [ -z "${COSIGN_V2:-}" ] || echo "      --new-bundle-format   expect a Sigstore bundle"; exit 0 ;; esac
echo "$*" >>"$COSIGN_LOG"
exit "${COSIGN_EXIT:-0}"
STUB
printf '#!/bin/sh\nexit 0\n' >"$work/python3"
chmod +x "$work/stubs/curl" "$work/cosign" "$work/python3"

# release VERSION [nopickle]: a release directory as goreleaser publishes it.
release() {
  rm -rf "$work/release" "$work/payload"
  mkdir -p "$work/release" "$work/payload"
  printf '#!/bin/sh\necho cigua %s\n' "$1" >"$work/payload/cigua"
  printf '#!/bin/sh\necho scanner %s\n' "$1" >"$work/payload/cigua-agent-config-scanner"
  mkdir -p "$work/payload/plugins/pickle-scanner"
  # goreleaser adds the script with its path and without the execute bit.
  printf '#!/usr/bin/env python3\nprint("pickle %s")\n' "$1" >"$work/payload/plugins/pickle-scanner/scanner.py"
  chmod +x "$work/payload/cigua" "$work/payload/cigua-agent-config-scanner"
  pickle=plugins/pickle-scanner/scanner.py
  [ "${2:-}" = nopickle ] && pickle=
  (cd "$work/payload" && tar -czf "$work/release/$archive" cigua cigua-agent-config-scanner $pickle)
  (cd "$work/release" && { sha256sum "$archive" 2>/dev/null || shasum -a 256 "$archive"; } >checksums.txt)
  echo '{}' >"$work/release/checksums.txt.sigstore.json"
}

# run [VAR=value ...]: one installer run in a clean environment. The exit
# status is in $status, stderr in $work/err, the install directory is $dest.
run() {
  dest=$work/dest
  : >"$work/curl.log"; : >"$work/cosign.log"
  rm -rf "$work/tmp" "$work/bin"; mkdir -p "$work/tmp" "$work/bin"
  [ "$with_cosign" = 1 ] && ln -s "$work/cosign" "$work/bin/cosign"
  [ "$with_python" = 1 ] && ln -s "$work/python3" "$work/bin/python3"
  path=$work/stubs:$work/bin:$tools
  [ "$with_sums" = 1 ] && path=$path:$work/sums
  status=0
  env -i PATH="$path" TMPDIR="$work/tmp" RELEASE_DIR="$work/release" CURL_LOG="$work/curl.log" \
    COSIGN_LOG="$work/cosign.log" CIGUA_VERSION=$version CIGUA_BIN="$dest" "$@" \
    sh "$installer" >"$work/out" 2>"$work/err" || status=$?
}
reset() { rm -rf "$work/dest"; with_cosign=1; with_sums=1; with_python=1; release new; }
bins="cigua cigua-agent-config-scanner cigua-pickle-scanner"
installed() { for b in $bins; do [ -x "$work/dest/$b" ] || return 1; done; }
not_installed() { for b in $bins; do [ ! -e "$work/dest/$b" ] || return 1; done; }
refused() { [ "$status" != 0 ] && not_installed; }
tmp_clean() { [ -z "$(ls -A "$work/tmp")" ] && { [ ! -d "$work/dest" ] || [ -z "$(ls -A "$work/dest" | grep -v -x -e cigua -e cigua-agent-config-scanner -e cigua-pickle-scanner)" ]; }; }

echo "==> signed release"
reset; run
name="installs cigua and the reference scanners"; check installed
name="the pickle scanner is the release's script (B127)"; check grep -q 'print("pickle new")' "$work/dest/cigua-pickle-scanner"
name="no warning when python3 is present"; check [ ! -s "$work/err" ]
name="prints the path of the binary"; check [ "$(cat "$work/out")" = "$work/dest/cigua" ]
name="signature pinned to the release workflow at the tag"; check grep -q -- "--certificate-identity $identity " "$work/cosign.log"
name="signature issuer is GitHub Actions"; check grep -q -- "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$work/cosign.log"
name="no identity pattern"; check [ "$(grep -c -- regexp "$work/cosign.log")" = 0 ]
name="downloads fail on HTTP errors"; check [ "$(grep -c -- '--fail' "$work/curl.log")" = 3 ]
name="downloads are https only"; check [ "$(grep -c -- '--proto =https --proto-redir =https' "$work/curl.log")" = 3 ]
name="downloads retry"; check [ "$(grep -c -- '--retry ' "$work/curl.log")" = 3 ]
name="downloads come from the release of the tag"; check [ "$(grep -c "https://github.com/Ayege/Cigua/releases/download/v$version/" "$work/curl.log")" = 3 ]
name="temporary files are removed"; check tmp_clean

echo "==> signature"
reset; with_cosign=0; run
name="without cosign nothing is installed"; check refused
name="without cosign the error names the opt-out"; check grep -q CIGUA_INSECURE_SKIP_SIGNATURE "$work/err"
reset; with_cosign=0; run CIGUA_INSECURE_SKIP_SIGNATURE=1
name="opt-out installs on the checksum alone"; check installed
name="opt-out prints a warning"; check grep -qi warning "$work/err"
reset; run CIGUA_INSECURE_SKIP_SIGNATURE=1
name="opt-out still verifies when cosign is present"; check [ "$(grep -c verify-blob "$work/cosign.log")" = 1 ]
reset; run COSIGN_EXIT=1
name="a rejected signature installs nothing"; check refused
name="a rejected signature leaves no temporary files"; check tmp_clean
reset; rm "$work/release/checksums.txt.sigstore.json"; run
name="a missing signature installs nothing"; check refused
reset; run
name="cosign 3 is not given a bundle format flag"; check [ "$(grep -c -- --new-bundle-format "$work/cosign.log")" = 0 ]
reset; run COSIGN_V2=1
name="cosign 2 is told to read a Sigstore bundle"; check grep -q -- "verify-blob --new-bundle-format --bundle" "$work/cosign.log"
name="cosign 2 installs"; check installed
reset; run CIGUA_REPO=evil/fork
name="the repository cannot be overridden (identity)"; check grep -q -- "--certificate-identity $identity " "$work/cosign.log"
name="the repository cannot be overridden (download)"; check [ "$(grep -c evil "$work/curl.log")" = 0 ]

echo "==> pickle scanner"
reset; with_python=0; run
name="without python3 it still installs"; check installed
name="without python3 it warns that the pickle scanner cannot run"; check grep -q "python3" "$work/err"
reset; printf '#!/bin/sh\nexit 1\n' >"$work/python3"; run
name="with a python3 older than 3.10 it still installs"; check installed
name="with a python3 older than 3.10 it warns that the pickle scanner needs 3.10"; check grep -q "Python 3.10 or later" "$work/err"
printf '#!/bin/sh\nexit 0\n' >"$work/python3"
reset; release new nopickle; run
name="an archive without the pickle scanner installs nothing"; check refused
name="an archive without the pickle scanner is reported"; check grep -q "scanner.py" "$work/err"

echo "==> checksum"
reset; echo tampered >>"$work/release/$archive"; run
name="a modified archive installs nothing"; check refused
name="a modified archive is reported"; check grep -q "checksum mismatch" "$work/err"
reset; : >"$work/release/checksums.txt"; run
name="an archive missing from checksums.txt installs nothing"; check refused
reset; sed p "$work/release/checksums.txt" >"$work/twice" && mv "$work/twice" "$work/release/checksums.txt"; run
name="two checksums for one archive install nothing"; check refused
reset; with_sums=0; run
name="without a checksum tool nothing is installed"; check refused
name="without a checksum tool the error says so"; check grep -q "sha256sum or shasum" "$work/err"

echo "==> download location and version"
reset; run CIGUA_BASE_URL=http://mirror.example/cigua
name="an http mirror is refused"; check refused
name="an http mirror is refused before any download"; check [ ! -s "$work/curl.log" ]
reset; run CIGUA_BASE_URL=https://mirror.example/cigua
name="an https mirror is used"; check [ "$(grep -c "https://mirror.example/cigua/" "$work/curl.log")" = 3 ]
name="a mirror is still verified against the upstream identity"; check grep -q -- "--certificate-identity $identity " "$work/cosign.log"
reset; with_cosign=0; run CIGUA_BASE_URL=https://mirror.example/cigua CIGUA_INSECURE_SKIP_SIGNATURE=1
name="a mirror cannot skip the signature"; check refused
for v in "" v1.2.3 ../1.2.3 "1.2.3 x" '1.2.3/..'; do
  reset; run CIGUA_VERSION="$v"
  name="version '$v' is refused"; check refused
  name="version '$v' is refused before any download"; check [ ! -s "$work/curl.log" ]
done

echo "==> replacing an installed binary"
reset; release old; run
release new; echo tampered >>"$work/release/$archive"; run
name="a failed install keeps the installed binary"; check [ "$("$work/dest/cigua")" = "cigua old" ]
name="a failed install leaves nothing behind"; check tmp_clean
release new; run
name="a good install replaces the binary"; check [ "$("$work/dest/cigua")" = "cigua new" ]
name="a good install replaces the plugin"; check [ "$("$work/dest/cigua-agent-config-scanner")" = "scanner new" ]
name="a good install replaces the pickle scanner"; check grep -q 'print("pickle new")' "$work/dest/cigua-pickle-scanner"
name="a good install leaves nothing behind"; check tmp_clean

[ $fail = 0 ] && echo "==> install-cigua: PASS" || { echo "==> install-cigua: FAIL"; exit 1; }
