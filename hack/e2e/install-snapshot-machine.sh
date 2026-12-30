#!/bin/sh
# The "machine" half of hack/e2e/install-snapshot.sh: runs inside a fresh
# container (sh -s on stdin), which holds nothing from this checkout except
# what the driver mounts: the installer (/installer.sh), the examples
# (/examples), a test CA (/ca.pem) and the test cosign (/opt/cosign).
# POSIX sh: it also runs under Alpine's busybox.
set -eu
fail=0
ok() { printf '  PASS %s\n' "$1"; }
ko() { printf '  FAIL %s\n' "$1"; fail=1; }
# Its own log: this runs under sh in a bare container, with no hack/lib there.
log() { printf '\n==> %s\n' "$*"; }
# expect NAME WANT COMMAND...: the command's exit code is WANT; its output is in /tmp/out.txt.
expect() {
  name=$1 want=$2; shift 2
  set +e; "$@" >/tmp/out.txt 2>&1; got=$?; set -e
  if [ "$got" = "$want" ]; then ok "$name (exit $got)"; else ko "$name: exit $got, want $want"; sed 's/^/      /' /tmp/out.txt | head -20; fi
}
has() { # has NAME TEXT [FILE]: the output holds TEXT
  if grep -qF -- "$2" "${3:-/tmp/out.txt}"; then ok "$1"; else ko "$1: no '$2'"; sed 's/^/      /' "${3:-/tmp/out.txt}" | head -12; fi
}

log "provision: curl and ca-certificates from the distribution, no python3 yet; cosign comes later, per scenario"
if command -v apk >/dev/null 2>&1; then
  apk add --no-cache ca-certificates curl >/dev/null
else
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends ca-certificates curl >/dev/null
fi
for t in go git make cigua cosign; do
  if command -v "$t" >/dev/null 2>&1; then ko "the machine already has $t"; fi
done
mkdir -p /work/cosign-path && ln -s /opt/cosign /work/cosign-path/cosign
base_path=$PATH

version=$CIGUA_VERSION
identity=https://github.com/Ayege/Cigua/.github/workflows/release.yml@refs/tags/v$version
mirror=https://releases.cigua.test
n=0
# install_with [VAR=value ...]: one installer run; stdout is in /tmp/inst.out,
# stderr in /tmp/inst.err, the exit status in $code. Only curl trusts the test CA.
install_with() {
  n=$((n + 1)); dest=/opt/cigua-$n
  set +e
  env CURL_CA_BUNDLE=/ca.pem CIGUA_VERSION="$version" CIGUA_BIN="$dest/bin" WANT_IDENTITY="$identity" "$@" \
    sh /installer.sh >/tmp/inst.out 2>/tmp/inst.err
  code=$?
  set -e
}
installed() { [ -x "$dest/bin/cigua" ] || [ -e "$dest/bin/cigua-pickle-scanner" ]; }

log "signed path on a machine without python3: the mirror and cosign, as the installer's CI templates use it"
rm -f /tmp/cosign.args
install_with "PATH=/work/cosign-path:$base_path" "CIGUA_BASE_URL=$mirror/good"
if [ "$code" = 0 ]; then ok "the installer verified checksums.txt and the archive, and printed $(cat /tmp/inst.out)"
else ko "installer: exit $code"; sed 's/^/      /' /tmp/inst.err; echo; echo "RESULT: FAIL"; exit 1; fi
signed=$dest/bin
has "the installer warns that python3 is missing" "python3 not found" /tmp/inst.err
cd /
expect "without python3 the scan of a model file cannot pass" 1 "$signed/cigua" scan examples/vulnerable-agent-repo
has "the scan says python3 is not found" "python3 not found" 
has "the scan says how to fix it" "Fix: install Python 3"
has "the scan names the model file it could not check" "classifier.pkl"
has "the model file is reported as not read (CG-SC-011)" "CG-SC-011"
expect "without python3 even a clean directory fails closed" 1 "$signed/cigua" scan examples/clean-agent-repo
has "and says why" "python3 not found"
log "install python3, as the message says"
if command -v apk >/dev/null 2>&1; then apk add --no-cache python3 >/dev/null; else apt-get install -y -qq --no-install-recommends python3 >/dev/null; fi
if [ -s /tmp/cosign.args ]; then ok "cosign ran: $(sed 's/ .*//' /tmp/cosign.args | head -1) with the release identity at v$version"; else ko "the installer never called cosign"; fi
for b in cigua cigua-agent-config-scanner cigua-pickle-scanner; do
  if [ -x "$signed/$b" ]; then ok "$b is installed"; else ko "$b is missing from $signed"; fi
done
# is_version TEXT: the version, then the commit the snapshot was built from.
is_version() {
  commit=${1#"cigua $version (commit "}
  commit=${commit%")"}
  case $commit in
    "" | *[!0-9a-f]*) ko "cigua version printed '$1'" ;;
    *) if [ "$1" = "cigua $version (commit $commit)" ]; then ok "cigua version is $version, with its commit"; else ko "cigua version printed '$1'"; fi ;;
  esac
}
got=$("$signed/cigua" version 2>&1 || true)
is_version "$got"

# scans BIN: the documented behaviour on the example repositories.
scans() {
  cd /
  expect "cigua scan fails the vulnerable repository" 1 "$1" scan examples/vulnerable-agent-repo
  has "the gate says why" "Gate FAILED (profile default, fail on high)"
  has "the model file is reported (CG-SC-001)" "CG-SC-001"
  has "the MCP config is reported (CG-SC-004)" "CG-SC-004"
  expect "cigua ci fails the vulnerable repository" 1 "$1" ci examples/vulnerable-agent-repo --sarif /tmp/cigua.sarif
  has "cigua ci says RESULT: FAIL" "RESULT: FAIL"
  if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["version"]=="2.1.0" and d["runs"][0]["results"] else 1)' /tmp/cigua.sarif 2>/dev/null; then
    ok "cigua ci wrote SARIF 2.1.0 with results"
  else
    ko "cigua ci wrote no usable SARIF"
  fi
  expect "a clean repository passes" 0 "$1" scan examples/clean-agent-repo
  expect "cigua ci passes the clean repository" 0 "$1" ci examples/clean-agent-repo --sarif /tmp/clean.sarif
  expect "a missing path cannot run" 2 "$1" scan examples/missing
}
log "scan the example repositories with the signed install"
scans "$signed/cigua"

log "checksum-only path: no cosign, the upstream URL, CIGUA_INSECURE_SKIP_SIGNATURE=1"
install_with "PATH=$base_path" CIGUA_INSECURE_SKIP_SIGNATURE=1
if [ "$code" = 0 ]; then ok "the installer installed from github.com/Ayege/Cigua/releases (the test server) on the checksum alone"
else ko "installer: exit $code"; sed 's/^/      /' /tmp/inst.err; fi
has "the installer warns that the signature was not verified" "the release signature is NOT verified" /tmp/inst.err
checksum_only=$dest/bin
got=$("$checksum_only/cigua" version 2>&1 || true)
is_version "$got"
scans "$checksum_only/cigua"

log "the installer refuses what it must refuse"
install_with "PATH=/work/cosign-path:$base_path" "CIGUA_BASE_URL=$mirror/tampered"
if [ "$code" != 0 ] && ! installed; then ok "a tampered archive is not installed (exit $code)"; else ko "a tampered archive: exit $code, installed=$(installed && echo yes || echo no)"; fi
has "the tampered archive is named as a checksum mismatch" "checksum mismatch" /tmp/inst.err
install_with "PATH=/work/cosign-path:$base_path" "CIGUA_BASE_URL=$mirror/forged"
if [ "$code" != 0 ] && ! installed; then ok "checksums signed by another key are not trusted (exit $code)"; else ko "a forged signature: exit $code"; fi
has "the forged checksums are named as a signature failure" "signature check failed" /tmp/inst.err
install_with "PATH=$base_path" "CIGUA_BASE_URL=$mirror/good"
if [ "$code" != 0 ] && ! installed; then ok "without cosign and without the opt-out nothing is installed (exit $code)"; else ko "no cosign: exit $code"; fi
has "the missing cosign is named" "cosign is required" /tmp/inst.err
install_with "PATH=$base_path" "CIGUA_BASE_URL=$mirror/good" CIGUA_INSECURE_SKIP_SIGNATURE=1
if [ "$code" != 0 ] && ! installed; then ok "a mirror is not trusted on the checksum alone (exit $code)"; else ko "mirror without signature: exit $code"; fi
has "the mirror rule is named" "a mirror (CIGUA_BASE_URL) is trusted only through the signature" /tmp/inst.err

echo
if [ "$fail" = 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; exit 1; fi
