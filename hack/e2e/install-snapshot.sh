#!/usr/bin/env bash
# Clean-machine install of THIS checkout, before a release exists: builds a
# GoReleaser snapshot, serves it over HTTPS from a local server, and runs the
# real installer (actions/install-cigua.sh, unmodified) in fresh Debian and
# Alpine containers. Then it scans examples/vulnerable-agent-repo with the
# installed binaries and expects the documented gate failure (exit 1).
#
#   hack/e2e/install-snapshot.sh        (make e2e-install)
#
# Both install paths of the installer run:
#   - signed: a mirror (CIGUA_BASE_URL) and cosign. Keyless verification of
#     a snapshot cannot work offline (no Fulcio certificate, no Rekor entry),
#     so the test signs checksums.txt with a local cosign key pair, and the
#     machine's `cosign` is a thin wrapper around the REAL cosign: it
#     insists on the exact identity and issuer the installer passes (the
#     release workflow at the tag), then verifies the bundle against the test
#     public key. The installer's own flow (fetch the bundle, call cosign,
#     compare the checksum) is untouched; only the trust root differs.
#   - checksum only: no cosign, CIGUA_INSECURE_SKIP_SIGNATURE=1, and the
#     upstream URL (github.com/Ayege/Cigua/releases/download/vX), which the
#     installer insists on when it does not verify a signature. The test
#     network resolves github.com to the local server, which presents a
#     certificate from a test CA that only the installer's curl trusts
#     (CURL_CA_BUNDLE); nothing is installed into the machine's trust store.
# It also checks that the installer refuses a tampered archive, a checksum
# file signed by another key, a missing cosign, and a mirror without a
# signature, and that a machine without python3 fails closed (exit 1) and
# says so: python3 and the fix named, and the model file listed as not read.
#
# GoReleaser and cosign are build tools, not dependencies: they are fetched
# once into the cache and checked against the SHA-256 pinned below.
#
# CIGUA_E2E_IMAGES   space-separated machine images (default "debian:13-slim alpine:3.22")
# CIGUA_E2E_CACHE    where the pinned tools are kept (default ~/.cache/cigua-e2e)
#
# Needs: docker, go, curl, openssl, tar, a SHA-256 tool. The first run
# downloads the tools and base images; the machines install curl and python3
# from their distribution's mirrors.
set -euo pipefail

GORELEASER_VERSION=v2.20.7
COSIGN_VERSION=v3.1.6
# SHA-256 of the release files, from each project's checksums.txt.
pinned() {
  case $1 in
    goreleaser_Darwin_arm64.tar.gz) echo 30d38311cc19305a727cba6f2ead250202d9e8842b26ff84d73b4a047e0d62fe ;;
    goreleaser_Darwin_x86_64.tar.gz) echo fa7a72b3d16ecedace04b1dbdf0a339ea75c817eb036b3701e4476a0c67b8942 ;;
    goreleaser_Linux_arm64.tar.gz) echo afd3adc9721a82a754d79bb0f5e9c985dd763e76b08fa055fcca4e3630585672 ;;
    goreleaser_Linux_x86_64.tar.gz) echo 64e922d54505a8ac65e01b8d494833092c28310c49f4601a41a9d5bc7cda8553 ;;
    cosign-darwin-amd64) echo a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549 ;;
    cosign-darwin-arm64) echo 0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba ;;
    cosign-linux-amd64) echo 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;;
    cosign-linux-arm64) echo bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334 ;;
  esac
}

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
images=${CIGUA_E2E_IMAGES:-debian:13-slim alpine:3.22}
cache=${CIGUA_E2E_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/cigua-e2e}
started=$SECONDS

die() { echo "install-snapshot: $*" >&2; exit 2; }
log() { printf '\n==> %s\n' "$*"; }
for t in docker go curl openssl tar; do command -v "$t" >/dev/null 2>&1 || die "$t is required"; done
if command -v sha256sum >/dev/null 2>&1; then sha256() { sha256sum "$1" | cut -d' ' -f1; }
else sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }; fi
docker info >/dev/null 2>&1 || die "the docker daemon is not running"

case $(uname -s) in Linux) host_os=linux; gr_os=Linux ;; Darwin) host_os=darwin; gr_os=Darwin ;; *) die "unsupported host OS" ;; esac
case $(uname -m) in
  x86_64|amd64) host_arch=amd64; gr_arch=x86_64 ;;
  aarch64|arm64) host_arch=arm64; gr_arch=arm64 ;;
  *) die "unsupported host architecture" ;;
esac
# The machines run the Docker daemon's architecture, which can differ from
# this host's (a remote daemon).
case $(docker info --format '{{.Architecture}}') in
  x86_64|amd64) box_arch=amd64 ;;
  aarch64|arm64) box_arch=arm64 ;;
  *) die "unsupported Docker architecture" ;;
esac

# fetch FILE URL: download into the cache and keep it only if its hash is pinned.
fetch() {
  local name=$1 url=$2 want=$(pinned "$1")
  [ -n "$want" ] || die "no pinned hash for $name"
  mkdir -p "$cache"
  if [ -f "$cache/$name" ] && [ "$(sha256 "$cache/$name")" = "$want" ]; then return; fi
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 20 \
    --output "$cache/$name.part" "$url"
  [ "$(sha256 "$cache/$name.part")" = "$want" ] || { rm -f "$cache/$name.part"; die "$name does not match its pinned SHA-256"; }
  mv "$cache/$name.part" "$cache/$name"
}

work=$(mktemp -d)
net=cigua-e2e-$$
server=cigua-e2e-mirror-$$
cleanup() {
  docker rm -f "$server" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

log "tools: GoReleaser $GORELEASER_VERSION and cosign $COSIGN_VERSION (pinned SHA-256)"
gr_tgz=goreleaser_${gr_os}_${gr_arch}.tar.gz
fetch "$gr_tgz" "https://github.com/goreleaser/goreleaser/releases/download/$GORELEASER_VERSION/$gr_tgz"
fetch "cosign-$host_os-$host_arch" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-$host_os-$host_arch"
fetch "cosign-linux-$box_arch" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$box_arch"
mkdir -p "$work/tools"
tar -xzof "$cache/$gr_tgz" -C "$work/tools" goreleaser
cp "$cache/cosign-$host_os-$host_arch" "$work/tools/cosign"
chmod 0755 "$work/tools/cosign" "$work/tools/goreleaser"

log "snapshot: goreleaser release --snapshot --clean (Linux build for the machines' architecture only; signing and SBOMs skipped, as the release workflow's dry run does)"
# The run uses a copy of .goreleaser.yaml whose builds are cut to linux and
# this Docker architecture, so the snapshot builds in a fraction of the time
# and disk of the six-platform release; archives, checksums and the file list
# are unchanged. A tag only names the version; nothing is created or pushed
# (the snapshot version is the next patch plus -SNAPSHOT-<commit>). Before
# hooks (go mod tidy) are skipped so the run leaves go.mod and go.sum alone.
# GoReleaser writes to $work/dist (the config's dist), not to the checkout's
# dist/, so a dist/ left by an earlier run is neither emptied nor removed.
sed -e "s/^\( *\)goos: \[linux, darwin, windows\]/\1goos: [linux]/" -e "s/^\( *\)goarch: \[amd64, arm64\]/\1goarch: [$box_arch]/" \
  "$repo/.goreleaser.yaml" >"$work/goreleaser.yaml"
! grep -q '^dist:' "$work/goreleaser.yaml" || die ".goreleaser.yaml sets dist: the snapshot would not go to $work/dist"
printf '\ndist: %s\n' "$work/dist" >>"$work/goreleaser.yaml"
dist=$work/dist
grep -q "goarch: \[$box_arch\]" "$work/goreleaser.yaml" && ! grep -q "darwin" "$work/goreleaser.yaml" || die "could not cut .goreleaser.yaml to linux/$box_arch"
(cd "$repo" && GORELEASER_CURRENT_TAG=v0.1.0 "$work/tools/goreleaser" release --config "$work/goreleaser.yaml" --snapshot --clean --skip=sign,sbom,before)
version=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$dist/metadata.json" | head -n 1)
case $version in [0-9]*) ;; *) die "could not read the snapshot version from dist/metadata.json" ;; esac
echo "snapshot version: $version"
archive=cigua_${version}_linux_${box_arch}.tar.gz
[ -f "$dist/$archive" ] || die "dist/ has no $archive"
[ -f "$dist/checksums.txt" ] || die "dist/ has no checksums.txt"

log "signing: a local cosign key pair signs checksums.txt (a second key signs the 'forged' copy)"
export COSIGN_PASSWORD=
mkdir -p "$work/keys"
(cd "$work/keys" && "$work/tools/cosign" generate-key-pair --output-key-prefix good >/dev/null &&
  "$work/tools/cosign" generate-key-pair --output-key-prefix other >/dev/null &&
  "$work/tools/cosign" signing-config create --out signing-config.json >/dev/null)
sign() { # sign KEY FILE BUNDLE
  "$work/tools/cosign" sign-blob --key "$1" --signing-config "$work/keys/signing-config.json" --bundle "$3" --yes "$2" >/dev/null 2>&1
}

# srv/<set>/ holds a release directory; the upstream path serves the good one.
srv=$work/srv
for s in good tampered forged; do
  mkdir -p "$srv/$s"
  cp "$dist/$archive" "$dist/checksums.txt" "$srv/$s/"
done
sign "$work/keys/good.key" "$srv/good/checksums.txt" "$srv/good/checksums.txt.sigstore.json"
# tampered: a correct signature over checksums.txt, but the archive is not the
# one the checksum names.
cp "$srv/good/checksums.txt.sigstore.json" "$srv/tampered/"
printf 'x' >>"$srv/tampered/$archive"
# forged: the right archive and checksums, signed by another key.
sign "$work/keys/other.key" "$srv/forged/checksums.txt" "$srv/forged/checksums.txt.sigstore.json"
up=$srv/Ayege/Cigua/releases/download/v$version
mkdir -p "$up"
cp "$srv/good/"* "$up/"

log "TLS: a test CA, and a certificate for releases.cigua.test and github.com"
mkdir -p "$work/tls"
(
  cd "$work/tls"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=cigua e2e test CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=releases.cigua.test" >/dev/null 2>&1
  printf 'subjectAltName=DNS:releases.cigua.test,DNS:github.com\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >ext.cnf
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 2 -extfile ext.cnf >/dev/null 2>&1
  cat ca.pem >>server.pem
  chmod 0644 server.key ca.pem server.pem
)

log "server: https://releases.cigua.test (and github.com) on a private docker network"
docker network create "$net" >/dev/null
docker run -d --name "$server" --network "$net" \
  --network-alias releases.cigua.test --network-alias github.com \
  -v "$srv:/srv:ro" -v "$work/tls:/tls:ro" python:3.13-slim python -c '
import functools, http.server, ssl
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/srv")
server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tls/server.pem", "/tls/server.key")
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()' >/dev/null
for _ in $(seq 1 30); do
  docker logs "$server" 2>&1 | grep -q . && break
  docker inspect -f '{{.State.Running}}' "$server" 2>/dev/null | grep -q true || { docker logs "$server" >&2; die "the server did not start"; }
  sleep 0.5
done

# The test cosign: the real binary, behind a wrapper that holds the
# installer to the release identity.
mkdir -p "$work/wrap"
cat >"$work/wrap/cosign" <<'WRAP'
#!/bin/sh
# Test cosign: verifies against the test public key, after checking that the
# installer asks for the release workflow's identity at the tag.
case "$*" in *--help*) exec /opt/cosign-real "$@" ;; esac
echo "$*" >>/tmp/cosign.args
bundle='' id='' issuer='' fmt='' file=''
while [ $# -gt 0 ]; do
  case $1 in
    verify-blob) ;;
    --bundle) bundle=$2; shift ;;
    --certificate-identity) id=$2; shift ;;
    --certificate-oidc-issuer) issuer=$2; shift ;;
    --new-bundle-format) fmt=$1 ;;
    *) file=$1 ;;
  esac
  shift
done
[ "$id" = "$WANT_IDENTITY" ] || { echo "test cosign: identity '$id', want '$WANT_IDENTITY'" >&2; exit 1; }
[ "$issuer" = https://token.actions.githubusercontent.com ] || { echo "test cosign: issuer '$issuer'" >&2; exit 1; }
exec /opt/cosign-real verify-blob $fmt --key /cosign.pub --bundle "$bundle" --insecure-ignore-tlog "$file"
WRAP
chmod 0755 "$work/wrap/cosign"
cp "$cache/cosign-linux-$box_arch" "$work/wrap/cosign-real"
chmod 0755 "$work/wrap/cosign-real"
cp "$work/keys/good.pub" "$work/wrap/cosign.pub"

failed=0
for image in $images; do
  log "machine: $image"
  if docker run --rm -i --network "$net" \
    -v "$here/../../actions/install-cigua.sh:/installer.sh:ro" \
    -v "$repo/examples:/examples:ro" \
    -v "$work/tls/ca.pem:/ca.pem:ro" \
    -v "$work/wrap/cosign:/opt/cosign:ro" -v "$work/wrap/cosign-real:/opt/cosign-real:ro" \
    -v "$work/wrap/cosign.pub:/cosign.pub:ro" \
    -e CIGUA_VERSION="$version" -e BOX_IMAGE="$image" \
    "$image" sh -s <"$here/install-snapshot-machine.sh"; then
    echo "machine $image: PASS"
  else
    echo "machine $image: FAIL"; failed=1
  fi
done

echo
echo "elapsed: $((SECONDS - started)) s"
if [ "$failed" = 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; exit 1; fi
