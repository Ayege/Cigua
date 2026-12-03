#!/usr/bin/env bash
# Self-hosts the Mermaid runtime for the docs site (ADR-0034), so pages with
# diagrams make no request to a CDN. Downloads a pinned release from the npm
# registry, checks its SHA-256, and extracts dist/mermaid.min.js into
# docs/javascripts/vendor/ (git-ignored). Material uses it instead of unpkg.
# To upgrade: change VERSION and SHA256 (check the registry's sha512
# integrity for the new tarball first). Stay on the major Material expects.
set -euo pipefail
VERSION=11.17.2
SHA256=6ad2f42c3fc26bbf9e45cbb6d11898972573ea52b33a5f4ff51952899f950ffd
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="$ROOT/docs/javascripts/vendor/mermaid.min.js"
STAMP="$OUT.$VERSION"
[ -f "$OUT" ] && [ -f "$STAMP" ] && exit 0
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
curl -fsSL -o "$T/m.tgz" "https://registry.npmjs.org/mermaid/-/mermaid-$VERSION.tgz"
echo "$SHA256  $T/m.tgz" | shasum -a 256 -c - >/dev/null
tar -xzf "$T/m.tgz" -C "$T" package/dist/mermaid.min.js package/LICENSE
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT".*
cp "$T/package/dist/mermaid.min.js" "$OUT"
cp "$T/package/LICENSE" "$(dirname "$OUT")/mermaid.LICENSE"
touch "$STAMP"
echo "mermaid $VERSION -> docs/javascripts/vendor/"
