#!/usr/bin/env bash
# Renders every console image of the docs again (docs/assets/console-*.png and
# guides/07-*.png) from this tree and the sample data of guide 7: run it after a
# change to the console or to the counts it shows. The Threat intel image reads
# the cache in CONSOLE_INTEL (bin/intel-cache), synced once when it is not
# there, the only step that uses the network. Needs Node 22 and Chrome.
set -euo pipefail
cd "$(dirname "$0")/.."
intel="${CONSOLE_INTEL:-bin/intel-cache}"

make build
go build -o bin/cigua-guard ./cmd/cigua-guard
go build -o bin/cigua-worker ./cmd/cigua-worker
[ -f "$intel/advisories.json" ] || bin/cigua intel sync --dir "$intel"
CIGUA_INTEL_DIR="$intel" SCREENSHOTS=1 exec bash hack/docs/guides/07-console.sh
