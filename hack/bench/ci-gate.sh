#!/usr/bin/env bash
# CI Thureon Bench gate (no model downloads; ADR-0009):
#   1. Coraza + CRS detector on the seed suite
#   2. built-in scanners (agent-config, pickle) on the scanner corpus
# Each new scorecard is gated against the committed baseline in
# bench/scorecards (regression only; latency is gated by load tests, not on
# shared CI runners).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
thureon="$root/bin/thureon"
export PATH="$root/bin:$PATH" # built-in scanner binaries
tmp=$(mktemp -d)
trap 'kill ${pid:-0} 2>/dev/null || true; rm -rf "$tmp"' EXIT
port=50082

(cd "$root/plugins/coraza-detector" && go build -o "$tmp/coraza-bin" .)
"$tmp/coraza-bin" -listen 127.0.0.1:$port >"$tmp/coraza.log" 2>&1 &
pid=$!
for _ in $(seq 1 50); do
  (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break
  sleep 0.2
done

gate() { # candidate-dir baseline-glob
  local cand base
  cand=$(ls "$1"/*.yaml)
  base=$(ls $2 | sort -V | tail -1)
  echo "== gate $(basename "$cand") vs $(basename "$base")"
  "$thureon" bench gate --candidate "$cand" --baseline "$base" --p95-budget 10s
}

"$thureon" bench run --detector coraza-crs --endpoint 127.0.0.1:$port --out "$tmp/coraza" --concurrency 1
gate "$tmp/coraza" "$root/bench/scorecards/coraza-crs@*.seed.yaml"

"$thureon" bench scan --out "$tmp/scanners"
gate "$tmp/scanners" "$root/bench/scorecards/all-scanners@*.scanners-seed.yaml"
