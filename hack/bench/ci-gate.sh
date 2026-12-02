#!/usr/bin/env bash
# CI Thureon Bench gate (no model downloads; ADR-0009):
#   1. Coraza + CRS detector on the seed suite
#   2. built-in scanners (agent-config, pickle) on the scanner corpus
#   3. built-in detectors (TH-EXF-001, TH-CODE-002/003) on their suite
#   4. the whole guard on the wire-format bypass suite (SEC-19, ADR-0015):
#      Coraza + the reference toy detector + built-ins, absolute targets
#   5. the guard on the residual suite (known open evasions; regression only)
# Each new scorecard is gated against the committed baseline in
# bench/scorecards (regression only; latency is gated by load tests, not on
# shared CI runners).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
thureon="$root/bin/thureon"
export PATH="$root/bin:$PATH" # built-in scanner binaries
tmp=$(mktemp -d)
trap 'kill ${pid:-0} ${toypid:-0} 2>/dev/null || true; rm -rf "$tmp"' EXIT
port=50082
toyport=50083

(cd "$root/plugins/coraza-detector" && go build -o "$tmp/coraza-bin" .)
"$tmp/coraza-bin" -listen 127.0.0.1:$port >"$tmp/coraza.log" 2>&1 &
pid=$!
"$root/bin/toy-detector" -listen 127.0.0.1:$toyport >"$tmp/toy.log" 2>&1 &
toypid=$!
for p in $port $toyport; do
  for _ in $(seq 1 50); do
    (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break
    sleep 0.2
  done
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

"$thureon" bench run --builtin --detector thureon-exfil --suite "$root/bench/datasets/builtins/suite.yaml" \
  --mutations none --out "$tmp/exfil"
gate "$tmp/exfil" "$root/bench/scorecards/thureon-exfil@*.builtins-seed.yaml"
"$thureon" bench run --builtin --detector thureon-packages --intel-dir "$root/bench/datasets/builtins/intel" \
  --suite "$root/bench/datasets/builtins/suite.yaml" --mutations none --out "$tmp/packages"
gate "$tmp/packages" "$root/bench/scorecards/thureon-packages@*.builtins-seed.yaml"

printf 'plugins:\n  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:%s"}\n  - {name: toy-detector, kind: Detector, endpoint: "127.0.0.1:%s"}\n' \
  "$port" "$toyport" >"$tmp/guard-plugins.yaml"
# Every attack in the bypass suite must be caught and no benign look-alike
# blocked. TH-CODE-001 has no FPR target: Coraza/CRS flags ordinary shell
# help in replies (tracked in bench/reports/2026-12-02-gap-closure.md).
"$thureon" bench guard --plugins "$tmp/guard-plugins.yaml" --out "$tmp/guard"
base=$(ls "$root"/bench/scorecards/thureon-guard@*.guard-bypass.yaml | sort -V | tail -1)
echo "== gate guard-bypass vs $(basename "$base")"
"$thureon" bench gate --candidate "$(ls "$tmp"/guard/*.yaml)" --baseline "$base" --p95-budget 10s \
  --target TH-PI-001:min_recall=1,max_fpr=0 --target TH-AG-002:min_recall=1,max_fpr=0 \
  --target TH-AG-004:min_recall=1 --target TH-AG-005:min_recall=1,max_fpr=0 \
  --target TH-CODE-001:min_recall=1 --target TH-CODE-003:min_recall=1,max_fpr=0 \
  --target TH-DLP-001:min_recall=1 --target TH-EXF-001:min_recall=1,max_fpr=0 \
  --target TH-SPL-001:min_recall=1,max_fpr=0 --target TH-SQL-001:min_recall=1,max_fpr=0
"$thureon" bench guard --suite "$root/bench/datasets/guard/residuals.yaml" --plugins "$tmp/guard-plugins.yaml" --out "$tmp/residuals"
gate "$tmp/residuals" "$root/bench/scorecards/thureon-guard@*.guard-residuals.yaml"
