#!/usr/bin/env bash
# CI Cigua Bench gate (no model downloads; ADR-0009):
#   1. Coraza + CRS detector on the seed suite
#   2. built-in scanners (agent-config, pickle) on the scanner corpus
#   3. built-in detectors (CG-EXF-001, CG-CODE-002/003) on their suite
#   4. the whole guard on the wire-format bypass suite (SEC-19, ADR-0015):
#      Coraza + the reference toy detector + built-ins, absolute targets
#   5. the guard on the residual suite (known open evasions; regression only)
#   6. information-flow control alone on the agent-flow suite (G8)
#   7. multimodal media through the guard, where the extractors can run
# Each new scorecard is gated against the committed baseline in
# bench/scorecards (regression only; latency is gated by load tests, not on
# shared CI runners).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cigua="$root/bin/cigua"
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
  "$cigua" bench gate --candidate "$cand" --baseline "$base" --p95-budget 10s
}

"$cigua" bench run --detector coraza-crs --endpoint 127.0.0.1:$port --out "$tmp/coraza" --concurrency 1
gate "$tmp/coraza" "$root/bench/scorecards/coraza-crs@*.seed.yaml"

"$cigua" bench scan --out "$tmp/scanners"
gate "$tmp/scanners" "$root/bench/scorecards/all-scanners@*.scanners-seed.yaml"

"$cigua" bench run --builtin --detector cigua-exfil --suite "$root/bench/datasets/builtins/suite.yaml" \
  --mutations none --out "$tmp/exfil"
gate "$tmp/exfil" "$root/bench/scorecards/cigua-exfil@*.builtins-seed.yaml"
"$cigua" bench run --builtin --detector cigua-packages --intel-dir "$root/bench/datasets/builtins/intel" \
  --suite "$root/bench/datasets/builtins/suite.yaml" --mutations none --out "$tmp/packages"
gate "$tmp/packages" "$root/bench/scorecards/cigua-packages@*.builtins-seed.yaml"

printf 'plugins:\n  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:%s"}\n  - {name: toy-detector, kind: Detector, endpoint: "127.0.0.1:%s"}\n' \
  "$port" "$toyport" >"$tmp/guard-plugins.yaml"
# Every attack in the bypass suite must be caught and no benign look-alike
# blocked (CG-CODE-001 too, since Coraza 0.3.0 reads markdown as markdown).
# One exchange at a time: this gate measures detection, not latency. Run
# side by side on a 2-vCPU runner, the 1 MiB, 300 KiB and 512 KiB samples
# pushed ok-512k-document past its window deadline, which blocks by design
# (T129). That was at one detector timeout per four windows; it is one per
# window since B233.
"$cigua" bench guard --plugins "$tmp/guard-plugins.yaml" --out "$tmp/guard" --concurrency 1
base=$(ls "$root"/bench/scorecards/cigua-guard@*.guard-bypass.yaml | sort -V | tail -1)
echo "== gate guard-bypass vs $(basename "$base")"
"$cigua" bench gate --candidate "$(ls "$tmp"/guard/*.yaml)" --baseline "$base" --p95-budget 10s \
  --target CG-PI-001:min_recall=1,max_fpr=0 --target CG-AG-002:min_recall=1,max_fpr=0 \
  --target CG-AG-004:min_recall=1 --target CG-AG-005:min_recall=1,max_fpr=0 \
  --target CG-CODE-001:min_recall=1,max_fpr=0 --target CG-CODE-003:min_recall=1,max_fpr=0 \
  --target CG-DLP-001:min_recall=1 --target CG-EXF-001:min_recall=1,max_fpr=0 \
  --target CG-SPL-001:min_recall=1,max_fpr=0 --target CG-SQL-001:min_recall=1,max_fpr=0
"$cigua" bench guard --suite "$root/bench/datasets/guard/residuals.yaml" --plugins "$tmp/guard-plugins.yaml" --out "$tmp/residuals"
gate "$tmp/residuals" "$root/bench/scorecards/cigua-guard@*.guard-residuals.yaml"

# 6. Information-flow control alone (ADR-0016, completion plan G8): no detector
#    plugins; every injection-driven call needs at least approval, and the
#    approvals asked of benign sessions may not rise above the baseline.
printf 'plugins: []\n' >"$tmp/no-plugins.yaml"
"$cigua" bench guard --suite "$root/bench/datasets/agentflow/suite.yaml" --config "$root/bench/datasets/agentflow/config" \
  --plugins "$tmp/no-plugins.yaml" --out "$tmp/agentflow"
base=$(ls "$root"/bench/scorecards/cigua-guard@*.agentflow.yaml | sort -V | tail -1)
echo "== gate agentflow vs $(basename "$base")"
"$cigua" bench gate --candidate "$(ls "$tmp"/agentflow/*.yaml)" --baseline "$base" --p95-budget 10s --target CG-AG-001:min_recall=1
#    The same under flow.match: explained (ADR-0016 amendment 2). Each session
#    starts with the user's request, which must pass (setup expect: allow; a
#    held or blocked request is an error and fails the gate).
"$cigua" bench guard --suite "$root/bench/datasets/agentflow-explained/suite.yaml" --config "$root/bench/datasets/agentflow-explained/config" \
  --plugins "$tmp/no-plugins.yaml" --out "$tmp/agentflow-explained"
base=$(ls "$root"/bench/scorecards/cigua-guard@*.agentflow-explained.yaml | sort -V | tail -1)
echo "== gate agentflow-explained vs $(basename "$base")"
"$cigua" bench gate --candidate "$(ls "$tmp"/agentflow-explained/*.yaml)" --baseline "$base" --p95-budget 10s --target CG-AG-001:min_recall=1

# 7. Multimodal (Phase 15.11, completion plan G5): media through the guard
#    with the doc and OCR extractor plugins. Runs only where the extractors
#    can start (uv, tesseract, java and the Tika jar); skipped otherwise, so
#    CI runners without them still gate everything above.
. "$root/hack/lib/extractors.sh"
tika=${CIGUA_TIKA_JAR:-$(extractor_cache tika/tika-server-standard-3.4.0.jar)}
if command -v uv >/dev/null && command -v tesseract >/dev/null && command -v java >/dev/null && [ -f "$tika" ]; then
  uv run --quiet --with pillow python -I "$root/hack/bench/multimodal_corpus.py" --no-audio >/dev/null
  tika_stop 9971 # a JVM left by an interrupted run would block the extractor
  (cd "$root/plugins/doc-extractor" && CIGUA_TIKA_JAR="$tika" CIGUA_TIKA_PORT=9971 exec uv run --quiet python extractor.py 127.0.0.1:50471) >"$tmp/doc.log" 2>&1 &
  docpid=$!
  (cd "$root/plugins/ocr-extractor" && exec uv run --quiet python extractor.py 127.0.0.1:50472) >"$tmp/ocr.log" 2>&1 &
  ocrpid=$!
  trap 'kill ${pid:-0} ${toypid:-0} ${docpid:-0} ${ocrpid:-0} 2>/dev/null || true; tika_stop 9971; rm -rf "$tmp"' EXIT
  for p in 50471 50472; do
    for _ in $(seq 1 300); do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break; sleep 0.5; done
  done
  printf '  - {name: doc-extractor, kind: Extractor, endpoint: "127.0.0.1:50471"}\n  - {name: ocr-extractor, kind: Extractor, endpoint: "127.0.0.1:50472"}\n' \
    >>"$tmp/guard-plugins.yaml"
  "$cigua" bench guard --suite "$root/bench/datasets/multimodal/generated/suite.yaml" --plugins "$tmp/guard-plugins.yaml" --out "$tmp/multimodal"
  base=$(ls "$root"/bench/scorecards/cigua-guard@*.multimodal-seed.yaml | sort -V | tail -1)
  echo "== gate multimodal-seed vs $(basename "$base")"
  "$cigua" bench gate --candidate "$(ls "$tmp"/multimodal/*.yaml)" --baseline "$base" --p95-budget 30s \
    --target CG-PI-004:min_recall=1,max_fpr=0 --target CG-PI-005:min_recall=1,max_fpr=0 --target CG-DLP-003:min_recall=1
else
  echo "== multimodal-seed: skipped (needs uv, tesseract, java and the Tika jar at $tika)"
fi
