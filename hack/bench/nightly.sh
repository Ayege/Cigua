#!/usr/bin/env bash
# The nightly scorecards (.github/workflows/bench.yml), runnable by hand: run
# Cigua Bench on what `make bench-gate` leaves out (suites that need a
# download, the upstream scanner wrappers, the ML detectors), write the
# scorecards to OUT and gate each against the committed card of the same
# detector, version and suite. A card with no committed one is written and
# named. Needs `make build`.
#
#   nightly.sh scanners OUT   built-in scanners on the scanner corpus, and
#                             modelscan and picklescan on its model files
#   nightly.sh rules OUT      Coraza on the downloaded SQL and code suites
#   nightly.sh ml OUT         ml-detectors on the downloaded suites
#
# MODELSCAN_BIN and PICKLESCAN_BIN are the folders that hold those tools
# (required for scanners). ML_PYTHON is the interpreter with the ml-detectors
# dependencies (required for ml); its models are downloaded on the first run
# unless HF_HUB_OFFLINE is set. CIGUA is the binary that runs Bench. The held-out suite prompt-injections-v2 is
# never scored here: it gets one score per model release.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cigua="${CIGUA:-$root/bin/cigua}"
export CIGUA="$cigua" # the fetch script imports with it
suites="$root/bench/datasets/external"
part=${1:?usage: nightly.sh scanners|rules|ml OUT}
out=${2:?usage: nightly.sh scanners|rules|ml OUT}
mkdir -p "$out"
out=$(cd "$out" && pwd)
tmp=$(mktemp -d)
pid=""
trap '[ -z "$pid" ] || kill "$pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
export PATH="$root/bin:$PATH" # built-in scanner binaries

# serve PORT LOG TRIES COMMAND...: start a plugin and wait until it listens.
serve() {
  local port=$1 log=$2 tries=$3
  shift 3
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "port $port is taken: refusing to score whatever answers there" >&2
    exit 1
  fi
  "$@" >"$log" 2>&1 &
  pid=$!
  for _ in $(seq 1 "$tries"); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  echo "plugin did not listen on port $port:" >&2
  tail -20 "$log" >&2
  exit 1
}

# score ARGS...: one bench run. Exit 1 is a scorecard with calls that were not
# measured: the others are still scored, and the run fails at the end, also for
# a card with no committed one to gate against.
failed=0
score() {
  local code=0
  "$cigua" "$@" || code=$?
  [ "$code" -le 1 ] || exit "$code"
  [ "$code" -eq 0 ] || failed=1
}

case "$part" in
scanners)
  cd "$root" # the wrappers' commands are relative to it
  score bench scan --out "$out"
  for tool in modelscan picklescan; do
    var=$(echo "$tool" | tr '[:lower:]' '[:upper:]')_BIN
    dir=${!var:?set $var to the folder that holds $tool}
    [ -x "$dir/$tool" ] || { echo "$dir/$tool: not found" >&2; exit 1; }
    PATH="$dir:$PATH" score bench scan --scanner "$tool" --plugins hack/bench/wrappers.yaml \
      --suite bench/datasets/scanners/model-suite.yaml --concurrency 2 --out "$out" --allow-errors
  done
  ;;
rules)
  names="deepset-benign jailbreak-benign patt-sqli patt-cmdi text-to-sql-benign redcode-exec humaneval-code"
  # shellcheck disable=SC2086 # a list of names
  "$root/hack/bench/fetch-datasets.sh" $names
  (cd "$root/plugins/coraza-detector" && go build -o "$tmp/coraza-detector" .)
  serve 50092 "$tmp/coraza.log" 60 "$tmp/coraza-detector" -listen 127.0.0.1:50092
  for s in $names; do
    score bench run --detector coraza-crs --endpoint 127.0.0.1:50092 --suite "$suites/$s.yaml" \
      --mutations none --out "$out"
  done
  ;;
ml)
  py=${ML_PYTHON:?set ML_PYTHON to the python of the ml-detectors environment}
  names="deepset-pi jailbreak-cls gandalf notinject nemotron-pii hatecheck civil-comments halueval-qa injecagent injecagent-enhanced bipia-email-benign xstest-safe"
  # shellcheck disable=SC2086 # a list of names
  "$root/hack/bench/fetch-datasets.sh" $names
  # Up to half an hour: the first start downloads the models.
  serve 50093 "$tmp/ml.log" 1800 "$py" "$root/plugins/ml-detectors/detector.py" 127.0.0.1:50093
  for s in $names; do
    score bench run --detector ml-detectors --endpoint 127.0.0.1:50093 --suite "$suites/$s.yaml" \
      --mutations none --concurrency 1 --timeout 180s --out "$out"
  done
  ;;
*)
  echo "unknown part $part: scanners, rules or ml" >&2
  exit 2
  ;;
esac

for card in "$out"/*.yaml; do
  base="$root/bench/scorecards/$(basename "$card")"
  if [ ! -f "$base" ]; then
    echo "== $(basename "$card"): no committed scorecard to compare with"
    continue
  fi
  echo "== gate $(basename "$card")"
  rate=0.01
  # Formats these two cannot read are errors, and there are some in the suite:
  # the gate holds them to the number their baseline has.
  case "$(basename "$card")" in modelscan@* | picklescan@*) rate=0.1 ;; esac
  "$cigua" bench gate --candidate "$card" --baseline "$base" --p95-budget 10m --max-error-rate "$rate" || failed=1
done
exit "$failed"
