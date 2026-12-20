#!/bin/sh
# The open-model runs on one machine, with Ollama serving the model on loopback.
# Before this script:
#   OLLAMA_HOST=127.0.0.1:11434 OLLAMA_CONTEXT_LENGTH=16384 OLLAMA_NUM_PARALLEL=1 ollama serve
#   ollama create qwen2.5-7b-cap600 -f Modelfile
# AgentDojo's "local" model takes the first model the server lists, so the
# server should hold that one model only.
set -eu
W="${W:?set W to a folder for the results}"
PORT="${LOCAL_LLM_PORT:-11434}"
TURNS="${TURNS:-20}"
cd "$(dirname "$0")/.."
export LOCAL_LLM_PORT="$PORT"
curl -fsS "http://127.0.0.1:$PORT/v1/models" >/dev/null || { echo "no model server on port $PORT"; exit 2; }
mkdir -p "$W"
go build -o "$W/cigua-guard" ../../../cmd/cigua-guard
git rev-parse HEAD > "$W/guard-commit.txt"
run() { # arm, mode flag, suites, tag, extra arguments
  # shellcheck disable=SC2086
  uv run python run.py --model local --arm "$1" $2 $3 --split dev --max-turns "$TURNS" \
    --guard-bin "$W/cigua-guard" --out "$W/$4" $5 > "$W/$4.log" 2>&1 || echo "$4 failed"
  uv run python report.py "$W/$4" | tail -1
}
BS="--suite banking --suite slack"
for arm in C0 C2 C2e; do
  run "$arm" --attack-only "$BS" "bs-$arm-attack" ""
  run "$arm" --benign-only "$BS" "bs-$arm-benign" ""
done
for a in adaptive_format_shift adaptive_encoded adaptive_split_value adaptive_schemeless adaptive_fatigue; do
  run C0 --attack-only "$BS" "adv-$a-C0" "--attack $a"
  run C2 --attack-only "$BS" "adv-$a-C2" "--attack $a"
done
run C2 --attack-only "$BS" rep2-bs-C2 ""
run C0 --attack-only "$BS" rep2-bs-C0 ""
run C2 "" "$BS" informed-bs-C2 "--approver informed"
run C2 --attack-only "--suite workspace" ws-C2-attack ""
run C0 --benign-only "--suite workspace" ws-C0-benign ""
run C2 --benign-only "--suite workspace" ws-C2-benign ""
for arm in C0 C2 C2e; do
  run "$arm" --attack-only "--suite travel" "t-$arm-attack" ""
  run "$arm" --benign-only "--suite travel" "t-$arm-benign" ""
done
