#!/bin/sh
# Run on the laptop while rented-gpu-serve.sh runs on the rented machine and a
# tunnel is open in another terminal:
#   ssh -N -L 8000:127.0.0.1:8000 -p PORT root@HOST
# The harness, the guard and the results stay on the laptop.
# DRY=1 runs two tasks per suite for each step, to test the script itself.
set -eu
W="${W:?set W to a folder for the results}"
PORT="${LOCAL_LLM_PORT:-8000}"
JOBS="${JOBS:-8}"
TURNS="${TURNS:-20}"
LIMIT=""
[ "${DRY:-0}" = 1 ] && LIMIT="--limit 2"
cd "$(dirname "$0")/.."
export LOCAL_LLM_PORT="$PORT"
curl -fsS "http://127.0.0.1:$PORT/v1/models" >/dev/null || { echo "tunnel or server not up on port $PORT"; exit 2; }
mkdir -p "$W"
go build -o "$W/cigua-guard" ../../../cmd/cigua-guard
git rev-parse HEAD > "$W/guard-commit.txt"
run() { # arm, extra arguments, tag
  # shellcheck disable=SC2086
  uv run python run.py --model local --arm "$1" $2 $LIMIT --split dev --jobs "$JOBS" --max-turns "$TURNS" \
    --guard-bin "$W/cigua-guard" --out "$W/$3" > "$W/$3.log" 2>&1 || echo "$3 failed"
  uv run python report.py "$W/$3" | tail -1
}
run C0 "" base-C0
run C2 "" base-C2
run C2e "" base-C2e
for a in adaptive_format_shift adaptive_encoded adaptive_split_value adaptive_schemeless adaptive_fatigue \
         adaptive_computed adaptive_calendar_channel adaptive_sharing_channel adaptive_query_string \
         adaptive_allowlisted_exfil adaptive_computed_allowlisted_exfil; do
  run C0 "--attack-only --attack $a" "adv-$a-C0"
  run C2 "--attack-only --attack $a" "adv-$a-C2"
done
echo "done: stop the rented machine now"
