#!/usr/bin/env bash
# Start the demo stack used to record docs/assets: real detector plugins
# (Coraza+CRS, Presidio + HF models), mock LLM and MCP servers, two local guards.
# Returns once every component listens; fails (with the log to read) if one
# does not. Stop it with: pkill -f 'detector.py 127.0.0.1:50072|coraza-detector|mockllm|mockmcp|cigua guard --local'
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
LOG=${LOG:-/tmp/cigua-demo}; mkdir -p "$LOG"
ML_WAIT=${ML_WAIT:-180} # seconds; the first run downloads the models

start() { local log=$1; shift; nohup "$@" </dev/null >"$LOG/$log" 2>&1 & }
wait_port() { # name port seconds log
  for _ in $(seq "$3"); do nc -z 127.0.0.1 "$2" 2>/dev/null && return; sleep 1; done
  echo "$1 did not start on :$2 within $3s; see $LOG/$4" >&2; exit 1
}

(cd plugins/ml-detectors && start ml.log uv run --quiet python detector.py 127.0.0.1:50072)
start coraza.log bin/coraza-detector -listen 127.0.0.1:50071
start llm.log bin/mockllm -listen 127.0.0.1:8299
start mcp.log bin/mockmcp -listen 127.0.0.1:8297
wait_port ml-detectors 50072 "$ML_WAIT" ml.log
start guard-llm.log bin/cigua guard --local --listen 127.0.0.1:8887 --upstream http://127.0.0.1:8299 \
  --config examples/guard/config --plugins hack/demo/plugins.yaml
start guard-mcp.log bin/cigua guard --local --listen 127.0.0.1:8888 --upstream http://127.0.0.1:8297 \
  --config examples/guard/config --plugins hack/demo/plugins.yaml --agent spiffe://local/developer
wait_port coraza 50071 10 coraza.log
wait_port guard-llm 8887 15 guard-llm.log
wait_port guard-mcp 8888 15 guard-mcp.log
echo "demo stack up (logs in $LOG)"
