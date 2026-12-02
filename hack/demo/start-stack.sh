#!/usr/bin/env bash
# Start the demo stack used to record docs/assets: real detector plugins
# (Coraza+CRS, Presidio + HF models), mock LLM and MCP servers, two local guards.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
LOG=${LOG:-/tmp/thureon-demo}; mkdir -p "$LOG"
(cd plugins/ml-detectors && nohup uv run --quiet python detector.py 127.0.0.1:50072 >"$LOG/ml.log" 2>&1 &)
nohup bin/coraza-detector -listen 127.0.0.1:50071 >"$LOG/coraza.log" 2>&1 &
nohup bin/mockllm -listen 127.0.0.1:8299 >"$LOG/llm.log" 2>&1 &
nohup bin/mockmcp -listen 127.0.0.1:8297 >"$LOG/mcp.log" 2>&1 &
for _ in $(seq 90); do grep -q listening "$LOG/ml.log" 2>/dev/null && break; sleep 2; done
nohup bin/thureon guard --local --listen 127.0.0.1:8887 --upstream http://127.0.0.1:8299 \
  --config examples/guard/config --plugins hack/demo/plugins.yaml >"$LOG/guard-llm.log" 2>&1 &
nohup bin/thureon guard --local --listen 127.0.0.1:8888 --upstream http://127.0.0.1:8297 \
  --config examples/guard/config --plugins hack/demo/plugins.yaml --agent spiffe://local/developer >"$LOG/guard-mcp.log" 2>&1 &
sleep 3; echo "demo stack up (logs in $LOG)"
