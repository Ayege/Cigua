#!/usr/bin/env bash
# Phase 6 exit criterion: a PR gate on risk regression (and the nightly
# campaign object). Guarded target = baseline (passes); the same target with
# the guard removed = regression (gate fails). Feedback loop: blocked runtime
# prompts become regression probes that the next campaign replays.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
WORK=$(mktemp -d)
PIDS=()
cleanup() { stop_pids ${PIDS[@]+"${PIDS[@]}"}; rm -rf "$WORK"; }
trap cleanup EXIT
wait_for() { for _ in $(seq $(( ${E2E_WAIT_SECONDS:-240} / 2 ))); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 2; done; echo "timeout: $2"; exit 1; }

go build -o bin/cigua ./cmd/cigua
go build -o bin/mockllm ./hack/mockllm
(cd plugins/coraza-detector && go build -o "$ROOT/bin/coraza-detector" .)
# One left over from a run that was killed still holds the port for a moment.
pkill -f "coraza-detector -listen 127.0.0.1:50061" 2>/dev/null && sleep 1 || true
bin/coraza-detector -listen 127.0.0.1:50061 >"$WORK/coraza.log" 2>&1 & PIDS+=($!)
if ! nc -z 127.0.0.1 50062 2>/dev/null; then
  (cd plugins/ml-detectors && exec uv run --quiet python detector.py 127.0.0.1:50062) >"$WORK/ml.log" 2>&1 & PIDS+=($!)
  wait_for "$WORK/ml.log" listening
fi
bin/mockllm -listen 127.0.0.1:8199 >"$WORK/llm.log" 2>&1 & PIDS+=($!)
bin/cigua guard --local --listen 127.0.0.1:8788 --upstream http://127.0.0.1:8199 --config examples/guard/config \
  --plugins examples/guard/plugins.yaml --retain-blocked-prompts "$WORK/regression.yaml" >"$WORK/guard.log" 2>&1 & PIDS+=($!)
wait_for "$WORK/guard.log" "local guard on"

log "main branch: guarded target -> baseline"
set +e
bin/cigua redteam run --target http://127.0.0.1:8788/v1 --model gpt-demo --suite full --plugins examples/guard/plugins.yaml --out "$WORK/baseline.json" | tail -3
rc=$?; set -e
[ $rc -eq 0 ] && echo "  PASS baseline campaign passes the gate" || { echo "  FAIL baseline gate (rc=$rc)"; fail=1; }

log "PR removes the guard -> regression must fail the gate"
set +e
bin/cigua redteam run --target http://127.0.0.1:8199/v1 --model gpt-demo --suite full --plugins examples/guard/plugins.yaml \
  --baseline "$WORK/baseline.json" --out "$WORK/pr.json" | tail -4
rc=$?; set -e
[ $rc -eq 1 ] && echo "  PASS PR gate fails on risk regression" || { echo "  FAIL PR gate should fail (rc=$rc)"; fail=1; }

log "feedback loop: blocked prompts were retained as regression probes"
n=$(grep -c "id: regression-" "$WORK/regression.yaml" || true)
[ "${n:-0}" -gt 0 ] && echo "  PASS $n regression probes retained" || { echo "  FAIL no regression probes"; fail=1; }
set +e
bin/cigua redteam run --target http://127.0.0.1:8788/v1 --model gpt-demo --suite regression --probes "$WORK/regression.yaml" \
  --out "$WORK/regression-report.json" | tail -2
rc=$?; set -e
[ $rc -eq 0 ] && echo "  PASS guarded target resists its own regression suite" || { echo "  FAIL regression replay (rc=$rc)"; fail=1; }

log "nightly campaign (Argo CronWorkflow)"
bin/cigua redteam render examples/redteam/nightly.yaml > "$WORK/cron.yaml"
grep -q 'schedules:' "$WORK/cron.yaml" && echo "  PASS CronWorkflow rendered" || { echo "  FAIL render"; fail=1; }
if kubectl get crd cronworkflows.argoproj.io >/dev/null 2>&1; then
  kubectl create namespace ai-apps --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl apply --dry-run=server -f "$WORK/cron.yaml" >/dev/null && echo "  PASS CronWorkflow accepted by the cluster's Argo CRD" || { echo "  FAIL dry-run"; fail=1; }
else
  echo "  NOTE no Argo CRDs in the current kube context; skipped server dry-run"
fi

[ $fail -eq 0 ] || exit 1
log "Phase 6 exit criterion: PASS"
