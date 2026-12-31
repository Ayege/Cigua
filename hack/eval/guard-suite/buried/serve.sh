#!/bin/sh
# Starts cigua-guard and its detector plugins as local processes, for one
# configuration of ../PROTOCOL.md, and waits until the Scan API answers.
#
#   serve.sh C0|C1 REPO BIN WORK [MLENV]
#
# REPO is a checkout of this repository, BIN holds cigua-guard and
# coraza-detector built from it, WORK takes the logs, the process ids and
# C1's store, MLENV is the Python environment of plugins/ml-detectors
# (C1 only). The guard has the arguments the chart gives it, without the
# cluster-only ones, and listens on 127.0.0.1:18080. Stop with: kill $(cat WORK/pids)
set -eu
config=$1 repo=$2 bin=$3 work=$4 mlenv=${5:-}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$work"
: > "$work/pids"
unset CIGUA_INTEL_DIR CIGUA_STORE_DIR CIGUA_TRANSLATE || true

"$bin/coraza-detector" -listen=127.0.0.1:18061 -paranoia=1 > "$work/coraza.log" 2>&1 &
echo $! >> "$work/pids"
store=""
if [ "$config" = C1 ]; then
  [ -n "$mlenv" ] || { echo "C1 needs MLENV" >&2; exit 2; }
  "$mlenv/bin/python" "$repo/plugins/ml-detectors/detector.py" 127.0.0.1:18062 > "$work/ml-detectors.log" 2>&1 &
  echo $! >> "$work/pids"
  store="-store-dir=$work/store"
fi
wait_port() {
  i=0
  until python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $1), 2)" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -lt 300 ] || { echo "port $1 did not open" >&2; exit 1; }
    sleep 2
  done
}
wait_port 18061
[ "$config" != C1 ] || wait_port 18062
# shellcheck disable=SC2086
"$bin/cigua-guard" -http=127.0.0.1:18080 -extproc=127.0.0.1:18002 -metrics=127.0.0.1:18090 \
  -config="$here/config/$config" -plugins="$here/config/$config/plugins.yaml" -profile=default \
  -decision-log=stdout -require-agent-policy=true \
  -plan-ttl=8h -plan-max=10000 -plan-max-per-agent=1000 -session-max-per-agent=10000 \
  -reasoning-max-items=200000 -reasoning-max-per-agent=20000 -reasoning-ttl=24h \
  -max-request-bytes=33554432 $store > "$work/guard.log" 2>&1 &
echo $! >> "$work/pids"
wait_port 18080
echo "guard $config ready on http://127.0.0.1:18080"
