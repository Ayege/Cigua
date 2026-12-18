#!/usr/bin/env bash
# The broker's mint rate (B590): the broker keeps no shared state, so each
# replica enforces its own share of broker.ratePerMinute, ceil(rate /
# replicas) and at least 1, and the replicas together stay at or under the
# value plus rounding. Needs helm.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

# rate [helm args]: the ratePerMinute the broker's ConfigMap renders.
rate() { doc ConfigMap cigua-broker --set broker.enabled=true "$@" | sed -n 's/^ *ratePerMinute: *\([0-9]*\)$/\1/p'; }

check "the default, 60 over 2 replicas, is 30 each" '[[ $(rate) == 30 ]]'
check "one replica gets all of it" '[[ $(rate --set broker.replicas=1) == 60 ]]'
check "a remainder rounds up" '[[ $(rate --set broker.replicas=4 --set broker.ratePerMinute=10) == 3 ]]'
check "never below 1" '[[ $(rate --set broker.replicas=10 --set broker.ratePerMinute=3) == 1 ]]'
check "zero replicas do not divide by zero" '[[ $(rate --set broker.replicas=0) == 60 ]]'
check "0 is the broker default of 60, shared" '[[ $(rate --set broker.ratePerMinute=0) == 30 ]]'
bounded=1
for n in 1 2 3 4 5 7 8; do
  for r in 1 2 5 10 59 60 61 100; do
    got=$(rate --set broker.replicas=$n --set broker.ratePerMinute=$r)
    # The sum over the replicas is at least the value and less than n more
    # (or n, when each replica is raised to 1).
    (( got * n >= r && got * n < r + n || got == 1 )) || { echo "  replicas=$n rate=$r renders $got"; bounded=0; }
  done
done
check "the replicas together stay within the value plus rounding" '[[ $bounded == 1 ]]'
check "the comment names the per-replica bound" 'grep -q "each replica enforces its own share" $C/values.yaml'
[ $fail -eq 0 ] || { echo "==> chart broker rate: FAIL"; exit 1; }
echo "==> chart broker rate: PASS"
