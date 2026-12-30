#!/usr/bin/env bash
# Runs one part of `make fuzz`: of the recipe's commands, in their order, every
# TOTAL-th one starting at the INDEX-th. CI runs the parts on runners of their
# own (the fuzz job of ci.yml), because the targets run one after the other
# and together take longer than any other job. The parts 1..TOTAL together
# are the whole recipe, each command once (hack/fuzz-shard-test.sh).
#   hack/fuzz-shard.sh 1 3                # the first of three parts
#   FUZZTIME=15s hack/fuzz-shard.sh 2 3
#   hack/fuzz-shard.sh --list 2 3         # print the commands, run nothing
set -euo pipefail
cd "$(dirname "$0")/.."

list=0
if [ "${1:-}" = --list ]; then list=1; shift; fi
index=${1:-} total=${2:-}
case "$index$total" in ""|*[!0-9]*) echo "usage: $0 [--list] INDEX TOTAL" >&2; exit 2 ;; esac
if [ -z "$index" ] || [ -z "$total" ] || [ "$index" -lt 1 ] || [ "$index" -gt "$total" ]; then
	echo "usage: $0 [--list] INDEX TOTAL, with 1 <= INDEX <= TOTAL" >&2
	exit 2
fi

recipe=$(make -s -n fuzz ${FUZZTIME:+FUZZTIME="$FUZZTIME"})
part=$(awk -v i="$index" -v n="$total" 'NF && (NR - 1) % n == i - 1' <<<"$recipe")
# Fewer commands than parts would leave a part with nothing to run, and a
# runner that fuzzes nothing must not pass.
if [ -z "$part" ]; then
	echo "fuzz-shard: part $index of $total has no command" >&2
	exit 1
fi
if [ "$list" = 1 ]; then
	printf '%s\n' "$part"
	exit 0
fi
while IFS= read -r cmd; do
	printf '%s\n' "$cmd"
	bash -ec "$cmd"
done <<<"$part"
