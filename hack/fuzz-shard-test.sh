#!/usr/bin/env bash
# Tests for hack/fuzz-shard.sh: the parts together are the recipe of
# `make fuzz`, each command once, for the number of parts CI uses and a few
# others; and a bad part number is refused. Nothing is fuzzed.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
check() { # name, command...
	local name=$1; shift
	if ! "$@"; then echo "FAIL: $name" >&2; fail=1; fi
}

recipe=$(make -s -n fuzz | sort)
[ -n "$recipe" ] || { echo "FAIL: make fuzz has no recipe" >&2; exit 1; }

for total in 1 2 3 4 7; do
	parts=$(for i in $(seq "$total"); do hack/fuzz-shard.sh --list "$i" "$total"; done | sort)
	check "the $total parts are the recipe, each command once" [ "$parts" = "$recipe" ]
done

# The number of parts in ci.yml's fuzz job is the TOTAL it passes.
wf=.github/workflows/ci.yml
shards=$(sed -n 's/^ *shard: \[\(.*\)\]$/\1/p' "$wf" | tr -d ' ')
total=$(sed -n 's/.*hack\/fuzz-shard\.sh "\$SHARD" \([0-9]*\)$/\1/p' "$wf")
check "ci.yml runs fuzz-shard.sh with a total" [ -n "$total" ]
check "ci.yml's shard list is 1..total" [ "$shards" = "$(seq -s, "${total:-1}" | sed 's/,$//')" ]

for bad in "0 3" "4 3" "a 3" "1" ""; do
	# shellcheck disable=SC2086
	if hack/fuzz-shard.sh --list $bad >/dev/null 2>&1; then
		echo "FAIL: part '$bad' is accepted" >&2; fail=1
	fi
done
# More parts than commands: the part past the last command has nothing to run.
n=$(wc -l <<<"$recipe")
if hack/fuzz-shard.sh --list "$((n + 1))" "$((n + 1))" >/dev/null 2>&1; then
	echo "FAIL: a part with no command passes" >&2; fail=1
fi

[ "$fail" = 0 ] || exit 1
echo "fuzz-shard-test: ok"
