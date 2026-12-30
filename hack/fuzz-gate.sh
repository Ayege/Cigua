#!/usr/bin/env bash
# Fails when a Go fuzz target is not run by `make fuzz` (SEC-03: every parser
# of untrusted bytes is fuzzed). A target is matched by its package directory
# and name, because names repeat across packages (FuzzDecode).
set -euo pipefail
cd "$(dirname "$0")/.."

# A plugin that is a module of its own is tested from its folder: `cd M && go
# test ./P/` runs ./M/P/.
recipe=$(make -s -n fuzz FUZZTIME=1s GO=go | sed 's#^cd \([^ ]*\) && \(.*\) \./#\2 ./\1/#')
missing=0
while IFS= read -r f; do
	dir=$(dirname "$f")
	for name in $(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$f"); do
		if ! grep -F -- "./$dir/ " <<<"$recipe" | grep -qF -- "'^$name\$'"; then
			echo "fuzz target not in make fuzz: $dir $name" >&2
			missing=1
		fi
	done
done < <(git ls-files '*_test.go' | xargs grep -l '^func Fuzz' || true)

if [ "$missing" -ne 0 ]; then
	echo "add each target above to the fuzz recipe in the Makefile" >&2
	exit 1
fi
echo "fuzz-gate: every fuzz target runs in make fuzz"
