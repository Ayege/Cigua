#!/usr/bin/env bash
# Coverage ratchet: fail if total statement coverage in PROFILE is below MIN.
# Usage: hack/coverage-gate.sh PROFILE MIN LABEL
# Floors live in the Makefile (COVER_CORE, COVER_ADAPTERS). Raise them when
# coverage goes up; never lower them. Targets: core 90%, adapters 75%
# (docs/maturity-plan.md, Phase 9).
set -euo pipefail
profile=$1 min=$2 label=$3
total=$(go tool cover -func="$profile" | awk '/^total:/ {sub("%","",$3); print $3}')
if awk -v t="$total" -v m="$min" 'BEGIN {exit !(t+0 < m+0)}'; then
  echo "coverage $label: ${total}% is below the floor ${min}%" >&2
  exit 1
fi
echo "coverage $label: ${total}% (floor ${min}%)"
