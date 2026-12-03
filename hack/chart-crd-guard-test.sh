#!/usr/bin/env bash
# The chart refuses to render over CRDs that do not serve the version the
# operator reads (templates/_helpers.tpl: cigua.crdServes). lookup needs a
# cluster, so the helper is exercised here with the CRD passed as a value.
# Needs helm.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
want=$(sed -n 's/^var GroupVersion = .*Version: "\([^"]*\)".*/\1/p' api/v1alpha1/groupversion.go)
[ -n "$want" ] || { echo "FAIL cannot read the API version from api/v1alpha1/groupversion.go"; exit 1; }
grep -q "\"version\" \"$want\"" deploy/helm/cigua/templates/operator.yaml ||
  { echo "FAIL operator.yaml does not check for $want (the version in api/v1alpha1/groupversion.go)"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/c/templates"
printf 'apiVersion: v2\nname: guard\nversion: 0.0.0\n' >"$tmp/c/Chart.yaml"
cp deploy/helm/cigua/templates/_helpers.tpl "$tmp/c/templates/"
printf '{{- include "cigua.crdServes" (dict "crd" .Values.crd "version" "%s") }}\nok: true\n' "$want" >"$tmp/c/templates/t.yaml"

fail=0
render() { helm template t "$tmp/c" ${1:+--set-json "crd=$1"} 2>&1; }
pass() { if out=$(render "$2"); then echo "  PASS $1"; else echo "  FAIL $1: $out"; fail=1; fi; }
refuse() {
  if out=$(render "$2"); then echo "  FAIL $1: rendered"; fail=1
  elif echo "$out" | grep -q "kubectl apply --server-side"; then echo "  PASS $1"
  else echo "  FAIL $1: no instruction in the error: $out"; fail=1; fi
}
pass "CRD not installed (first install, helm template)" ""
pass "CRD serves $want" "{\"spec\":{\"versions\":[{\"name\":\"$want\",\"served\":true},{\"name\":\"v1alpha1\",\"served\":true}]}}"
refuse "CRD serves only an older version" '{"spec":{"versions":[{"name":"v1alpha1","served":true}]}}'
refuse "CRD lists $want but does not serve it" "{\"spec\":{\"versions\":[{\"name\":\"$want\",\"served\":false},{\"name\":\"v1alpha1\",\"served\":true}]}}"
[ $fail -eq 0 ] || { echo "==> chart CRD guard: FAIL"; exit 1; }
echo "==> chart CRD guard: PASS"
