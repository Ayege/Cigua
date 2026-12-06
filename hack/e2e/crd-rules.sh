#!/usr/bin/env bash
# CRD rules that only an API server enforces (CEL, minLength), checked with
# server-side dry runs against the current kubectl context. Needs the chart's
# CRDs installed (kubectl apply -f deploy/helm/cigua/crds). Run by
# phase3-admission.sh; it creates nothing, so it can run on any test cluster.
set -euo pipefail
kubectl wait --for=condition=Established crd/scanpolicies.cigua.dev --timeout=60s >/dev/null
fail=0
sp() { # name, one keyless identity as a YAML flow map
  printf 'apiVersion: cigua.dev/v1beta1\nkind: ScanPolicy\nmetadata: {name: %s}\nspec:\n  imageReferences: ["registry.example/models/*"]\n  requireSignature: true\n  keylessIdentities: [%s]\n' "$1" "$2"
}
expect() { # accept|refuse name identity [text the refusal must contain]
  local out rc
  set +e
  out=$(sp "$2" "$3" | kubectl apply --dry-run=server -f - 2>&1)
  rc=$?
  set -e
  if { [ "$1" = accept ] && [ $rc -eq 0 ]; } || { [ "$1" = refuse ] && [ $rc -ne 0 ] && [[ $out == *"${4:-}"* ]]; }; then
    echo "  PASS $2: $1"
  else
    echo "  FAIL $2: expected $1, got rc=$rc: $out"
    fail=1
  fi
}
I='issuer: https://token.actions.githubusercontent.com'
S='https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main'
# B172: exactly one of subject (exact) or subjectRegExp, and a non-empty issuer.
expect accept keyless-exact "{$I, subject: '$S'}"
expect accept keyless-regexp "{$I, subjectRegExp: 'https://github\\.com/org/.*'}"
expect refuse keyless-both "{$I, subject: '$S', subjectRegExp: '.*'}" "exactly one of subject"
expect refuse keyless-neither "{$I}" "exactly one of subject"
expect refuse keyless-no-issuer "{subject: '$S'}" "issuer"
expect refuse keyless-empty-issuer "{issuer: '', subject: '$S'}" "issuer"
[ $fail -eq 0 ] || { echo "==> CRD rules: FAIL"; exit 1; }
echo "==> CRD rules: PASS"
