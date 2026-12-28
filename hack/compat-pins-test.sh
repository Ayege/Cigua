#!/bin/sh
# The N versions of the compat workflow's components job (hack/e2e/components.sh)
# are the versions the other suites pin: go.mod for OPA, gateway-inputs.sh and
# the nightly e2e for Envoy Gateway, phase3-admission.sh for Kyverno. A pin
# raised without its matrix row leaves the job testing the old release as N.
#   sh hack/compat-pins-test.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
fail=0
# same NAME WANT GOT: WANT is the pin, GOT what must follow it.
same() {
  if [ -n "$2" ] && [ "$2" = "$3" ]; then printf '  PASS %s %s\n' "$1" "$2"; else printf '  FAIL %s: pinned %s, found %s\n' "$1" "${2:-nothing}" "${3:-nothing}"; fail=1; fi
}
# n COMPONENT: the version of its N row in the matrix, without quotes.
n() { sed -n "s/^ *- {component: $1, n: N, version: \"\{0,1\}\([^\",}]*\).*/\1/p" .github/workflows/compat.yml; }

echo "==> compat matrix N versions"
eg=$(sed -n 's/^EG_PIN=//p' hack/e2e/gateway-inputs.sh)
same "envoy-gateway (gateway-inputs.sh EG_PIN)" "$eg" "$(n envoy-gateway)"
same "envoy-gateway (e2e.yml chart)" "$eg" "$(sed -n 's/.*gateway-helm --version \([^ ]*\) .*/\1/p' .github/workflows/e2e.yml)"
same "opa (go.mod)" "$(sed -n 's|^[[:space:]]*github.com/open-policy-agent/opa \(v[^ ]*\).*|\1|p' go.mod)" "$(n opa)"
same "kyverno (phase3-admission.sh)" "$(sed -n 's/^KYVERNO_CHART_VERSION=${KYVERNO_CHART_VERSION:-\(.*\)}$/\1/p' hack/e2e/phase3-admission.sh)" "$(n kyverno)"
[ "$fail" -eq 0 ] || { echo "==> compat pins: FAIL"; exit 1; }
echo "==> compat pins: PASS"
