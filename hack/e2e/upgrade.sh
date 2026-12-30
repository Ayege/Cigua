#!/usr/bin/env bash
# Helm upgrade N-1 -> N and CRD version move (Phase 14, ADR-0038).
# Installs the chart and images of BASE_REF on kind, creates objects the way
# that release wrote them, upgrades to the working tree, and checks:
#   - the chart refuses the upgrade while the CRDs do not serve v1beta1;
#   - every Deployment rolls out on the new release;
#   - objects created before the upgrade read back at v1beta1 and v1alpha1;
#   - the operator renders them into the guard config;
#   - new objects are accepted at v1beta1, and at v1alpha1 with a warning;
#   - after the storage migration, storedVersions is [v1beta1];
#   - a rollback to BASE_REF rolls out again.
# Needs Docker, kind, kubectl, helm, git.
#   BASE_REF          previous release (default: the latest v* tag, else HEAD)
#   KIND_NODE_IMAGE   Kubernetes version under test (default: kind's default)
#   KEEP=1            keep the cluster
# The cluster (CLUSTER) is reached through a kubeconfig in a temp dir; the
# current kubectl context is not touched. One that was there before the run is
# not deleted.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
CLUSTER=${CLUSTER:-cigua-upgrade}
NS=cigua-system
BASE_REF=${BASE_REF:-$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || echo HEAD)}
BASE=$(mktemp -d)
WORK=$(mktemp -d)
cleanup() {
  git worktree remove --force "$BASE" >/dev/null 2>&1 || rm -rf "$BASE"
  if [ -n "${KEEP:-}" ]; then kind_kept; else kind_delete || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
. "$ROOT/hack/lib/chart.sh"

log "base release: $BASE_REF"
git worktree add --detach "$BASE" "$BASE_REF" >/dev/null
OLD=$(grep -ho 'cigua.dev/v1[a-z0-9]*' "$BASE/examples/profiles/default.yaml" | head -1)
echo "  base writes $OLD"

log "kind cluster ${KIND_NODE_IMAGE:-(default node image)}"
kind_reuse
kubectl version -o json | python3 -c 'import json,sys; v=json.load(sys.stdin)["serverVersion"]; print("  Kubernetes", v["gitVersion"])'

log "install the base release"
chart_images "$BASE" base
# shellcheck disable=SC2046
helm install cigua "$BASE/$C" -n $NS --create-namespace --wait --timeout 5m $(chart_values base) >/dev/null
check "base release rolled out" rolled_out
sed "s|name: default|name: before-upgrade|" "$BASE/examples/profiles/default.yaml" | kubectl -n $NS apply -f - >/dev/null
check "object created at $OLD" "kubectl -n $NS get securityprofile before-upgrade >/dev/null"

log "upgrade to the working tree"
chart_images "$ROOT" dev
# The chart must refuse the upgrade while the installed CRDs do not serve
# v1beta1 (cigua.crdServes). A base that already serves it gets it switched
# off for the check; applying the CRDs below switches it back on.
v1beta1_served() { kubectl get crd securityprofiles.cigua.dev -o json | python3 -c 'import json,sys; sys.exit(not any(v["name"]=="v1beta1" and v["served"] for v in json.load(sys.stdin)["spec"]["versions"]))'; }
if v1beta1_served; then
  i=$(kubectl get crd securityprofiles.cigua.dev -o json | python3 -c 'import json,sys; print([v["name"] for v in json.load(sys.stdin)["spec"]["versions"]].index("v1beta1"))')
  kubectl patch crd securityprofiles.cigua.dev --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/versions/$i/served\",\"value\":false}]" >/dev/null
fi
# shellcheck disable=SC2046
if out=$(helm upgrade cigua "$C" -n $NS --dry-run=server $(chart_values dev) 2>&1); then out="not refused"; fi
check "chart refuses to upgrade over CRDs that do not serve v1beta1" '[[ $out == *"do not serve v1beta1"*"kubectl apply --server-side"* ]] || { echo "$out" | tail -3; false; }'
# Helm never upgrades CRDs in crds/: apply them first (docs/compatibility.md).
kubectl apply --server-side --force-conflicts -f "$C/crds" >/dev/null
# shellcheck disable=SC2046
check "chart accepts the upgrade once they do" 'helm upgrade cigua "$C" -n $NS --dry-run=server $(chart_values dev) >/dev/null'
# shellcheck disable=SC2046
helm upgrade cigua "$C" -n $NS --wait --timeout 5m $(chart_values dev) >/dev/null
check "new release rolled out" rolled_out
check "CRDs serve v1beta1 (stored) and v1alpha1" \
  "[ \"\$(kubectl get crd securityprofiles.cigua.dev -o jsonpath='{range .spec.versions[*]}{.name}={.storage},{end}')\" = 'v1beta1=true,v1alpha1=false,' ]"
check "old object reads at v1beta1" "kubectl -n $NS get securityprofiles.v1beta1.cigua.dev before-upgrade -o jsonpath='{.apiVersion}' | grep -qx cigua.dev/v1beta1"
check "old object reads at v1alpha1 (deprecated)" "kubectl -n $NS get securityprofiles.v1alpha1.cigua.dev before-upgrade >/dev/null 2>&1"
for _ in $(seq 30); do kubectl -n $NS get configmap cigua-guard-config -o yaml 2>/dev/null | grep -q before-upgrade && break; sleep 2; done
check "operator renders the old object" "kubectl -n $NS get configmap cigua-guard-config -o yaml | grep -q before-upgrade"
sed "s|name: default|name: after-upgrade|" examples/profiles/default.yaml | kubectl -n $NS apply -f - >/dev/null
check "new object accepted at v1beta1" "kubectl -n $NS get securityprofile after-upgrade >/dev/null"
warn=$(sed "s|name: default|name: alpha-after|; s|cigua.dev/v1beta1|cigua.dev/v1alpha1|" examples/profiles/default.yaml | kubectl -n $NS apply -f - 2>&1 >/dev/null || true)
check "v1alpha1 still accepted, with a deprecation warning" "echo \"$warn\" | grep -q deprecated && kubectl -n $NS get securityprofile alpha-after >/dev/null"

log "storage migration"
# Rewrite every object so it is stored at v1beta1, then drop v1alpha1 from
# storedVersions (the step a future release that removes v1alpha1 requires).
for crd in $(kubectl get crd -o name | grep 'cigua.dev$'); do
  r=${crd#*/}
  kubectl get "$r" -A -o json | kubectl replace -f - >/dev/null 2>&1 || true
  kubectl patch "$crd" --subresource=status --type=merge -p '{"status":{"storedVersions":["v1beta1"]}}' >/dev/null
done
check "storedVersions is [v1beta1] on every CRD" \
  "[ -z \"\$(kubectl get crd -o jsonpath='{range .items[?(@.spec.group==\"cigua.dev\")]}{.status.storedVersions}{\"\\n\"}{end}' | grep -v '^\[\"v1beta1\"\]$')\" ]"
check "objects still read after migration" "kubectl -n $NS get securityprofile before-upgrade after-upgrade alpha-after >/dev/null"

log "rollback to the base release"
helm rollback cigua -n $NS --wait --timeout 5m >/dev/null
check "base release rolled out again (v1alpha1 is still served)" rolled_out

[ $fail -eq 0 ] || { echo "==> upgrade e2e: FAIL"; exit 1; }
echo "==> upgrade e2e ($BASE_REF -> working tree): PASS"
