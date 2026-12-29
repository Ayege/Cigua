#!/usr/bin/env bash
# Tests for hack/lib/e2e.sh and the e2e scripts that use it, with stubs in
# place of kind, kubectl, docker and go: nothing is built and no cluster is
# made.
#   bash hack/e2e-lib-test.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
failed=0
# t NAME EXPR
t() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; failed=1; fi; }

# The stubs record their arguments in $TMP/calls. `kind create cluster`
# writes the kubeconfig it was given, unless KIND_CREATE_FAILS is set, as
# for a cluster of that name that already exists.
mkdir "$TMP/bin"
cat >"$TMP/bin/kind" <<'EOF'
#!/bin/sh
echo "kind $*" >>"$CALLS"
[ "$1" = create ] || exit 0
[ -z "${KIND_CREATE_FAILS:-}" ] || exit 1
while [ $# -gt 0 ]; do
  if [ "$1" = --kubeconfig ]; then : >"$2"; fi
  shift
done
EOF
for tool in kubectl docker go helm; do
  printf '#!/bin/sh\necho "%s $*" >>"$CALLS"\nexit 1\n' "$tool" >"$TMP/bin/$tool"
done
chmod +x "$TMP/bin/"*
export CALLS=$TMP/calls

# lib SCRIPT: runs SCRIPT in a new bash with the library sourced, the stubs
# first in PATH and a fresh $WORK and $CALLS.
lib() {
  rm -rf "$TMP/work" "$CALLS"
  mkdir "$TMP/work"
  : >"$CALLS"
  PATH="$TMP/bin:$PATH" WORK="$TMP/work" bash -c 'set -euo pipefail; . hack/lib/e2e.sh; CLUSTER=c1; '"$1"
}

echo "==> hack/lib/e2e.sh"
out=$(lib 'log "a title" with words')
t "log prints the title" '[[ $out == *"==> a title with words"* ]]'
out=$(lib 'check same 1 1; echo "fail=$fail"')
t "check passes on equal values" '[[ $out == *"PASS same"*"fail=0"* ]]'
out=$(lib 'check differs 1 2; check same 1 1; echo "fail=$fail"')
t "check fails on unequal values and stays failed" '[[ $out == *"FAIL differs"*"want 1, got 2"*"fail=1"* ]]'
out=$(lib 'CHECK_WIDTH=8; check ab x x')
t "CHECK_WIDTH pads the name" '[[ $out == "  PASS ab       x" ]]'
out=$(lib 'check "a * b \$(x)" "*" "*"; check glob "a*" ab')
t "check compares text, not patterns" '[[ $out == *"PASS a * b \$(x)"* && $out == *"FAIL glob"* ]]'

out=$(lib 'KIND_NODE_IMAGE=; kind_cluster; echo "$KUBECONFIG"')
t "kind_cluster exports the kubeconfig in WORK" '[[ $out == "$TMP/work/kubeconfig" ]]'
t "kind_cluster creates CLUSTER with it" 'grep -qx "kind create cluster --name c1 --kubeconfig $TMP/work/kubeconfig --wait 120s" "$CALLS"'
lib 'KIND_NODE_IMAGE="kindest/node:v1@sha256:ab"; kind_cluster'
t "KIND_NODE_IMAGE picks the node image" 'grep -q -- "--image kindest/node:v1@sha256:ab --wait 120s\$" "$CALLS"'
lib 'kind_cluster; kind_delete'
t "kind_delete deletes the cluster it created" 'grep -qx "kind delete cluster --name c1 --kubeconfig $TMP/work/kubeconfig" "$CALLS"'
KIND_CREATE_FAILS=1 lib 'trap kind_delete EXIT; kind_cluster' && rc=0 || rc=$?
t "a failed create keeps its status and deletes no cluster" '[ $rc -eq 1 ] && ! grep -q "kind delete" "$CALLS"'
lib 'kind_delete; echo done' >"$TMP/out"
t "kind_delete without a create does nothing" '! grep -q . "$CALLS" && grep -qx done "$TMP/out"'

# The converted scripts, run against the stubs until their first failing
# step: they source the library, take their helpers from it, and their
# cleanup leaves a cluster they did not create alone.
for s in components.sh gateway-inputs.sh siem-k8s.sh; do
  echo "==> hack/e2e/$s"
  t "sources hack/lib/e2e.sh" 'grep -q "^\. \"\$ROOT/hack/lib/e2e.sh\"$" hack/e2e/$s'
  t "defines no log, check or kind cluster of its own" '! grep -qE "^ *(log|check)\(\)|kind (create|delete) cluster" hack/e2e/$s'
done
# run SCRIPT ARGS...: the script with the stubs; its output and status.
run() {
  : >"$CALLS"
  out=$(PATH="$TMP/bin:$PATH" KIND_CREATE_FAILS=1 CLUSTER=someone-elses bash "$@" 2>&1) && rc=0 || rc=$?
}
run hack/e2e/siem-k8s.sh
t "siem-k8s.sh: a failed create exits 1 and deletes nothing" '[ $rc -eq 1 ] && grep -q "kind create cluster --name someone-elses" "$CALLS" && ! grep -q "kind delete" "$CALLS"'
t "siem-k8s.sh: says which cluster it makes" '[[ $out == *"==> kind cluster someone-elses"* ]]'
run hack/e2e/components.sh istio 1.0.0
t "components.sh: a failed create exits 1 and deletes nothing" '[ $rc -eq 1 ] && grep -q "kind create cluster --name someone-elses" "$CALLS" && ! grep -q "kind delete" "$CALLS"'
t "components.sh: logs through the library" '[[ $out == *"==> kind cluster someone-elses (default node image)"* ]]'
run hack/e2e/gateway-inputs.sh
t "gateway-inputs.sh: a failure before its cluster exists deletes no cluster" '[ $rc -ne 0 ] && ! grep -q "kind delete" "$CALLS"'

[ $failed -eq 0 ] || { echo "==> e2e helpers: FAIL"; exit 1; }
echo "==> e2e helpers: PASS"
