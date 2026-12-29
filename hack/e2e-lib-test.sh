#!/usr/bin/env bash
# Tests for hack/lib/e2e.sh and the e2e scripts that use it, with stubs in
# place of kind, kubectl, docker, go, helm, make and git: nothing is built
# and no cluster is made.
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
# for a cluster of that name that already exists; with --config=- it keeps
# its standard input in $TMP/config. `kind get clusters` prints
# KIND_CLUSTERS, and `kind export kubeconfig` writes the file it was given.
# The other tools fail, except those named in STUB_OK; a git that succeeds
# also writes the profile upgrade.sh reads from its base checkout.
mkdir "$TMP/bin"
cat >"$TMP/bin/kind" <<'EOF'
#!/bin/sh
echo "kind $*" >>"$CALLS"
case "$1 $2" in
  "get clusters") [ -z "${KIND_CLUSTERS:-}" ] || echo "$KIND_CLUSTERS"; exit 0 ;;
  "create cluster") [ -z "${KIND_CREATE_FAILS:-}" ] || exit 1 ;;
  "export kubeconfig") ;;
  *) exit 0 ;;
esac
case " $* " in *" --config=- "*) cat >"$STUB_DIR/config" ;; esac
while [ $# -gt 0 ]; do
  if [ "$1" = --kubeconfig ]; then : >"$2"; fi
  shift
done
EOF
for tool in kubectl docker go helm make git; do
  cat >"$TMP/bin/$tool" <<'EOF'
#!/bin/sh
tool=${0##*/}
echo "$tool $*" >>"$CALLS"
case " ${STUB_OK:-} " in *" $tool "*) ;; *) exit 1 ;; esac
if [ "$tool $1 $2" = "git worktree add" ]; then
  mkdir -p "$4/examples/profiles"
  echo 'apiVersion: cigua.dev/v1beta1' >"$4/examples/profiles/default.yaml"
fi
EOF
done
chmod +x "$TMP/bin/"*
export CALLS=$TMP/calls STUB_DIR=$TMP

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

out=$(E2E_IMAGE_PREFIX= lib 'echo "${IMG}a:dev ${IMG_REPO}a"')
t "images are named plainly by default" '[[ $out == "a:dev docker.io/library/a" ]]'
out=$(E2E_IMAGE_PREFIX=mine/ lib 'echo "${IMG}a:dev ${IMG_REPO}a"')
t "E2E_IMAGE_PREFIX names them apart" '[[ $out == "mine/a:dev docker.io/mine/a" ]]'

out=$(lib 'KIND_NODE_IMAGE=; kind_cluster; echo "$KUBECONFIG"')
t "kind_cluster exports the kubeconfig in WORK" '[[ $out == "$TMP/work/kubeconfig" ]]'
t "kind_cluster creates CLUSTER with it" 'grep -qx "kind create cluster --name c1 --kubeconfig $TMP/work/kubeconfig --wait 120s" "$CALLS"'
lib 'KIND_NODE_IMAGE="kindest/node:v1@sha256:ab"; kind_cluster'
t "KIND_NODE_IMAGE picks the node image" 'grep -q -- "--image kindest/node:v1@sha256:ab --wait 120s\$" "$CALLS"'
lib 'KIND_WAIT=180s; kind_cluster --config=- <<<"kind: Cluster"; [ -n "$KUBECONFIG" ]'
t "KIND_WAIT and more create arguments reach kind" 'grep -q -- "--wait 180s --config=-\$" "$CALLS"'
t "the cluster config on standard input reaches kind" 'grep -qx "kind: Cluster" "$TMP/config"'
lib 'kind_cluster; kind_delete'
t "kind_delete deletes the cluster it created" 'grep -qx "kind delete cluster --name c1 --kubeconfig $TMP/work/kubeconfig" "$CALLS"'
KIND_CREATE_FAILS=1 lib 'trap kind_delete EXIT; kind_cluster' && rc=0 || rc=$?
t "a failed create keeps its status and deletes no cluster" '[ $rc -eq 1 ] && ! grep -q "kind delete" "$CALLS"'
lib 'kind_delete; echo done' >"$TMP/out"
t "kind_delete without a create does nothing" '! grep -q . "$CALLS" && grep -qx done "$TMP/out"'

out=$(lib 'kind_use; echo "$KUBECONFIG"; kind_delete')
t "kind_use exports a kubeconfig of its own in WORK" '[[ $out == "$TMP/work/kubeconfig.use" ]]'
t "kind_use fetches the one of CLUSTER" 'grep -qx "kind export kubeconfig --name c1 --kubeconfig $TMP/work/kubeconfig.use" "$CALLS"'
t "kind_delete leaves a cluster kind_use found" '! grep -q "kind delete" "$CALLS"'

out=$(KIND_CLUSTERS=c1 lib 'kind_reuse --config=- <<<x; echo "$KUBECONFIG"; kind_delete')
t "kind_reuse takes the cluster that is there" '[[ $out == *"$TMP/work/kubeconfig.use" ]] && ! grep -qE "kind (create|delete)" "$CALLS"'
t "kind_reuse says it will not delete it" '[[ $out == *"cluster c1 is there already"* ]]'
for other in c10 xc1 C1; do
  KIND_CLUSTERS=$other lib 'kind_reuse'
  t "kind_reuse of c1 creates it beside $other" 'grep -q "^kind create cluster --name c1 " "$CALLS"'
done
KIND_CLUSTERS=cX1 lib 'CLUSTER=c.1; kind_reuse'
t "kind_reuse compares names as text" 'grep -q "^kind create cluster --name c.1 " "$CALLS"'
lib 'kind_reuse; kind_delete'
t "kind_reuse creates a missing cluster, which kind_delete deletes" 'grep -q "^kind create cluster --name c1 " "$CALLS" && grep -q "^kind delete cluster --name c1 " "$CALLS"'

out=$(lib 'kind_cluster; kind_kept')
t "kind_kept says how to reach the cluster" '[[ $out == *"kind export kubeconfig --name c1"* ]]'
out=$(KIND_CLUSTERS=c1 lib 'kind_use; kind_kept')
t "kind_kept names a cluster that was there too" '[[ $out == *"kind export kubeconfig --name c1"* ]]'
out=$(lib 'kind_kept; echo done')
t "kind_kept without a cluster says nothing" '[[ $out == done ]]'

# Every e2e script takes log, check and its kind cluster from the library.
# These two run under sh inside a bare container, with no checkout to source
# from, and keep a log of their own.
in_container=" clean-install.sh install-snapshot-machine.sh "
helpers=$(sed -n 's/^\([a-z_]*\)() .*/\1/p' hack/lib/e2e.sh | paste -sd'|' -)
redefines() { grep -qE "^ *($helpers)\(\)" "$1"; }
calls() { grep -qE "(^|[;&|]) *($helpers) " "$1"; }
sources() { grep -qE '^ *\. "\$(ROOT|repo)/hack/lib/e2e\.sh"$' "$1"; }
echo "==> hack/e2e"
for f in hack/e2e/*.sh; do
  s=${f##*/}
  [[ $in_container == *" $s "* ]] && continue
  t "$s is executable" '[ -x "$f" ]'
  t "$s redefines no helper of the library" '! redefines "$f"'
  t "$s runs no kind create or delete of its own" '! grep -qE "kind (create|delete) cluster" "$f"'
  if calls "$f"; then t "$s sources hack/lib/e2e.sh" 'sources "$f"'; fi
done

# run SCRIPT ARGS...: the script with the stubs, until its first failing
# step; its output and status. The pinned versions are set so that no pin
# deadline ends a run early.
export KYVERNO_COSIGN=v3.1.6 SPIRE_PIN_VERIFIED=1
run() {
  : >"$CALLS"
  out=$(PATH="$TMP/bin:$PATH" bash "$@" 2>&1) && rc=0 || rc=$?
}
export CLUSTER=someone-elses
KIND_CREATE_FAILS=1 run hack/e2e/siem-k8s.sh
t "siem-k8s.sh: a failed create exits 1 and deletes nothing" '[ $rc -eq 1 ] && grep -q "kind create cluster --name someone-elses" "$CALLS" && ! grep -q "kind delete" "$CALLS"'
t "siem-k8s.sh: says which cluster it makes" '[[ $out == *"==> kind cluster someone-elses"* ]]'
KIND_CREATE_FAILS=1 run hack/e2e/components.sh istio 1.0.0
t "components.sh: a failed create exits 1 and deletes nothing" '[ $rc -eq 1 ] && grep -q "kind create cluster --name someone-elses" "$CALLS" && ! grep -q "kind delete" "$CALLS"'
t "components.sh: logs through the library" '[[ $out == *"==> kind cluster someone-elses (default node image)"* ]]'
run hack/e2e/gateway-inputs.sh
t "gateway-inputs.sh: a failure before its cluster exists deletes no cluster" '[ $rc -ne 0 ] && ! grep -q "kind delete" "$CALLS"'

# The scripts that may find their cluster there: each works through a
# kubeconfig of its own and deletes only what it created.
export CLUSTER=mine BASE_REF=HEAD STUB_OK="go docker make git"
private='--kubeconfig [^ ]*/kubeconfig'
for s in phase3-admission.sh upgrade.sh scanner-jobs.sh campaign-argo.sh operator-optional.sh calibration.sh; do
  echo "==> hack/e2e/$s"
  run "hack/e2e/$s"
  t "creates its cluster with a kubeconfig of its own" 'grep -qE "^kind create cluster --name mine $private " "$CALLS"'
  t "deletes it at the end, through that file" '[ $rc -ne 0 ] && grep -qE "^kind delete cluster --name mine $private\$" "$CALLS"'
  KIND_CREATE_FAILS=1 run "hack/e2e/$s"
  t "a failed create exits 1 and deletes nothing" '[ $rc -eq 1 ] && ! grep -q "^kind delete" "$CALLS"'
done
for s in phase3-admission.sh upgrade.sh; do
  echo "==> hack/e2e/$s, the cluster is there"
  KIND_CLUSTERS=mine run "hack/e2e/$s"
  t "takes it and leaves it" 'grep -qE "^kind export kubeconfig --name mine $private\.use\$" "$CALLS" && ! grep -qE "^kind (create|delete)" "$CALLS"'
done
rm -f "$TMP/config"
run hack/e2e/phase3-admission.sh --keep
t "phase3 --keep deletes nothing and says how to reach the cluster" '! grep -q "^kind delete" "$CALLS" && [[ $out == *"kind export kubeconfig --name mine"* ]]'
t "phase3 gives kind its registry config" 'grep -q "^containerdConfigPatches:" "$TMP/config"'
KEEP=1 run hack/e2e/upgrade.sh
t "upgrade.sh KEEP=1 deletes nothing and says how to reach the cluster" '! grep -q "^kind delete" "$CALLS" && [[ $out == *"kind export kubeconfig --name mine"* ]]'
unset STUB_OK

# These run against a cluster an earlier script kept: they fetch its
# kubeconfig and never work in the current context.
for s in state-shared.sh phase7-posture.sh phase8-helm.sh; do
  echo "==> hack/e2e/$s"
  KIND_CLUSTERS=mine run "hack/e2e/$s"
  t "works through a kubeconfig of its own" '[ $rc -ne 0 ] && grep -qE "^kind export kubeconfig --name mine $private\.use\$" "$CALLS"'
  t "creates and deletes no cluster" '! grep -qE "^kind (create|delete)" "$CALLS"'
done
# macOS's own bash is 3.2, where an empty array is unbound under set -u.
out=$(PATH="$TMP/bin:$PATH" KIND_CLUSTERS=mine /bin/bash hack/e2e/state-shared.sh 2>&1) || true
t "state-shared: an early failure still finishes its cleanup" '[[ $out == *"kept cluster mine"* ]]'
bare=$(grep -lE 'for [a-z]+ in "\$\{(PIDS|PF)\[@\]\}"' hack/e2e/*.sh || true)
t "no cleanup loops over an array that may be empty" '[ -z "$bare" ]'
# A stopped job is gone when stop_pids returns, so the port it listened on is
# free for the script that runs next.
cat >"$TMP/slow.sh" <<'EOF'
trap 'sleep 1; : >"$1"; exit 0' TERM
: >"$1.up"
for _ in $(seq 100); do sleep 0.1; done
EOF
out=$(lib 'bash "$STUB_DIR/slow.sh" "$WORK/gone" >/dev/null 2>&1 & p=$!
  for _ in $(seq 50); do [ ! -f "$WORK/gone.up" ] || break; sleep 0.1; done
  stop_pids "$p"; [ -f "$WORK/gone" ] && echo waited') || true
t "stop_pids waits for the job to exit" '[[ $out == waited ]]'
out=$(lib 'bash -c "trap \"\" TERM; : >\"$WORK/up\"; exec sleep 30" >/dev/null 2>&1 & p=$!
  for _ in $(seq 50); do [ ! -f "$WORK/up" ] || break; sleep 0.1; done
  STOP_TICKS=5; SECONDS=0; stop_pids "$p"; kill -0 "$p" 2>/dev/null || [ $SECONDS -ge 10 ] || echo killed') || true
t "stop_pids kills a job that ignores it" '[[ $out == killed ]]'
out=$(/bin/bash -c 'set -euo pipefail; . hack/lib/e2e.sh; PIDS=()
  stop_pids ${PIDS[@]+"${PIDS[@]}"}; sleep 30 >/dev/null 2>&1 & PIDS+=($!); sleep 30 >/dev/null 2>&1 & PIDS+=($!)
  stop_pids ${PIDS[@]+"${PIDS[@]}"}; for p in "${PIDS[@]}"; do if kill -0 "$p" 2>/dev/null; then exit 1; fi; done; echo ok') || true
t "stop_pids takes no job or several, on bash 3.2 too" '[[ $out == ok ]]'
# A job that is a function has its command as a child, which a signal to the
# job alone leaves running. -x: procps would also match this shell's script.
out=$(/bin/bash -c 'set -euo pipefail; . hack/lib/e2e.sh; f() { sleep 7.417; }
  f >/dev/null 2>&1 & p=$!; sleep 0.3; stop_pids "$p"; if pgrep -xf "sleep 7\.417" >/dev/null; then echo left; else echo stopped; fi') || true
t "stop_pids stops the command a job runs" '[[ $out == stopped ]]'
unwaited=$(grep -nE '(^ *|[;&|{] *|do |then )kill +(-[A-Z]+ +)?"?\$' hack/e2e/*.sh | grep -v 'wait ' || true)
t "no script kills a job without waiting for it" '[ -z "$unwaited" ]'
mkdir "$TMP/fwd"
printf '#!/bin/sh\necho $$ >>"$STUB_DIR/forwarded"\nexec sleep 30\n' >"$TMP/fwd/kubectl"
chmod +x "$TMP/fwd/kubectl"
out=$(PATH="$TMP/fwd:$PATH" /bin/bash -c 'set -euo pipefail; . hack/lib/e2e.sh; WORK=$STUB_DIR
  src=$(sed -n "/^forward() {/,/^}/p" hack/e2e/flow-nats.sh); eval "$src"
  forward ns pod/a 1:1 >/dev/null 2>&1 & p=$!
  for _ in $(seq 50); do [ ! -s "$STUB_DIR/forwarded" ] || break; sleep 0.1; done
  stop_pids "$p"; if kill -0 "$(head -1 "$STUB_DIR/forwarded")" 2>/dev/null; then echo left; else echo stopped; fi') || true
t "flow-nats: a stopped forwarder takes its kubectl with it" '[[ $out == stopped ]]'
CTX=elsewhere run hack/e2e/phase7-posture.sh
t "phase7: a CTX of the caller's own is used as it is" '! grep -q "^kind" "$CALLS"'

[ $failed -eq 0 ] || { echo "==> e2e helpers: FAIL"; exit 1; }
echo "==> e2e helpers: PASS"
