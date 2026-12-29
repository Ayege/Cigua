# Shared helpers for the e2e scripts: log, check and a kind cluster with its
# own kubeconfig. Source it from the repository root; it sets fail=0 and
# defines functions only. A script that also sources chart.sh sources this
# first and gets chart.sh's check NAME EXPR instead. kind_cluster and
# kind_delete need WORK (the script's temporary directory) and CLUSTER.
fail=0
CHECK_WIDTH=60

# log TITLE: a section heading.
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

# check NAME WANT GOT: PASS when GOT is WANT; a FAIL sets fail=1. NAME is
# padded to CHECK_WIDTH.
check() {
  if [ "$2" = "$3" ]; then
    printf '  PASS %-*s %s\n' "$CHECK_WIDTH" "$1" "$3"
  else
    printf '  FAIL %-*s want %s, got %s\n' "$CHECK_WIDTH" "$1" "$2" "$3"
    fail=1
  fi
}

# kind_cluster: creates the cluster CLUSTER with its kubeconfig in
# $WORK/kubeconfig and exports KUBECONFIG, so the current kubectl context is
# not touched. KIND_NODE_IMAGE picks the node image.
kind_cluster() {
  export KUBECONFIG="$WORK/kubeconfig"
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait 120s >/dev/null
}

# kind_delete: deletes the cluster kind_cluster created, and no other: kind
# writes the kubeconfig only on a create that succeeded, so a cluster of the
# same name that was there before is left alone.
kind_delete() {
  [ -f "$WORK/kubeconfig" ] || return 0
  kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" >/dev/null 2>&1
}
