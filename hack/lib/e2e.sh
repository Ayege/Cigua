# Shared helpers for the e2e scripts: log, check and a kind cluster reached
# through a kubeconfig of the run's own, so the user's kubeconfig is not
# written and the current kubectl context is not used. Source it from the
# repository root; it sets fail=0 and defines functions only. A script that
# also sources chart.sh sources this first and gets chart.sh's check NAME EXPR
# instead. The kind helpers need WORK (the script's temporary directory) and
# CLUSTER.
# E2E_IMAGE_PREFIX (such as "mine/") names the images a script builds apart
# from those of another run on the same Docker host: IMG goes before an image's
# name for docker, IMG_REPO before it in a chart value or a manifest.
IMG=${E2E_IMAGE_PREFIX:-}
IMG_REPO=docker.io/${E2E_IMAGE_PREFIX:-library/}
fail=0
CHECK_WIDTH=60
KIND_WAIT=120s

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

# stop_pids [PID...]: stops background jobs of this shell and their children,
# and returns when they are gone, so the ports they listened on are free for
# what runs next. A job that is a function or a subshell runs its command as a
# child, which outlives a signal to the job alone. A process still there after
# STOP_TICKS tenths of a second (100) is killed.
stop_pids() {
  local p i all
  all=()
  # The children are listed first: once their parent is gone they are not.
  for p in "$@"; do all+=("$p" $(pgrep -P "$p" || true)); done
  for p in ${all[@]+"${all[@]}"}; do kill "$p" 2>/dev/null || true; done
  # bash reports each job a signal ended; a stopped job is not news.
  for p in ${all[@]+"${all[@]}"}; do
    for ((i = 0; i < ${STOP_TICKS:-100}; i++)); do
      kill -0 "$p" || break
      sleep 0.1
    done
    if kill -0 "$p"; then kill -KILL "$p" || true; fi
    wait "$p" || true
  done 2>/dev/null
}

# kind_cluster [ARGS...]: creates the cluster CLUSTER with its kubeconfig in
# $WORK/kubeconfig and exports KUBECONFIG. KIND_NODE_IMAGE picks the node
# image and KIND_WAIT how long to wait for it. ARGS go to kind create cluster;
# with --config=- it reads the function's standard input.
kind_cluster() {
  export KUBECONFIG="$WORK/kubeconfig"
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait "$KIND_WAIT" "$@" >/dev/null
}

# kind_use: for a cluster CLUSTER that is already there: fetches its
# kubeconfig into $WORK/kubeconfig.use and exports KUBECONFIG. kind_delete
# leaves such a cluster.
kind_use() {
  export KUBECONFIG="$WORK/kubeconfig.use"
  kind export kubeconfig --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null
}

# kind_reuse [ARGS...]: kind_use when CLUSTER is there, else kind_cluster.
kind_reuse() {
  if grep -qxF -- "$CLUSTER" <<<"$(kind get clusters </dev/null 2>/dev/null)"; then
    echo "  cluster $CLUSTER is there already: not created, and not deleted at the end"
    kind_use
  else
    kind_cluster "$@"
  fi
}

# kind_delete: deletes the cluster kind_cluster created, and no other: kind
# writes $WORK/kubeconfig only on a create that succeeded, so a cluster of the
# same name that was there before is left alone.
kind_delete() {
  [ -f "$WORK/kubeconfig" ] || return 0
  kind delete cluster --name "$CLUSTER" --kubeconfig "$WORK/kubeconfig" >/dev/null 2>&1
}

# kind_kept: for a cluster that stays after a run that removes WORK: says how
# to get a kubeconfig for it.
kind_kept() {
  [ -f "$WORK/kubeconfig" ] || [ -f "$WORK/kubeconfig.use" ] || return 0
  echo "kept cluster $CLUSTER; for its kubeconfig: kind export kubeconfig --name $CLUSTER --kubeconfig FILE"
}
