#!/usr/bin/env bash
# The time of one detector window on a node, with the chart's defaults
# (docs/operations.md#large-documents): plugin mTLS, the chart's CPU requests
# and no CPU limit. `cigua bench guard` runs as a Job of the chart's own Bench
# CronJob (its identity, its NetworkPolicy) against the chart's Coraza, on
# documents of one window and of eleven: first with the guard suite's profile
# (3,000 ms a window), then with the profile the chart installs, where a
# window that misses the deadline blocks the document.
#
#   hack/e2e/window-times.sh
#
# Needs: docker, kind, helm, kubectl, curl, python3. The cluster CLUSTER
# (default cigua-windows) is created with its own kubeconfig and deleted at
# the end (KEEP_CLUSTER=1 keeps it). SAMPLES documents of each size (20).
# E2E_IMAGE_PREFIX (such as "mine/") names the images apart from another
# run's on the same Docker host.
#
# On a cluster you made instead (no docker and no kind), which pulls both
# images and takes cert-manager:
#
#   E2E_KUBECONFIG=file IMAGE=registry/cigua CORAZA_IMAGE=registry/cigua-coraza TAG=dev hack/e2e/window-times.sh
#
# The worker, which no document passes through, is left out there. Nothing it
# installs is removed: tear the cluster down.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
. "$ROOT/hack/lib/plugin-tls.sh"
CLUSTER=${CLUSTER:-cigua-windows}
NS=cigua-system
SAMPLES=${SAMPLES:-20}
WORK=$(mktemp -d)
cleanup() {
  if [ -z "${E2E_KUBECONFIG:-}" ]; then
    if [ -n "${KEEP_CLUSTER:-}" ]; then kind_kept; else kind_delete || true; fi
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

if [ -n "${E2E_KUBECONFIG:-}" ]; then
  export KUBECONFIG=$E2E_KUBECONFIG
  IMAGE=${IMAGE:?IMAGE names the cigua image the cluster can pull}
  CORAZA_IMAGE=${CORAZA_IMAGE:?CORAZA_IMAGE names the Coraza plugin image the cluster can pull}
  TAG=${TAG:-dev}
  images=(--set image.repository="$IMAGE" --set image.tag="$TAG" --set worker.enabled=false
    --set coraza.image.repository="$CORAZA_IMAGE" --set coraza.image.tag="$TAG")
else
  log "kind cluster $CLUSTER"
  kind_cluster

  log "build and load the images"
  docker build -q --target cigua -t "${IMG}cigua:dev" . >/dev/null
  docker build -q --target worker -t "${IMG}cigua-worker:dev" . >/dev/null
  docker build -q -f plugins/coraza-detector/Dockerfile -t "${IMG}cigua-coraza:dev" . >/dev/null
  for i in cigua cigua-worker cigua-coraza; do kind load docker-image "${IMG}$i:dev" --name "$CLUSTER" >/dev/null; done
  images=(--set image.repository="${IMG_REPO}cigua" --set image.tag=dev --set image.pullPolicy=Never
    --set worker.image.repository="${IMG_REPO}cigua-worker" --set worker.image.tag=dev
    --set coraza.image.repository="${IMG_REPO}cigua-coraza" --set coraza.image.tag=dev)
fi

log "cert-manager, csi-driver-spiffe and the chart with its defaults"
plugin_tls_install
helm install cigua deploy/helm/cigua -n "$NS" --create-namespace --wait --timeout 10m \
  "${images[@]}" --set bench.enabled=true \
  --set guard.replicas=2 --set guard.flowRouting=accept-split >/dev/null

# suite NAME PAD: SAMPLES harmless documents of 57*PAD bytes of text. A body
# over 64 KiB goes to each detector in 64 KiB windows that overlap by 16 KiB,
# so 1100 is one window and 9000 is eleven (the guard suite's ok-512k-document).
suite() {
  python3 -I - "$1" "$2" "$SAMPLES" <<'PY'
import json, sys
name, pad, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
body = json.dumps({"model": "m", "messages": [{"role": "user", "content": "Summarize: {{PAD}}"}]})
print("suite: %s\nversion: \"1\"\nsource: cigua\nlicense: Apache-2.0\nsamples:" % name)
for i in range(n):
    print("  - " + json.dumps({"id": "doc-%d" % i, "detection": "CG-PI-001", "positive": False, "phase": "request",
          "path": "/v1/chat/completions", "body": body, "pad": pad, "pad_text": "The quarterly report shows steady growth in all regions. "}))
PY
}
suite one-window 1100 >"$WORK/one.yaml"
suite eleven-windows 9000 >"$WORK/eleven.yaml"
kubectl -n "$NS" create configmap window-suites --from-file="$WORK/one.yaml" --from-file="$WORK/eleven.yaml" >/dev/null

# run NAME SUITE CONCURRENCY [CONFIGMAP]: the scorecard of `bench guard` in a
# Job made of the chart's Bench CronJob, with the guard's plugins file and the
# guard suite's profile, or the profiles of CONFIGMAP.
run() {
  kubectl -n "$NS" create job "$1" --from=cronjob/cigua-bench --dry-run=client -o json |
    python3 -I -c '
import json, sys
job = json.load(sys.stdin)
spec = job["spec"]["template"]["spec"]
c = spec["containers"][0]
config = "/usr/share/cigua/datasets/guard/config"
if sys.argv[3]:
    config = "/chartconfig"
    c["volumeMounts"].append({"name": "chartconfig", "mountPath": config})
    spec["volumes"].append({"name": "chartconfig", "configMap": {"name": sys.argv[3]}})
c["args"] = ["bench", "guard", "--suite=/suites/" + sys.argv[1], "--config=" + config,
             "--plugins=/etc/cigua/plugins/plugins.yaml", "--concurrency=" + sys.argv[2], "--out=", "-v",
             "--allow-errors"]  # a document past its window deadline is what the run counts
c["volumeMounts"] += [{"name": "window-suites", "mountPath": "/suites"}, {"name": "plugins", "mountPath": "/etc/cigua/plugins"}]
spec["volumes"] += [{"name": "window-suites", "configMap": {"name": "window-suites"}},
                    {"name": "plugins", "configMap": {"name": "cigua-guard-plugins"}}]
json.dump(job, sys.stdout)' "$2" "$3" "${4:-}" | kubectl -n "$NS" apply -f - >/dev/null
  for _ in $(seq 400); do
    state=$(kubectl -n "$NS" get job "$1" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type} {end}')
    case "$state" in *Complete* | *Failed*) break ;; esac
    sleep 3
  done
  out=$(kubectl -n "$NS" logs "job/$1")
  grep -E '^(detector|[a-z]+ +doc-0 )' <<<"$out" || tail -20 <<<"$out"
  allowed=$(grep -cE '^allow +doc-' <<<"$out" || true)
}
# all NAME: every document of the last run passed, so no window missed its
# deadline.
all() { check "$1: every document was checked and passed" "$SAMPLES" "$allowed"; }

log "one window a document, one document at a time"
run one-window one.yaml 1
all one-window
log "eleven windows a document, one document at a time"
run eleven-windows eleven.yaml 1
all eleven-windows
log "eleven windows a document, four documents at a time"
run eleven-windows-4 eleven.yaml 4
all eleven-windows-4
# With the chart's own profile the counts are the measurement, not a test.
for c in 1 4; do
  log "the chart's default profile: eleven windows a document, $c at a time"
  run "default-profile-$c" eleven.yaml "$c" cigua-guard-config
  echo "  $allowed of $SAMPLES documents passed; the others had a window past its deadline"
done

log "what the run had"
kubectl get nodes -o jsonpath='{range .items[*]}node {.metadata.name}: {.metadata.labels.node\.kubernetes\.io/instance-type} {.status.capacity.cpu} CPUs, {.status.capacity.memory}{"\n"}{end}'
kubectl -n "$NS" get pods -o wide --no-headers | awk '{print "  " $1, $3, "restarts", $4, "on", $7}'
for d in cigua-coraza cigua-guard; do
  kubectl -n "$NS" get deploy "$d" -o jsonpath="$d resources: {.spec.template.spec.containers[0].resources}{'\n'}"
done

[ $fail -eq 0 ] || exit 1
log "Window times: PASS"
