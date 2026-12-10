#!/usr/bin/env bash
# Install the Cigua chart on kind from images built here: what upgrade.sh
# and components.sh share. Source it; set CLUSTER (the kind cluster) and NS
# (the release namespace) first.

# chart_values TAG prints the helm flags for the images tagged TAG.
# plugins.tls=false: the kind cluster has no cert-manager or csi-driver-spiffe
# (ADR-0046 decision 1, development opt-out); a base chart without the key
# ignores it.
chart_values() {
  echo --set image.repository=docker.io/library/cigua --set image.tag="$1" --set image.pullPolicy=Never \
    --set worker.image.repository=docker.io/library/cigua-worker --set worker.image.tag="$1" \
    --set coraza.image.repository=docker.io/library/cigua-coraza --set coraza.image.tag="$1" \
    --set plugins.tls=false
}

# chart_images DIR TAG builds the images of the source tree DIR as TAG and
# loads them into the kind cluster.
chart_images() {
  docker build -q --target cigua -t "cigua:$2" "$1" >/dev/null
  docker build -q --target worker -t "cigua-worker:$2" "$1" >/dev/null
  docker build -q -f "$1/plugins/coraza-detector/Dockerfile" -t "cigua-coraza:$2" "$1" >/dev/null
  for i in cigua cigua-worker cigua-coraza; do kind load docker-image "$i:$2" --name "$CLUSTER" >/dev/null; done
}

# rolled_out succeeds when every Deployment in NS has rolled out.
rolled_out() { for d in $(kubectl -n "$NS" get deploy -o name); do kubectl -n "$NS" rollout status "$d" --timeout=180s >/dev/null || return 1; done; }
