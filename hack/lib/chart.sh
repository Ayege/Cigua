# Shared helpers for scripts that use the Cigua chart: the hack/chart-*-test.sh
# scripts, which render it with helm template and match the output, and the
# e2e scripts that install it on kind from images built here (upgrade.sh,
# components.sh); other e2e scripts source it for its check. Source it from the repository root; it sets C (the chart)
# and fail, and defines functions only. doc needs python3; chart_images and
# rolled_out need CLUSTER (the kind cluster) and NS (the release namespace).
C=deploy/helm/cigua
fail=0

# helm: the chart refuses two guards with no flow store chosen (ADR-0041), and
# its defaults are two guards. The scripts that test something else render and
# install them accepting per-replica state; their own --set comes after and
# wins. chart-flow-store-test.sh, which tests the refusal, unsets this.
helm() {
  if [ "${1:-}" = template ]; then
    shift
    command helm template --set guard.flowRouting=accept-split "$@"
  else
    command helm "$@"
  fi
}

# check NAME EXPR: evaluates EXPR and prints PASS or FAIL; a FAIL sets fail=1.
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }

# doc KIND NAME [helm args]: the first rendered object of KIND named NAME, or
# nothing. It renders in the namespace NS (default: default).
doc() {
  local kind=$1 name=$2
  shift 2
  helm template t "$C" -n "${NS:-default}" "$@" | python3 -I -c '
import sys
kind, name = sys.argv[1], sys.argv[2]
for d in sys.stdin.read().split("\n---\n"):
    if ("\nkind: %s\n" % kind) in ("\n" + d) and ("\n  name: %s\n" % name) in d:
        print(d)
        break' "$kind" "$name"
}

# notes_chart DIR copies the chart to DIR/c with a template that renders
# NOTES.txt through a define, since helm template does not render NOTES.txt;
# notes then renders it. DIR is the caller's to remove.
notes_chart() {
  cp -R "$C" "$1/c"
  { echo '{{- define "cigua.notesTest" -}}'; cat "$C/templates/NOTES.txt"; echo '{{- end }}'; } >"$1/c/templates/_notes_test.tpl"
  echo 'notes: {{ include "cigua.notesTest" . | toJson }}' >"$1/c/templates/notes-test.yaml"
  NOTES_CHART=$1/c
}

# notes [helm args]: the install notes, as JSON, from the notes_chart copy,
# rendered in the namespace NS (default: default).
notes() { helm template t "$NOTES_CHART" -n "${NS:-default}" --show-only templates/notes-test.yaml "$@"; }

# refused WANT [helm args]: the render fails with WANT in the error.
refused() {
  local want=$1 out
  shift
  ! out=$(helm template t "$C" "$@" 2>&1) && [[ $out == *"$want"* ]]
}

# chart_values TAG prints the helm flags for the images chart_images tagged
# TAG. plugins.tls=false: the kind cluster has no cert-manager or
# csi-driver-spiffe (ADR-0046 decision 1, development opt-out); a base chart
# without the key ignores it.
chart_values() {
  local repo=docker.io/${E2E_IMAGE_PREFIX:-library/}
  echo --set image.repository="${repo}cigua" --set image.tag="$1" --set image.pullPolicy=Never \
    --set worker.image.repository="${repo}cigua-worker" --set worker.image.tag="$1" \
    --set coraza.image.repository="${repo}cigua-coraza" --set coraza.image.tag="$1" \
    --set plugins.tls=false --set guard.flowRouting=accept-split
}

# chart_images DIR TAG builds the images of the source tree DIR as TAG and
# loads them into the kind cluster CLUSTER. E2E_IMAGE_PREFIX names them apart,
# as in e2e.sh.
chart_images() {
  local img=${E2E_IMAGE_PREFIX:-}
  docker build -q --target cigua -t "${img}cigua:$2" "$1" >/dev/null
  docker build -q --target worker -t "${img}cigua-worker:$2" "$1" >/dev/null
  docker build -q -f "$1/plugins/coraza-detector/Dockerfile" -t "${img}cigua-coraza:$2" "$1" >/dev/null
  for i in cigua cigua-worker cigua-coraza; do kind load docker-image "${img}$i:$2" --name "$CLUSTER" >/dev/null; done
}

# rolled_out succeeds when every Deployment in NS has rolled out.
rolled_out() { for d in $(kubectl -n "$NS" get deploy -o name); do kubectl -n "$NS" rollout status "$d" --timeout=180s >/dev/null || return 1; done; }
