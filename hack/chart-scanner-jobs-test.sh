#!/usr/bin/env bash
# Scanner Jobs (T256): off by default; worker.scannerJobs.enabled gives
# the worker its scanners, the -scanner-* flags and a Role limited to Jobs
# and pod logs in the scanner namespace, and the scanner pods a token-less
# account and NetworkPolicies with no ingress and no egress (DNS and the
# listed peers for endpoint scans). Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

img="ghcr.io/ayege/cigua-modelscan@sha256:$(printf 'a%.0s' {1..64})"
scanners="worker.scanners=[{\"name\":\"modelscan\",\"image\":\"$img\",\"kinds\":[\"model\"]}]"
on=(--set worker.scannerJobs.enabled=true --set-json "$scanners")
peer='worker.scannerJobs.endpointEgressTo=[{"namespaceSelector":{"matchLabels":{"team":"ai"}}}]'

worker=$(doc Deployment cigua-worker)
check "off by default: no scanner flags" '[[ $worker != *-scanner-namespace* && $worker != *-plugins=* ]]'
check "off by default: no scanner account, Role or NetworkPolicy" \
  '[ -z "$(doc ServiceAccount cigua-scanner)$(doc Role cigua-worker-scanner-jobs)$(doc NetworkPolicy cigua-scanners)" ]'
check "on without scanners: refused" 'refused "needs worker.scanners" --set worker.scannerJobs.enabled=true'

worker=$(doc Deployment cigua-worker "${on[@]}")
check "the worker runs its scanners as Jobs in the release namespace" \
  '[[ $worker == *"-plugins=/etc/cigua/plugins/plugins.yaml"* && $worker == *"-scanner-namespace=default"* && $worker == *"-scanner-max-jobs=4"* && $worker == *"configMap: {name: cigua-worker-plugins}"* ]]'
cm=$(doc ConfigMap cigua-worker-plugins "${on[@]}")
check "the plugins file names each scanner as kind Scanner" '[[ $cm == *"\"kind\":\"Scanner\""* && $cm == *"\"name\":\"modelscan\""* && $cm == *"$img"* ]]'
sa=$(doc ServiceAccount cigua-scanner "${on[@]}")
check "scanner pods' account mounts no token" '[[ $sa == *"automountServiceAccountToken: false"* ]]'
role=$(doc Role cigua-worker-scanner-jobs "${on[@]}")
check "the Role grants Jobs, pod lists and pod logs only" \
  '[[ $role == *"resources: [jobs]"*"verbs: [create, get, delete]"*"resources: [pods]"*"verbs: [list]"*"resources: [pods/log]"*"verbs: [get]"* ]] && [ "$(grep -c "resources:" <<<"$role")" = 3 ]'
rb=$(doc RoleBinding cigua-worker-scanner-jobs "${on[@]}")
check "bound to the worker" '[[ $rb == *"name: cigua-worker, namespace: default"* ]]'
np=$(doc NetworkPolicy cigua-scanners "${on[@]}")
check "scanner pods: no ingress, no egress" '[[ $np == *"policyTypes: [Ingress, Egress]"* && $np != *"ingress:"* && $np != *"egress:"* ]]'
check "no endpoint egress unless peers are listed" '[ -z "$(doc NetworkPolicy cigua-scanner-endpoints "${on[@]}")" ]'
ep=$(doc NetworkPolicy cigua-scanner-endpoints "${on[@]}" --set-json "$peer")
check "endpoint scans reach DNS and the listed peers" \
  '[[ $ep == *"cigua.dev/scanner-network: endpoint"* && $ep == *"port: 53"* && $ep == *"team: ai"* ]]'
check "the worker reaches the API server on 6443" '[[ $(doc NetworkPolicy cigua-worker "${on[@]}") == *"port: 6443"* && $(doc NetworkPolicy cigua-worker) != *"port: 6443"* ]]'
other=(--set worker.scannerJobs.namespace=scans --set worker.scannerJobs.maxJobs=2)
check "another scanner namespace holds the account, the Role and the policies" \
  '[[ $(doc ServiceAccount cigua-scanner "${on[@]}" "${other[@]}") == *"namespace: scans"* && $(doc Role cigua-worker-scanner-jobs "${on[@]}" "${other[@]}") == *"namespace: scans"* && $(doc NetworkPolicy cigua-scanners "${on[@]}" "${other[@]}") == *"namespace: scans"* ]]'
check "the worker names it and the cap" \
  '[[ $(doc Deployment cigua-worker "${on[@]}" "${other[@]}") == *"-scanner-namespace=scans"*"-scanner-max-jobs=2"* ]]'
# The worker reads its scanners at start.
tmpl() { doc Deployment cigua-worker "$@" | sed -n '/^  template:/,$p'; }
check "a changed scanner list rolls the worker" '[ "$(tmpl "${on[@]}")" != "$(tmpl "${on[@]}" --set "worker.scanners[0].timeoutSeconds=60")" ]'
check "an unchanged one does not" '[ "$(tmpl "${on[@]}")" = "$(tmpl "${on[@]}" --set worker.replicas=2)" ]'
[ $fail -eq 0 ] || { echo "==> chart scanner Jobs: FAIL"; exit 1; }
echo "==> chart scanner Jobs: PASS"
