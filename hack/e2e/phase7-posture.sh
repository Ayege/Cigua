#!/usr/bin/env bash
# Phase 7 exit criterion on kind: AIAsset inventory + PolicyReports from the
# operator's inventory loop, plus the CLI, AI-BOM and Falco rule validation.
# Needs a kind cluster with the PolicyReport CRD (installed by Kyverno);
# hack/e2e/phase3-admission.sh --keep creates one. The kubeconfig of the kind
# cluster CLUSTER is fetched into a temp dir; CTX=name uses that context of
# your own kubeconfig instead.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/e2e.sh"
. "$ROOT/hack/lib/chart.sh"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
CLUSTER=${CLUSTER:-cigua-e2e}
# A CTX of the caller's own is looked up in their kubeconfig.
own_ctx=${CTX:-}
CTX=${CTX:-kind-$CLUSTER}
NS=ai-demo
WORK=$(mktemp -d)
OP_PID=
cleanup() { [ -z "$OP_PID" ] || stop_pids "$OP_PID"; kubectl --context "$CTX" delete namespace "$NS" --wait=false >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
k() { kubectl --context "$CTX" "$@"; }
[ -n "$own_ctx" ] || kind_use

go build -o bin/cigua ./cmd/cigua
go build -o bin/cigua-operator ./cmd/cigua-operator
k get crd policyreports.wgpolicyk8s.io >/dev/null

log "deploy sample AI workloads"
k apply -f deploy/helm/cigua/crds >/dev/null
k create namespace "$NS" --dry-run=client -o yaml | k apply -f - >/dev/null
cat <<YAML | k apply -f - >/dev/null
apiVersion: apps/v1
kind: Deployment
metadata: {name: vllm, namespace: $NS}
spec:
  replicas: 0
  selector: {matchLabels: {app: vllm}}
  template:
    metadata: {labels: {app: vllm}}
    spec: {containers: [{name: vllm, image: "vllm/vllm-openai:v0.11.0"}]}
---
apiVersion: v1
kind: Service
metadata: {name: vllm, namespace: $NS}
spec: {type: LoadBalancer, selector: {app: vllm}, ports: [{port: 8000}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: planner, namespace: $NS}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: cigua-demo-planner-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: planner, namespace: $NS}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: planner, namespace: $NS}
spec:
  replicas: 0
  selector: {matchLabels: {app: planner}}
  template:
    metadata: {labels: {app: planner, cigua.dev/agent: "true"}}
    spec:
      serviceAccountName: planner
      containers: [{name: agent, image: "ghcr.io/acme/planner:1.0", securityContext: {privileged: true}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: github-mcp, namespace: $NS}
spec:
  replicas: 0
  selector: {matchLabels: {app: github-mcp}}
  template:
    metadata: {labels: {app: github-mcp}}
    spec:
      containers:
        - name: mcp
          image: "ghcr.io/github/github-mcp-server:latest"
          env: [{name: GITHUB_PERSONAL_ACCESS_TOKEN, value: "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: support, namespace: $NS}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: support-agent, namespace: $NS}
spec:
  replicas: 0
  selector: {matchLabels: {app: support}}
  template:
    metadata: {labels: {app: support, cigua.dev/agent: "true"}}
    spec:
      serviceAccountName: support
      containers: [{name: agent, image: "ghcr.io/acme/support-agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]
---
apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: support, namespace: $NS}
spec:
  agents: ["spiffe://cluster.local/ns/$NS/sa/support"]
  allow: [{server: "*", tool: "lookup_*"}]
YAML
log "CLI: cigua posture --cluster"
# AgentPolicies count only in the policy namespaces (ADR-0047, default
# cigua-system). This suite keeps its policy beside its workloads, so it
# names that namespace, and checks that without it the policy covers nobody.
bin/cigua posture --cluster > "$WORK/posture-default.txt" || true
check "an AgentPolicy outside the policy namespaces covers no agent" "grep CG-POS-010 '$WORK/posture-default.txt' | grep -q support"
bin/cigua posture --cluster --policy-namespaces "$NS" --policyreport "$WORK/pr.yaml" > "$WORK/posture.txt" || true
grep -E "^(critical|high|medium|low)" "$WORK/posture.txt" | grep -E "$NS|vllm|planner|github-mcp" | head -12
for id in CG-POS-001 CG-POS-003 CG-POS-004 CG-POS-006 CG-POS-009 CG-POS-010; do
  check "CLI finds $id" "grep -q $id '$WORK/posture.txt'"
done
check "support-agent (has AgentPolicy) is not flagged CG-POS-010" "! grep CG-POS-010 '$WORK/posture.txt' | grep -q support"

log "operator inventory loop -> AIAssets + PolicyReport"
bin/cigua-operator --metrics-bind-address=0 --health-probe-bind-address=0 --inventory-interval=15s --policy-namespaces="$NS" >"$WORK/op.log" 2>&1 &
OP_PID=$!
for _ in $(seq 40); do k -n "$NS" get policyreport cigua-ai-posture >/dev/null 2>&1 && break; sleep 3; done
k -n "$NS" get aiassets.cigua.dev -o custom-columns=KIND:.spec.kind,NAME:.spec.name,SOURCE:.spec.source --no-headers | sort
check "4 AIAssets in $NS" "[ \$(k -n $NS get aiassets.cigua.dev --no-headers | wc -l) -eq 4 ]"
check "PolicyReport cigua-ai-posture exists" "k -n $NS get policyreport cigua-ai-posture >/dev/null"
fails=$(k -n "$NS" get policyreport cigua-ai-posture -o jsonpath='{.summary.fail}')
echo "  PolicyReport summary.fail=$fails"
check "PolicyReport has failing results" "[ \"${fails:-0}\" -ge 6 ]"

log "AI-BOM and Falco rules"
bin/cigua bom --cluster > "$WORK/bom.json"
check "AI-BOM is CycloneDX 1.7" "grep -q '\"specVersion\": \"1.7\"' '$WORK/bom.json'"
check "Falco rules validate" "docker run --rm -v '$ROOT/deploy/falco:/t:ro' falcosecurity/falco:latest falco -V /etc/falco/falco_rules.yaml -V /t/cigua-ai-rules.yaml 2>&1 | grep -q 'cigua-ai-rules.yaml: Ok'"

k delete clusterrolebinding cigua-demo-planner-admin >/dev/null 2>&1 || true
[ $fail -eq 0 ] || { tail -20 "$WORK/op.log"; exit 1; }
log "Phase 7 exit criterion: PASS"
