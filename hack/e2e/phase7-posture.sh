#!/usr/bin/env bash
# Phase 7 exit criterion on kind: AIAsset inventory + PolicyReports from the
# operator's inventory loop, plus the CLI, AI-BOM and Falco rule validation.
# Needs a kind cluster with the PolicyReport CRD (installed by Kyverno);
# hack/e2e/phase3-admission.sh --keep creates one.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
CTX=${CTX:-kind-thureon-e2e}
NS=ai-demo
WORK=$(mktemp -d)
OP_PID=
cleanup() { [ -n "$OP_PID" ] && kill "$OP_PID" 2>/dev/null || true; kubectl --context "$CTX" delete namespace "$NS" --wait=false >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
k() { kubectl --context "$CTX" "$@"; }

go build -o bin/thureon ./cmd/thureon
go build -o bin/thureon-operator ./cmd/thureon-operator
k get crd policyreports.wgpolicyk8s.io >/dev/null

log "deploy sample AI workloads"
k apply -f deploy/helm/thureon/crds >/dev/null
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
metadata: {name: thureon-demo-planner-admin}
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
    metadata: {labels: {app: planner, thureon.dev/agent: "true"}}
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
    metadata: {labels: {app: support, thureon.dev/agent: "true"}}
    spec:
      serviceAccountName: support
      containers: [{name: agent, image: "ghcr.io/acme/support-agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]
---
apiVersion: thureon.dev/v1alpha1
kind: AgentPolicy
metadata: {name: support, namespace: $NS}
spec:
  agents: ["spiffe://cluster.local/ns/$NS/sa/support"]
  allow: [{server: "*", tool: "lookup_*"}]
YAML
fail=0
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }

log "CLI: thureon posture --cluster"
bin/thureon posture --cluster --policyreport "$WORK/pr.yaml" > "$WORK/posture.txt" || true
grep -E "^(critical|high|medium|low)" "$WORK/posture.txt" | grep -E "$NS|vllm|planner|github-mcp" | head -12
for id in TH-POS-001 TH-POS-003 TH-POS-004 TH-POS-006 TH-POS-009 TH-POS-010; do
  check "CLI finds $id" "grep -q $id '$WORK/posture.txt'"
done
check "support-agent (has AgentPolicy) is not flagged TH-POS-010" "! grep TH-POS-010 '$WORK/posture.txt' | grep -q support"

log "operator inventory loop -> AIAssets + PolicyReport"
bin/thureon-operator --metrics-bind-address=0 --health-probe-bind-address=0 --inventory-interval=15s >"$WORK/op.log" 2>&1 &
OP_PID=$!
for _ in $(seq 40); do k -n "$NS" get policyreport thureon-ai-posture >/dev/null 2>&1 && break; sleep 3; done
k -n "$NS" get aiassets.thureon.dev -o custom-columns=KIND:.spec.kind,NAME:.spec.name,SOURCE:.spec.source --no-headers | sort
check "4 AIAssets in $NS" "[ \$(k -n $NS get aiassets.thureon.dev --no-headers | wc -l) -eq 4 ]"
check "PolicyReport thureon-ai-posture exists" "k -n $NS get policyreport thureon-ai-posture >/dev/null"
fails=$(k -n "$NS" get policyreport thureon-ai-posture -o jsonpath='{.summary.fail}')
echo "  PolicyReport summary.fail=$fails"
check "PolicyReport has failing results" "[ \"${fails:-0}\" -ge 6 ]"

log "AI-BOM and Falco rules"
bin/thureon bom --cluster > "$WORK/bom.json"
check "AI-BOM is CycloneDX 1.7" "grep -q '\"specVersion\": \"1.7\"' '$WORK/bom.json'"
check "Falco rules validate" "docker run --rm -v '$ROOT/deploy/falco:/t:ro' falcosecurity/falco:latest falco -V /etc/falco/falco_rules.yaml -V /t/thureon-ai-rules.yaml 2>&1 | grep -q 'thureon-ai-rules.yaml: Ok'"

k delete clusterrolebinding thureon-demo-planner-admin >/dev/null 2>&1 || true
[ $fail -eq 0 ] || { tail -20 "$WORK/op.log"; exit 1; }
log "Phase 7 exit criterion: PASS"
