#!/usr/bin/env bash
# ml-detectors in the chart: off by default with a warning in the
# install notes that nothing detects injection or personal data; with
# mlDetectors.enabled its Deployment carries the plugin label (no egress), serves mTLS as
# its own service account, and the guard registers it under the port the image
# listens on. The image's default models are the detector's, each pinned by
# revision and SHA-256. Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
notes_chart "$tmp"
on=(--set mlDetectors.enabled=true)
D=plugins/ml-detectors/Dockerfile

check "off by default" '[[ -z $(doc Deployment cigua-ml-detectors) && $(doc ConfigMap cigua-guard-plugins) != *ml-detectors* ]]'
check "a default install warns that nothing detects injection or personal data" '[[ $(notes) == *"nothing in this install detects prompt injection"* ]]'
check "no warning with mlDetectors.enabled" '[[ $(notes "${on[@]}") != *"nothing in this install detects"* ]]'
check "with it on, a warning that a long prompt outlasts the default time limit" '[[ $(notes "${on[@]}") == *"waits 1000 ms for a detector and then lets the"* ]]'
check "no such warning with a longer limit, with PROMPT closed or with it off" '[[ $(notes "${on[@]}" --set defaultProfile.spec.detectorTimeoutMs=20000)$(notes "${on[@]}" --set defaultProfile.spec.failureModes.PROMPT=closed)$(notes) != *"for a detector and then lets"* ]]'
check "no warning with a detector of your own" '[[ $(notes --set-json "guard.detectors=[{\"name\":\"mine\",\"endpoint\":\"mine:1\"}]") != *"nothing in this install detects"* ]]'
d=$(doc Deployment cigua-ml-detectors "${on[@]}")
p=$(doc ConfigMap cigua-guard-plugins "${on[@]}")
check "the guard registers it, over mTLS, as its service account" '[[ $p == *"name: ml-detectors, kind: Detector, endpoint: \"cigua-ml-detectors:50062\", tls: true, identity: [\"spiffe://"*"/sa/cigua-ml-detectors\"]"* ]]'
check "it serves mTLS and carries the plugin label" '[[ $d == *"serviceAccountName: cigua-ml-detectors"* && $d == *"name: CIGUA_TLS_KEY"* && $d == *"cigua.dev/plugin: detector"* ]]'
check "read-only root, a writable /tmp" '[[ $d == *"readOnlyRootFilesystem: true"* && $d == *"mountPath: /tmp"* ]]'
check "it may request its certificate" '[[ $(doc RoleBinding cigua-svid "${on[@]}") == *"name: cigua-ml-detectors,"* ]]'
check "without mTLS it has no certificate" '[[ $(doc Deployment cigua-ml-detectors "${on[@]}" --set plugins.tls=false) != *CIGUA_TLS* ]]'
check "a second registration under the name is refused" 'refused "remove it from guard.detectors" "${on[@]}" --set-json "guard.detectors=[{\"name\":\"ml-detectors\",\"endpoint\":\"x:1\"}]"'
port=$(sed -n 's/^EXPOSE //p' $D)
check "the image listens on the chart's port" '[[ $port == 50062 && $d == *"containerPort: $port"* && $(tail -1 $D) == *":$port\""* ]]'
check "every download is pinned by hash and revision" '[[ $(grep -c "^ADD" $D) -gt 0 && $(grep "^ADD" $D | grep -cvE -- "--checksum=sha256:[0-9a-f]{64} https://huggingface.co/[^ ]+/resolve/[0-9a-f]{40}/") == 0 ]]'
models=$(python3 -I - <<'E2'
import ast
tree = ast.parse(open("plugins/ml-detectors/detector.py", encoding="utf-8").read())
want = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign) and n.targets[0].id == "DEFAULT_MODELS")
adds = [l for l in open("plugins/ml-detectors/Dockerfile", encoding="utf-8") if l.startswith("ADD")]
for k, m in want.items():
    has = any(f"huggingface.co/{m}/resolve/" in l and l.rstrip().endswith("/model.safetensors") for l in adds)
    if has != (k != "CIGUA_MODEL_MT"):  # the opt-in translation model is mounted, not shipped
        print(k, m)
E2
)
check "the image holds the weights of every default model" '[[ -z $models ]]'
[ $fail -eq 0 ] || { echo "==> chart ml-detectors: FAIL"; exit 1; }
echo "==> chart ml-detectors: PASS"
