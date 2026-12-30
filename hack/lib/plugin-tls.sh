# Shared helper for e2e scripts that run the chart with its default plugin
# mTLS (ADR-0046). Source it; it defines versions and functions. Needs helm,
# kubectl, curl, python3 and a cluster in the current kubectl context.
CERT_MANAGER_VERSION=${CERT_MANAGER_VERSION:-v1.22.0}
CSI_DRIVER_SPIFFE_VERSION=${CSI_DRIVER_SPIFFE_VERSION:-v0.16.0}
# The demo issuer docs/install.md names, at the same commit.
CSI_DRIVER_SPIFFE_ISSUER=https://raw.githubusercontent.com/cert-manager/csi-driver-spiffe/ed646ccf28b1ecdf63f628bf16f1d350a9b850c1/deploy/example/clusterissuer.yaml

# plugin_tls_install [TRUST-DOMAIN] follows docs/install.md, "Plugin mTLS":
# cert-manager with its approver off, a CA ClusterIssuer whose own request is
# approved by hand, and csi-driver-spiffe with its CA bundle.
plugin_tls_install() {
  local cr=""
  helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager --version "$CERT_MANAGER_VERSION" \
    -n cert-manager --create-namespace --wait --timeout 10m --set crds.enabled=true --set disableAutoApproval=true >/dev/null
  curl -fsSL "$CSI_DRIVER_SPIFFE_ISSUER" | kubectl apply -f - >/dev/null
  for _ in $(seq 60); do
    cr=$(kubectl -n cert-manager get certificaterequests -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
    [ -n "$cr" ] && break
    sleep 2
  done
  [ -n "$cr" ] || { echo "cert-manager made no CertificateRequest for the CA" >&2; return 1; }
  # What `cmctl approve` does, once: cert-manager refuses to change it later.
  [ -n "$(kubectl -n cert-manager get certificaterequest "$cr" -o jsonpath='{.status.conditions[?(@.type=="Approved")].status}')" ] ||
    kubectl -n cert-manager patch certificaterequest "$cr" --subresource=status --type=merge \
      -p "{\"status\":{\"conditions\":[{\"type\":\"Approved\",\"status\":\"True\",\"reason\":\"e2e\",\"message\":\"approved by the e2e\",\"lastTransitionTime\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}]}}" >/dev/null
  kubectl wait --for=condition=Ready clusterissuer/csi-driver-spiffe-ca --timeout=180s >/dev/null
  helm upgrade --install cert-manager-csi-driver-spiffe oci://quay.io/jetstack/charts/cert-manager-csi-driver-spiffe \
    --version "$CSI_DRIVER_SPIFFE_VERSION" -n cert-manager --wait --timeout 10m \
    --set "app.trustDomain=${1:-cluster.local}" \
    --set app.issuer.name=csi-driver-spiffe-ca --set app.issuer.kind=ClusterIssuer --set app.issuer.group=cert-manager.io \
    --set "app.driver.volumes[0].name=root-cas" \
    --set "app.driver.volumes[0].secret.secretName=csi-driver-spiffe-ca" \
    --set "app.driver.volumeMounts[0].name=root-cas" \
    --set "app.driver.volumeMounts[0].mountPath=/var/run/secrets/cert-manager-csi-driver-spiffe" \
    --set "app.driver.sourceCABundle=/var/run/secrets/cert-manager-csi-driver-spiffe/ca.crt" >/dev/null
}

# policyreport_crds_install applies the PolicyReport CRDs, which come with
# Kyverno, from its chart, without Kyverno.
policyreport_crds_install() {
  helm template kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "${KYVERNO_CHART_VERSION:-3.10.0}" |
    python3 -I -c '
import sys
for d in sys.stdin.read().split("\n---\n"):
    if "\nkind: CustomResourceDefinition\n" in "\n" + d and "policyreports.wgpolicyk8s.io\n" in d:
        print("---\n" + d)' | kubectl apply --server-side -f - >/dev/null
}
