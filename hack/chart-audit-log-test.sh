#!/usr/bin/env bash
# Guard audit log in the chart (B216): guard.auditLog passes -audit-log so
# approvals, grants and quarantines changed in a cluster are in the
# tamper-evident log (docs/compliance.md#audit-log). One chain per pod: a
# volume holds /var/lib/cigua/audit/<pod name>, and on S3 the guard adds the
# pod name to the prefix itself. Off by default. Needs helm and python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
C=deploy/helm/cigua
PVC='guard.auditLog.volume={"persistentVolumeClaim":{"claimName":"cigua-audit"}}'
S3='s3://audit-bucket/cigua/prod?region=eu-west-1&retention=400'

# guard [helm args]: the rendered guard Deployment.
guard() {
  helm template t "$C" "$@" | python3 -I -c '
import sys
for d in sys.stdin.read().split("\n---\n"):
    if "\nkind: Deployment\n" in ("\n" + d) and "\n  name: cigua-guard\n" in d:
        print(d)'
}
# refused WANT [helm args]: the render fails with WANT in the error.
refused() {
  local want=$1 out
  shift
  ! out=$(helm template t "$C" "$@" 2>&1) && [[ $out == *"$want"* ]]
}

fail=0
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }
podname='- name: POD_NAME
              valueFrom: {fieldRef: {fieldPath: metadata.name}}'

g=$(guard)
check "off by default" '[[ $g != *"-audit-"* && $g != *"$podname"* && $g != *"name: audit"* && $g != *"fsGroup"* ]]'

echo "==> directory on a volume"
g=$(guard --set-json "$PVC")
check "each pod writes its own chain under the volume" '[[ $g == *"- \"-audit-log=/var/lib/cigua/audit/\$(POD_NAME)\""* && $g == *"$podname"* ]]'
check "the volume is mounted writable" '[[ $g == *"- {name: audit, mountPath: /var/lib/cigua/audit}"* && $g == *"claimName: cigua-audit"* ]]'
check "the volume is writable by the image user" '[[ $g == *"securityContext: {fsGroup: 65532}"* ]]'
check "no checkpoint key unless given" '[[ $g != *"-audit-key"* && $g != *"-rekor"* ]]'

echo "==> S3 Object Lock"
g=$(guard --set "guard.auditLog.location=$S3" --set guard.auditLog.credentialsSecret=cigua-audit-s3)
check "the location is passed as given (the guard adds the pod name)" '[[ $g == *"- \"-audit-log=$S3\""* && $g == *"$podname"* ]]'
check "AWS credentials come from the Secret" '[[ $g == *"name: AWS_ACCESS_KEY_ID"* && $g == *"{name: cigua-audit-s3, key: AWS_SECRET_ACCESS_KEY}"* && $g == *"key: AWS_SESSION_TOKEN, optional: true"* ]]'
check "no volume for S3" '[[ $g != *"name: audit,"* && $g != *"fsGroup"* ]]'

echo "==> signed checkpoints"
g=$(guard --set-json "$PVC" --set guard.auditLog.keySecret=cigua-audit-key --set guard.auditLog.rekor=https://rekor.sigstore.dev)
check "checkpoints are signed with the key from its Secret" '[[ $g == *"- -audit-key=/var/run/cigua/audit-key/key"* && $g == *"- -audit-checkpoint-every=5m"* && $g == *"secret: {secretName: cigua-audit-key}"* ]]'
check "and anchored in Rekor" '[[ $g == *"- -rekor=https://rekor.sigstore.dev"* ]]'

echo "==> refusals"
check "location and volume at once" 'refused "set location (s3://) or volume, not both" --set "guard.auditLog.location=$S3" --set guard.auditLog.credentialsSecret=x --set-json "$PVC"'
check "a directory location without a volume" 'refused "guard.auditLog.location must be s3://" --set guard.auditLog.location=/var/lib/audit'
check "S3 without credentials" 'refused "guard.auditLog.credentialsSecret" --set "guard.auditLog.location=$S3"'
check "a key without a log" 'refused "guard.auditLog.keySecret needs guard.auditLog.location or guard.auditLog.volume" --set guard.auditLog.keySecret=k'
check "Rekor without a key" 'refused "guard.auditLog.rekor needs guard.auditLog.keySecret" --set-json "$PVC" --set guard.auditLog.rekor=https://rekor.sigstore.dev'

[ $fail -eq 0 ] || { echo "==> chart audit log: FAIL"; exit 1; }
echo "==> chart audit log: PASS"
