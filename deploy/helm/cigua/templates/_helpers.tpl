{{- define "cigua.labels" -}}
app.kubernetes.io/part-of: cigua
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "cigua.image" -}}
{{- $img := index . 0 -}}{{- $root := index . 1 -}}
{{- if $img.digest -}}{{ $img.repository }}@{{ $img.digest }}{{- else -}}
{{- if $root.Values.image.requireDigest -}}{{- fail (printf "image.requireDigest is set but %s has no digest" $img.repository) -}}{{- end -}}
{{ $img.repository }}:{{ $img.tag | default $root.Chart.AppVersion }}{{- end -}}
{{- end -}}

{{- define "cigua.securityContext" -}}
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: [ALL]}
  seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{/* Spread replicas of one workload across nodes (argument: its app name). */}}
{{- define "cigua.spread" -}}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector: {matchLabels: {app.kubernetes.io/name: {{ . }}}}
{{- end }}

{{/* SPIFFE ids allowed to request credentials from the broker (default: the guard). */}}
{{- define "cigua.brokerCallers" -}}
{{- if .Values.broker.allowedCallers -}}
{{ join "," .Values.broker.allowedCallers }}
{{- else -}}
spiffe://{{ .Values.operator.trustDomain }}/ns/{{ .Release.Namespace }}/sa/cigua-guard
{{- end -}}
{{- end }}

{{/*
The policy namespaces (ADR-0047), comma-separated: operator.policyNamespaces
(a list, or a comma-separated string), else the release namespace. The
operator and the console read the four policy kinds from these only (B217).
*/}}
{{- define "cigua.policyNamespaces" -}}
{{- $ns := .Values.operator.policyNamespaces | default (list .Release.Namespace) -}}
{{- if kindIs "string" $ns }}{{ $ns = splitList "," $ns }}{{ end -}}
{{- $out := list -}}
{{- range $ns }}{{ $t := trim (toString .) }}{{ if $t }}{{ $out = append $out $t }}{{ end }}{{ end -}}
{{- join "," (($out | default (list .Release.Namespace)) | uniq) -}}
{{- end }}

{{/*
cigua.policyReader renders, in each policy namespace, a Role that reads the
four policy kinds and a RoleBinding for one service account (B217), so no
ClusterRole grants them. Each namespace must exist before the install.
Arguments: root (.), name (the service account; the Role is name-policies)
and verbs.
*/}}
{{- define "cigua.policyReader" -}}
{{- range $ns := splitList "," (include "cigua.policyNamespaces" $.root) }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: {{ $.name }}-policies
  namespace: {{ $ns }}
  labels: {{- include "cigua.labels" $.root | nindent 4 }}
rules:
  - apiGroups: [cigua.dev]
    resources: [securityprofiles, gatewaypolicies, agentpolicies, agentquarantines]
    verbs: [{{ join ", " $.verbs }}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: {{ $.name }}-policies
  namespace: {{ $ns }}
  labels: {{- include "cigua.labels" $.root | nindent 4 }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: {{ $.name }}-policies}
subjects: [{kind: ServiceAccount, name: {{ $.name }}, namespace: {{ $.root.Release.Namespace }}}]
{{- end }}
{{- end }}

{{/* The shared threat-intel volume (worker writes, guard reads). */}}
{{- define "cigua.intelVolume" -}}
- name: intel
  persistentVolumeClaim: {claimName: {{ .Values.intel.persistence.existingClaim | default "cigua-intel" }}}
{{- end }}

{{/*
cigua.crdServes stops the render when an installed CRD does not serve the
version the operator reads (ADR-0038). Helm installs crds/ once and never
upgrades them, so "helm upgrade" over older CRDs would roll out an operator
that cannot list its objects. Arguments: crd (the installed object; empty when
it is not installed or the render has no cluster) and version.
*/}}
{{- define "cigua.crdServes" -}}
{{- if .crd -}}
{{- $served := false -}}
{{- range (dig "spec" "versions" (list) .crd) -}}
{{- if and (eq .name $.version) .served -}}{{- $served = true -}}{{- end -}}
{{- end -}}
{{- if not $served -}}
{{- fail (printf "the installed cigua.dev CRDs do not serve %s. Apply the CRDs before upgrading: kubectl apply --server-side --force-conflicts -f deploy/helm/cigua/crds (docs/compatibility.md)" .version) -}}
{{- end -}}
{{- end -}}
{{- end -}}
