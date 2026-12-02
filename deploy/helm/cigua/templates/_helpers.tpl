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

{{/* The shared threat-intel volume (worker writes, guard reads). */}}
{{- define "cigua.intelVolume" -}}
- name: intel
  persistentVolumeClaim: {claimName: {{ .Values.intel.persistence.existingClaim | default "cigua-intel" }}}
{{- end }}
