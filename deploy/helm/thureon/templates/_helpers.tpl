{{- define "thureon.labels" -}}
app.kubernetes.io/part-of: thureon
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "thureon.image" -}}
{{- $img := index . 0 -}}{{- $root := index . 1 -}}
{{- if $img.digest -}}{{ $img.repository }}@{{ $img.digest }}{{- else -}}
{{- if $root.Values.image.requireDigest -}}{{- fail (printf "image.requireDigest is set but %s has no digest" $img.repository) -}}{{- end -}}
{{ $img.repository }}:{{ $img.tag | default $root.Chart.AppVersion }}{{- end -}}
{{- end -}}

{{- define "thureon.securityContext" -}}
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: [ALL]}
  seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{/* Spread replicas of one workload across nodes (argument: its app name). */}}
{{- define "thureon.spread" -}}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector: {matchLabels: {app.kubernetes.io/name: {{ . }}}}
{{- end }}

{{/* SPIFFE ids allowed to request credentials from the broker (default: the guard). */}}
{{- define "thureon.brokerCallers" -}}
{{- if .Values.broker.allowedCallers -}}
{{ join "," .Values.broker.allowedCallers }}
{{- else -}}
spiffe://{{ .Values.operator.trustDomain }}/ns/{{ .Release.Namespace }}/sa/thureon-guard
{{- end -}}
{{- end }}
