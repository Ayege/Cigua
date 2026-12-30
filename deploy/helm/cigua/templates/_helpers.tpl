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
operator and the console read the four policy kinds and ResponsePlaybooks
from these only (B217).
*/}}
{{- define "cigua.policyNamespaces" -}}
{{- include "cigua.namespaceList" (dict "root" . "list" .Values.operator.policyNamespaces) -}}
{{- end }}

{{/*
The campaign namespaces (ADR-0051), comma-separated, read like the policy
namespaces: operator.campaignNamespaces, else the release namespace.
RedTeamCampaigns run only there; the operator gets Workflows there by a Role.
*/}}
{{- define "cigua.campaignNamespaces" -}}
{{- include "cigua.namespaceList" (dict "root" . "list" .Values.operator.campaignNamespaces) -}}
{{- end }}

{{/* A namespace list value (a list, or a comma-separated string), trimmed, without repeats; empty: the release namespace. Arguments: root, list. */}}
{{- define "cigua.namespaceList" -}}
{{- $ns := .list | default (list .root.Release.Namespace) -}}
{{- if kindIs "string" $ns }}{{ $ns = splitList "," $ns }}{{ end -}}
{{- $out := list -}}
{{- range $ns }}{{ $t := trim (toString .) }}{{ if $t }}{{ $out = append $out $t }}{{ end }}{{ end -}}
{{- join "," (($out | default (list .root.Release.Namespace)) | uniq) -}}
{{- end }}

{{/*
The images a campaign's spec.image may name (ADR-0051), comma-separated:
operator.campaignImages (a list, or a comma-separated string), else the
chart's image by digest (image.repository@image.digest), else, while the
chart has no digest, image.repository: spec.image must still be in digest
form, which the CRD and the operator require.
*/}}
{{- define "cigua.campaignImages" -}}
{{- $l := .Values.operator.campaignImages | default list -}}
{{- if kindIs "string" $l }}{{ $l = splitList "," $l }}{{ end -}}
{{- $out := list -}}
{{- range $l }}{{ $t := trim (toString .) }}{{ if $t }}{{ $out = append $out $t }}{{ end }}{{ end -}}
{{- if not $out -}}
{{- if .Values.image.digest }}{{ $out = list (printf "%s@%s" .Values.image.repository .Values.image.digest) }}{{ else }}{{ $out = list .Values.image.repository }}{{ end -}}
{{- end -}}
{{- join "," ($out | uniq) -}}
{{- end }}

{{/*
cigua.policyReader renders, in each policy namespace, a Role that reads the
five kinds rendered into the guard config (the four policy kinds and
ResponsePlaybooks) and a RoleBinding for one service account (B217), so no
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
    resources: [securityprofiles, gatewaypolicies, agentpolicies, agentquarantines, responseplaybooks]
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

{{/*
Plugin mTLS (ADR-0046 decision 1). Each workload that reaches a plugin, and
each plugin, mounts its certificate at /var/run/cigua/plugin-svid from
plugins.svid.volume, or from plugins.overrides.<service account>.volume.
Its identity is the SPIFFE id of its service account, which
csi-driver-spiffe writes into the X.509-SVID, or the override's identity.
*/}}
{{- define "cigua.pluginSVIDDir" -}}/var/run/cigua/plugin-svid{{- end -}}

{{/* The identities one service account presents (a list). Arguments: root, sa. */}}
{{- define "cigua.svidIdentities" -}}
{{- $ov := index (.root.Values.plugins.overrides | default dict) .sa | default dict -}}
{{- $ids := $ov.identity | default (list (printf "spiffe://%s/ns/%s/sa/%s" .root.Values.operator.trustDomain .root.Release.Namespace .sa)) -}}
{{- if kindIs "string" $ids }}{{ $ids = list $ids }}{{ end -}}
{{- toJson $ids -}}
{{- end -}}

{{/* The volume one service account's certificate comes from. Arguments: root, sa. */}}
{{- define "cigua.svidVolumeSource" -}}
{{- $ov := index (.root.Values.plugins.overrides | default dict) .sa | default dict -}}
{{- toYaml ($ov.volume | default .root.Values.plugins.svid.volume) -}}
{{- end -}}

{{/* Whether that volume is csi-driver-spiffe's ("true" or ""). Arguments: root, sa. */}}
{{- define "cigua.svidUsesCSI" -}}
{{- $ov := index (.root.Values.plugins.overrides | default dict) .sa | default dict -}}
{{- $v := $ov.volume | default .root.Values.plugins.svid.volume -}}
{{- if eq (dig "csi" "driver" "" $v) "spiffe.csi.cert-manager.io" }}true{{ end -}}
{{- end -}}

{{/* The plugin-svid volume of a pod. Arguments: root, sa. */}}
{{- define "cigua.svidVolume" -}}
- name: plugin-svid
  {{- include "cigua.svidVolumeSource" . | nindent 2 }}
{{- end -}}

{{/* Its mount. */}}
{{- define "cigua.svidMount" -}}
- {name: plugin-svid, mountPath: {{ include "cigua.pluginSVIDDir" . }}, readOnly: true}
{{- end -}}

{{/* The certificate files in the mount, as a plugins-file tls block. */}}
{{- define "cigua.svidFiles" -}}
{{- $d := include "cigua.pluginSVIDDir" . -}}
{{- $f := .Values.plugins.svid.files -}}
{cert: {{ $d }}/{{ $f.cert }}, key: {{ $d }}/{{ $f.key }}, bundle: {{ $d }}/{{ $f.bundle }}}
{{- end -}}

{{/* The Service (and so service account) name in a plugin endpoint "host:port". */}}
{{- define "cigua.endpointService" -}}
{{- first (splitList "." (first (splitList ":" (trimPrefix "dns:///" .)))) -}}
{{- end -}}

{{/*
How a caller reaches one plugin, as plugins-file fields: tls: true with the
identity to pin (the entry's identity, else the identity of the service
account named like the endpoint's Service), or plaintext: true with
plugins.tls=false or the entry's plaintext: true. Arguments: root, endpoint,
identity (optional list), plaintext (optional bool).
*/}}
{{- define "cigua.pluginTransport" -}}
{{- if and .root.Values.plugins.tls (not .plaintext) -}}
tls: true, identity: {{ include "cigua.pluginTransportIdentity" . }}
{{- else -}}
plaintext: true
{{- end -}}
{{- end -}}

{{/* The identities to pin for one plugin, as a JSON list. Arguments: root, endpoint, identity. */}}
{{- define "cigua.pluginTransportIdentity" -}}
{{- $ids := .identity -}}
{{- if kindIs "string" $ids }}{{ $ids = list $ids }}{{ end -}}
{{- if $ids }}{{ toJson $ids }}{{ else }}{{ include "cigua.svidIdentities" (dict "root" .root "sa" (include "cigua.endpointService" .endpoint)) }}{{ end -}}
{{- end -}}

{{/*
The metrics ingress rule (9090) of the guard and the broker: only the peers in
guard.networkPolicy.metricsFrom, or any source with
guard.networkPolicy.metricsFromAnySource. An empty list is refused and never
read as "any source"; so is an opt-out that is not a boolean, since the
string "false" is true in a template.
*/}}
{{- define "cigua.metricsIngress" -}}
{{- $np := .Values.guard.networkPolicy }}
{{- if not (or (kindIs "bool" $np.metricsFromAnySource) (kindIs "invalid" $np.metricsFromAnySource)) }}
{{- fail (printf "guard.networkPolicy.metricsFromAnySource must be true or false, not %q: set it with --set, not --set-string or a quoted value" (toString $np.metricsFromAnySource)) }}
{{- end }}
{{- if $np.metricsFromAnySource }}
    - ports: [{port: 9090, protocol: TCP}]
{{- else if and $np.metricsFrom (not (kindIs "slice" $np.metricsFrom)) }}
{{- fail "guard.networkPolicy.metricsFrom must be a list of NetworkPolicy peers, for example [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}}]" }}
{{- else if $np.metricsFrom }}
    - from: {{- toYaml $np.metricsFrom | nindent 8 }}
      ports: [{port: 9090, protocol: TCP}]
{{- else }}
{{- fail "guard.networkPolicy.metricsFrom is empty: name the Prometheus pods or namespace that scrape the metrics (9090), or set guard.networkPolicy.metricsFromAnySource=true to let any pod read them (or set networkPolicies.enabled=false)" }}
{{- end }}
{{- end -}}

{{/*
Ingress rules of a NetworkPolicy under Istio ambient (networkPolicies.ambient,
B428): HBONE on 15008, and the kubelet's probes, which ztunnel sends from the
link-local 169.254.7.127. Each begins on a new line, 4 spaces in. Called with
a dict: root, and from, the peers of the policy's application rules. All of a
peer's traffic arrives on 15008, so the policy's port rules no longer tell its
ports apart; with from, 15008 is still admitted only from those peers (the
source of HBONE is the calling pod). Without from (a policy with a port open
to any peer) 15008 is open to any peer, and only the mesh's mTLS, which
authenticates and does not authorize, stands before the pod's ports.
*/}}
{{- define "cigua.ambientIngress" -}}
{{- if .root.Values.networkPolicies.ambient }}
{{- with .from }}
    - from: {{- toYaml . | nindent 8 }}
      ports: [{port: 15008, protocol: TCP}]
{{- else }}
    - ports: [{port: 15008, protocol: TCP}]
{{- end }}
    - from: [{ipBlock: {cidr: 169.254.7.127/32}}]
{{- end }}
{{- end -}}

{{/*
A plugin pod's TLS environment: its certificate, and the callers it accepts
(the guard, plus the Bench job when bench.enabled and the plugin is a
detector). Arguments: root, detector (bool).
*/}}
{{- define "cigua.pluginTLSEnv" -}}
{{- $d := include "cigua.pluginSVIDDir" .root -}}
{{- $f := .root.Values.plugins.svid.files -}}
{{- $clients := fromJsonArray (include "cigua.svidIdentities" (dict "root" .root "sa" "cigua-guard")) -}}
{{- if and .detector .root.Values.bench.enabled -}}
{{- $clients = concat $clients (fromJsonArray (include "cigua.svidIdentities" (dict "root" .root "sa" "cigua-bench"))) -}}
{{- end -}}
- {name: CIGUA_TLS_CERT, value: {{ $d }}/{{ $f.cert }}}
- {name: CIGUA_TLS_KEY, value: {{ $d }}/{{ $f.key }}}
- {name: CIGUA_TLS_BUNDLE, value: {{ $d }}/{{ $f.bundle }}}
- {name: CIGUA_TLS_CLIENTS, value: {{ join "," $clients | quote }}}
{{- end -}}

{{/*
K_SINK, its headers (B46) and its CA (B128) for an event publisher (guard,
worker, bench). Arguments: root, name (the values key, whose sink,
sinkHeaders {Header: {secret, key}} and sinkCA {secret or configMap, key} it
reads; no sink renders nothing). Each header's value comes from its Secret
key in CIGUA_SINK_HEADER_<n>; CIGUA_SINK_HEADERS_ENV names them
(wiring.SinkPublisher), so no credential sits in the sink URL. The CA bundle
is mounted by cigua.sinkCAVolume and cigua.sinkCAMount, which take the same
arguments.
*/}}
{{- define "cigua.sinkEnv" -}}
{{- $name := .name -}}
{{- $v := index .root.Values $name -}}
{{- if and $v.sinkHeaders (not $v.sink) -}}
{{- fail (printf "%s.sinkHeaders is set without %s.sink: the headers go only to that sink" $name $name) -}}
{{- end -}}
{{- with $v.sinkCA -}}
{{- if not $v.sink -}}
{{- fail (printf "%s.sinkCA is set without %s.sink" $name $name) -}}
{{- end -}}
{{- if not (hasPrefix "https://" $v.sink) -}}
{{- fail (printf "%s.sinkCA needs an https %s.sink" $name $name) -}}
{{- end -}}
{{- if eq (empty .secret) (empty .configMap) -}}
{{- fail (printf "%s.sinkCA needs one of secret and configMap" $name) -}}
{{- end -}}
{{- end -}}
{{- with $v.sinkClientCert -}}
{{- if not $v.sinkCA -}}
{{- fail (printf "%s.sinkClientCert needs %s.sinkCA: the client certificate goes only to a sink whose CA is pinned" $name $name) -}}
{{- end -}}
{{- if not .secret -}}
{{- fail (printf "%s.sinkClientCert needs secret: a Secret with tls.crt and tls.key" $name) -}}
{{- end -}}
{{- end -}}
{{- if $v.sink -}}
- {name: K_SINK, value: {{ $v.sink | quote }}}
{{- if $v.sinkCA }}
- {name: CIGUA_SINK_CA_FILE, value: {{ include "cigua.sinkCADir" . }}/ca.crt}
{{- end }}
{{- if $v.sinkClientCert }}
- {name: CIGUA_SINK_CERT_FILE, value: {{ include "cigua.sinkClientDir" . }}/tls.crt}
- {name: CIGUA_SINK_KEY_FILE, value: {{ include "cigua.sinkClientDir" . }}/tls.key}
{{- end }}
{{- $names := list -}}
{{- range $i, $h := keys ($v.sinkHeaders | default dict) | sortAlpha }}
{{- $ref := index $v.sinkHeaders $h }}
{{- if not (and $ref.secret $ref.key) }}
{{- fail (printf "%s.sinkHeaders.%s needs secret and key" $name $h) }}
{{- end }}
- name: CIGUA_SINK_HEADER_{{ $i }}
  valueFrom: {secretKeyRef: {name: {{ $ref.secret }}, key: {{ $ref.key | quote }}}}
{{- $names = append $names (printf "%s=CIGUA_SINK_HEADER_%d" $h $i) }}
{{- end }}
{{- with $names }}
- {name: CIGUA_SINK_HEADERS_ENV, value: {{ join "," . | quote }}}
{{- end }}
{{- end -}}
{{- end -}}

{{- define "cigua.sinkCADir" -}}/var/run/cigua/sink-ca{{- end -}}

{{- define "cigua.sinkClientDir" -}}/var/run/cigua/sink-client{{- end -}}

{{/* The sink's CA bundle as the volume sink-ca, key mapped to ca.crt, and with sinkClientCert (B370) the Secret sink-client with tls.crt and tls.key (see cigua.sinkEnv). */}}
{{- define "cigua.sinkCAVolume" -}}
{{- with (index .root.Values .name).sinkCA -}}
{{- $items := printf "items: [{key: %s, path: ca.crt}]" (.key | default "ca.crt" | quote) -}}
{{- if .secret -}}
- {name: sink-ca, secret: {secretName: {{ .secret }}, {{ $items }}}}
{{- else -}}
- {name: sink-ca, configMap: {name: {{ .configMap }}, {{ $items }}}}
{{- end -}}
{{- with (index $.root.Values $.name).sinkClientCert }}
- {name: sink-client, secret: {secretName: {{ .secret }}, items: [{key: tls.crt, path: tls.crt}, {key: tls.key, path: tls.key}]}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "cigua.sinkCAMount" -}}
{{- if (index .root.Values .name).sinkCA -}}
- {name: sink-ca, mountPath: {{ include "cigua.sinkCADir" . }}, readOnly: true}
{{- if (index .root.Values .name).sinkClientCert }}
- {name: sink-client, mountPath: {{ include "cigua.sinkClientDir" . }}, readOnly: true}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The namespace the worker runs scanner Jobs in (B274): worker.scannerJobs.namespace, else the release namespace. */}}
{{- define "cigua.scannerNamespace" -}}
{{- .Values.worker.scannerJobs.namespace | default .Release.Namespace -}}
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

{{/*
The default profile's detectorTimeoutMs: with mlDetectors on, at least
mlDetectors.detectorTimeoutMs, because its models run on the CPU and a prompt
the detectors do not finish passes under the default failure mode.
*/}}
{{- define "cigua.detectorTimeoutMs" -}}
{{- $ms := int (default 0 .Values.defaultProfile.spec.detectorTimeoutMs) -}}
{{- if .Values.mlDetectors.enabled -}}
{{- $ms = max $ms (int (default 20000 .Values.mlDetectors.detectorTimeoutMs)) -}}
{{- end -}}
{{- $ms -}}
{{- end -}}

{{/* Non-empty when more than one guard can run. */}}
{{- define "cigua.guardReplicated" -}}
{{- if or (gt (int .Values.guard.replicas) 1) .Values.guard.autoscaling.enabled -}}true{{- end -}}
{{- end }}

{{/* The guard's flow store (ADR-0041): guard.flowStore.backend when set; else
jetstream when more than one guard can run and a NATS address is given; else
memory. */}}
{{- define "cigua.flowBackend" -}}
{{- if .Values.guard.flowStore.backend -}}{{ .Values.guard.flowStore.backend }}
{{- else if and .Values.guard.flowStore.url (include "cigua.guardReplicated" .) -}}jetstream
{{- else -}}memory
{{- end -}}
{{- end }}
