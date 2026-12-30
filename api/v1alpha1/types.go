package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ---------------------------------------------------------------- CiguaPlugin

// CiguaPluginSpec declares a plugin (mirrors pluginrt.PluginSpec).
type CiguaPluginSpec struct {
	// +kubebuilder:validation:Enum=Detector;Scanner;TargetAdapter;InventorySource
	Kind string `json:"kind"`
	// Image must be pinned by digest (enforced by the maturity gate and admission).
	// +kubebuilder:validation:Pattern=`@sha256:[a-f0-9]{64}$`
	// +kubebuilder:validation:MaxLength=1024
	Image string `json:"image,omitempty"`
	// +kubebuilder:validation:MaxLength=1024
	Endpoint string `json:"endpoint,omitempty"`
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=4096
	Command []string `json:"command,omitempty"`
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=64
	Kinds []string `json:"kinds,omitempty"`
	// +kubebuilder:validation:MaxProperties=128
	Env      map[string]string `json:"env,omitempty"`
	Replicas *int32            `json:"replicas,omitempty"`
	// TimeoutSeconds bounds batch scanners.
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
	// Shadow runs a Detector in shadow mode (ADR-0035): it never changes a
	// verdict; disagreements with the live decision are recorded.
	Shadow bool `json:"shadow,omitempty"`
	// Replaces names the live Detector a shadow plugin is a candidate for.
	// +kubebuilder:validation:MaxLength=253
	Replaces string `json:"replaces,omitempty"`
	// ShadowPercent is the share of inspections a shadow plugin sees,
	// 1 to 100. Default: every inspection.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	ShadowPercent int `json:"shadowPercent,omitempty"`
	// MaxInputBytes is a Detector's size budget: the largest content it
	// answers within its deadline. A timeout on larger content never
	// degrades the plugin. Default: the guard's window (64 KiB).
	// +kubebuilder:validation:Minimum=1
	MaxInputBytes int `json:"maxInputBytes,omitempty"`
}

// CiguaPluginStatus reports readiness and the descriptor.
type CiguaPluginStatus struct {
	Ready        bool               `json:"ready,omitempty"`
	DetectionIDs []string           `json:"detectionIds,omitempty"`
	Verified     bool               `json:"verified,omitempty"` // passed cigua plugin verify
	Conditions   []metav1.Condition `json:"conditions,omitempty"`
}

// CiguaPlugin is a detector, scanner, target adapter or inventory plugin.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=tplugin
type CiguaPlugin struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              CiguaPluginSpec   `json:"spec"`
	Status            CiguaPluginStatus `json:"status,omitempty"`
}

// CiguaPluginList lists plugins.
// +kubebuilder:object:root=true
type CiguaPluginList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CiguaPlugin `json:"items"`
}

// -------------------------------------------------------------- SecurityProfile

// DetectionRule configures one catalog detection.
// +kubebuilder:validation:XValidation:rule="!has(self.detector) || !has(self.minDetectors) || self.minDetectors <= 1",message="detector: auto counts one detector, so minDetectors must be 1"
type DetectionRule struct {
	// +kubebuilder:validation:MaxLength=64
	ID string `json:"id"`
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`
	// +kubebuilder:validation:Enum=allow;flag;redact;require_approval;block
	Action string `json:"action,omitempty"`
	// Threshold is a decimal string 0..1 (e.g. "0.7").
	// +kubebuilder:validation:MaxLength=32
	Threshold string `json:"threshold,omitempty"`
	// MinDetectors is a k-of-n quorum: the detection fires only when at least
	// this many distinct detectors report it at or above Threshold. Use it to
	// run a lower threshold over two detectors without more false positives.
	// Default 1 (any detector).
	// +kubebuilder:validation:Minimum=1
	MinDetectors int `json:"minDetectors,omitempty"`
	// Detector auto counts, for this id, only the detector plugin with the
	// best Bench scorecard among those that implement it and whose measured
	// p95 latency fits detectorTimeoutMs; a detector that serves no other
	// id then does not run. When no detector has a scorecard for the id
	// within the budget, or the chosen one does not handle the content's
	// direction, every detector that implements the id counts, as without
	// the field.
	// +kubebuilder:validation:Enum=auto
	Detector string `json:"detector,omitempty"`
	// Severity is the severity the file gate (cigua scan, ci, attest scan and
	// the worker's scan) counts a finding of this id at when it is higher
	// than the one its scanner gave it: a profile raises a finding that is
	// below failOn by default, such as a model file that no scanner read
	// (CG-SC-011). It never lowers one: to accept a finding, write an
	// action (flag or allow), which the output reports. failOn still decides
	// what fails. The guard and the scan of a live endpoint ignore it.
	// +kubebuilder:validation:Enum=info;low;medium;high;critical
	Severity string `json:"severity,omitempty"`
}

// SecurityProfileSpec is the single security configuration used by every surface.
type SecurityProfileSpec struct {
	// +kubebuilder:validation:MaxItems=256
	Detections []DetectionRule `json:"detections,omitempty"`
	// +kubebuilder:validation:Enum=allow;flag;redact;require_approval;block
	DefaultAction string `json:"defaultAction,omitempty"`
	// FailureModes per direction: the keys are PROMPT, RESPONSE, TOOL_CALL
	// and TOOL_RESULT, in upper case, and the values open or closed. Any
	// other key or value is refused. A direction left out keeps its default:
	// open for PROMPT and RESPONSE, closed for TOOL_CALL and TOOL_RESULT.
	// +kubebuilder:validation:MaxProperties=4
	// +kubebuilder:validation:XValidation:rule="self.all(k, k in ['PROMPT', 'RESPONSE', 'TOOL_CALL', 'TOOL_RESULT'])",message="failureModes keys are PROMPT, RESPONSE, TOOL_CALL and TOOL_RESULT, in upper case"
	// +kubebuilder:validation:XValidation:rule="self.all(k, self[k] in ['open', 'closed'])",message="failureModes values are open or closed"
	FailureModes map[string]string `json:"failureModes,omitempty"`
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	Languages []string `json:"languages,omitempty"`
	// +kubebuilder:validation:Enum=info;low;medium;high;critical
	FailOn            string `json:"failOn,omitempty"`
	MaxRiskScore      *int   `json:"maxRiskScore,omitempty"`
	MaxRiskRegression *int   `json:"maxRiskRegression,omitempty"`
	DetectorTimeoutMS int    `json:"detectorTimeoutMs,omitempty"`
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=256
	AllowedTopics []string `json:"allowedTopics,omitempty"`
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=256
	BlockedTopics []string `json:"blockedTopics,omitempty"`
	// AllowedRenderDomains are hosts whose markdown images and links in
	// responses are trusted by the exfiltration detector (CG-EXF-001).
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=512
	AllowedRenderDomains []string `json:"allowedRenderDomains,omitempty"`
	// Multimodal bounds extraction of images, audio and documents and sets
	// the action for parts that cannot be inspected (ADR-0014).
	Multimodal *MultimodalSpec `json:"multimodal,omitempty"`
	// Streaming selects how streamed (SSE) responses are inspected (ADR-0031).
	Streaming *StreamingSpec `json:"streaming,omitempty"`
	// Session turns on assessment across turns (ADR-0036): escalation
	// (CG-MT-001), probing after blocks (CG-MT-002) and slow exfiltration
	// (CG-EXF-003). Off when unset.
	Session *SessionSpec `json:"session,omitempty"`
	// Detectors says which detector plugins decide (ADR-0079).
	Detectors *DetectorsSpec `json:"detectors,omitempty"`
	// Injection says what a prompt-injection finding does, by who wrote the
	// text (ADR-0088). It covers the prompt-injection ids but CG-PI-006, and
	// CG-AG-001, where defaultAction would do more than flag; a detection
	// rule that names an action keeps it.
	Injection *InjectionSpec `json:"injection,omitempty"`
}

// InjectionSpec says what a prompt-injection finding does.
type InjectionSpec struct {
	// UserPrompts trusted (default) records a finding in what the user wrote
	// and does nothing else: users do not attack their own assistant.
	// UserPrompts untrusted is for an application that strangers use: a
	// finding anywhere in a prompt takes defaultAction.
	// +kubebuilder:validation:Enum=trusted;untrusted
	UserPrompts string `json:"userPrompts,omitempty"`
	// UntrustedContent restrict (default) lets text the user did not write
	// (tool results, files, retrieved text, other agents, text of unknown
	// origin) pass with a finding, and flow control then holds every
	// privileged or egress call of the session. Where nothing could hold a
	// call (no session id, no AgentPolicy with toolClasses that enforces
	// flows) the finding takes defaultAction. UntrustedContent block always
	// takes defaultAction.
	// +kubebuilder:validation:Enum=restrict;block
	UntrustedContent string `json:"untrustedContent,omitempty"`
}

// DetectorsSpec says which detectors a profile lets decide.
type DetectorsSpec struct {
	// Source any (default) runs every detector of the plugins file and
	// labels those Cigua does not admit (not a reference plugin of the
	// plugin index, or a +byo build). Source admitted refuses them: they get
	// no traffic, and the ids only they check count as unchecked, so the
	// failure mode applies.
	// +kubebuilder:validation:Enum=any;admitted
	Source string `json:"source,omitempty"`
}

// SessionSpec configures session assessment. Zero fields take the defaults.
// +kubebuilder:validation:XValidation:rule="!has(self.minTurns) || !has(self.window) || self.minTurns <= self.window",message="minTurns must not exceed window"
type SessionSpec struct {
	Enabled bool `json:"enabled,omitempty"`
	// Floor is the score (0..1, default "0.2") at or above which a turn is
	// suspicious and personal data counts toward slow exfiltration.
	// +kubebuilder:validation:MaxLength=32
	Floor string `json:"floor,omitempty"`
	// MinTurns suspicious turns among the last Window (defaults 3 and 6),
	// rising by at least MinRise (default "0.1"), trip CG-MT-001.
	// +kubebuilder:validation:Minimum=2
	MinTurns int `json:"minTurns,omitempty"`
	// +kubebuilder:validation:Minimum=2
	// +kubebuilder:validation:Maximum=16
	Window int `json:"window,omitempty"`
	// +kubebuilder:validation:MaxLength=32
	MinRise string `json:"minRise,omitempty"`
	// MaxBlocks blocked prompts of a session, or MaxIdentityBlocks of an
	// identity, within BlockWindowSeconds trip CG-MT-002 (defaults 3, 10, 600).
	// +kubebuilder:validation:Minimum=1
	MaxBlocks int `json:"maxBlocks,omitempty"`
	// +kubebuilder:validation:Minimum=1
	MaxIdentityBlocks int `json:"maxIdentityBlocks,omitempty"`
	// +kubebuilder:validation:Minimum=1
	BlockWindowSeconds int `json:"blockWindowSeconds,omitempty"`
	// ExfilCount unredacted personal-data passes within TTLSeconds trip
	// CG-EXF-003 (default 5).
	// +kubebuilder:validation:Minimum=1
	ExfilCount int `json:"exfilCount,omitempty"`
	// TTLSeconds keeps a session after its last turn (default 1800).
	// +kubebuilder:validation:Minimum=60
	TTLSeconds int `json:"ttlSeconds,omitempty"`
}

// StreamingSpec configures streamed-response inspection.
type StreamingSpec struct {
	// Mode buffered (default) holds the whole stream and inspects it once.
	// Mode windowed releases complete events in inspected windows, so the
	// client sees tokens sooner; tool calls are still held until complete.
	// +kubebuilder:validation:Enum=buffered;windowed
	Mode string `json:"mode,omitempty"`
	// WindowBytes is the window size in bytes (default 1024).
	// +kubebuilder:validation:Minimum=64
	WindowBytes int `json:"windowBytes,omitempty"`
}

// MultimodalSpec configures multimodal inspection.
type MultimodalSpec struct {
	// +kubebuilder:validation:Minimum=1
	MaxBytes int64 `json:"maxBytes,omitempty"`
	// +kubebuilder:validation:Minimum=1
	MaxPages int `json:"maxPages,omitempty"`
	// +kubebuilder:validation:Minimum=1
	MaxFrames int `json:"maxFrames,omitempty"`
	// +kubebuilder:validation:Minimum=1
	MaxSeconds int `json:"maxSeconds,omitempty"`
	// +kubebuilder:validation:Minimum=1
	MaxTextBytes int64 `json:"maxTextBytes,omitempty"`
	// +kubebuilder:validation:Minimum=1
	TimeoutMS int `json:"timeoutMs,omitempty"`
	// Unresolved is the action for parts that cannot be inspected (remote
	// URLs, unsupported types, extractor errors) in prompts and responses.
	// Tool calls and results are always blocked, except HTML that no
	// extractor serves and whose raw markup was inspected: it is flagged
	// (CG-PI-006) under flag and blocked there under any stricter action.
	// Default flag; allow is not accepted.
	// +kubebuilder:validation:Enum=flag;redact;require_approval;block
	Unresolved string `json:"unresolved,omitempty"`
}

// SecurityProfile selects detections, actions, thresholds and gates.
// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=tprofile
type SecurityProfile struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SecurityProfileSpec `json:"spec"`
}

// SecurityProfileList lists profiles.
// +kubebuilder:object:root=true
type SecurityProfileList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SecurityProfile `json:"items"`
}

// ------------------------------------------------------------------- ScanPolicy

// ScanPolicySpec declares supply-chain requirements; the operator renders it
// into Kyverno ClusterPolicies (users never hand-write Kyverno).
// +kubebuilder:validation:XValidation:rule="(has(self.requireSignature) && self.requireSignature) || (has(self.requiredAttestations) && size(self.requiredAttestations) > 0)",message="nothing to enforce: set requireSignature or requiredAttestations"
// +kubebuilder:validation:XValidation:rule="(has(self.publicKeys) && size(self.publicKeys) > 0) || (has(self.keylessIdentities) && size(self.keylessIdentities) > 0)",message="set publicKeys or keylessIdentities"
type ScanPolicySpec struct {
	// ImageReferences are glob patterns of images/modelcars the policy covers.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=1024
	ImageReferences []string `json:"imageReferences"`
	// RequireSignature requires a cosign/OMS signature by one of the keys or identities.
	RequireSignature bool `json:"requireSignature,omitempty"`
	// PublicKeys are PEM public keys (keyed signing). One per ScanPolicy:
	// split several keys into several ScanPolicies.
	// +kubebuilder:validation:MaxItems=1
	// +kubebuilder:validation:items:MaxLength=16384
	PublicKeys []string `json:"publicKeys,omitempty"`
	// KeylessIdentities are Sigstore keyless identities: an exact issuer and
	// either an exact subject or a subjectRegExp that must match the whole
	// certificate subject.
	// +kubebuilder:validation:MaxItems=32
	KeylessIdentities []KeylessIdentity `json:"keylessIdentities,omitempty"`
	// RequiredAttestations are in-toto predicate types that must be present and pass.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=512
	RequiredAttestations []string `json:"requiredAttestations,omitempty"`
	// Namespaces the policy applies to (empty = all except kube-system).
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=63
	Namespaces []string `json:"namespaces,omitempty"`
	// +kubebuilder:validation:Enum=Enforce;Audit
	// +kubebuilder:default=Enforce
	Mode string `json:"mode,omitempty"`
	// Profile is the SecurityProfile used by CI scans for these artifacts.
	// +kubebuilder:validation:MaxLength=253
	Profile string `json:"profile,omitempty"`
	// TransparencyLog requires Rekor inclusion for key-based signatures.
	// Keyless signatures always use the transparency log.
	TransparencyLog bool `json:"transparencyLog,omitempty"`
	// AllowInsecureRegistry permits plain-HTTP registries (development only).
	AllowInsecureRegistry bool `json:"allowInsecureRegistry,omitempty"`
}

// KeylessIdentity is a Sigstore keyless signer identity.
// +kubebuilder:validation:XValidation:rule="has(self.subject) != has(self.subjectRegExp)",message="set exactly one of subject (exact) or subjectRegExp"
type KeylessIdentity struct {
	// Issuer is the OIDC issuer, matched exactly.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Issuer string `json:"issuer"`
	// Subject is the certificate subject, matched exactly (for example
	// https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main).
	// Set Subject or SubjectRegExp, not both.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Subject string `json:"subject,omitempty"`
	// SubjectRegExp is an RE2 regexp that must match the whole certificate
	// subject (it is anchored when rendered), for several workflows or
	// branches. Escape dots.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	SubjectRegExp string `json:"subjectRegExp,omitempty"`
}

// ScanPolicyStatus reports the generated Kyverno policy.
type ScanPolicyStatus struct {
	GeneratedPolicy string             `json:"generatedPolicy,omitempty"`
	Conditions      []metav1.Condition `json:"conditions,omitempty"`
}

// ScanPolicy declares what must be signed, scanned and attested before admission.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
type ScanPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ScanPolicySpec   `json:"spec"`
	Status            ScanPolicyStatus `json:"status,omitempty"`
}

// ScanPolicyList lists scan policies.
// +kubebuilder:object:root=true
type ScanPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ScanPolicy `json:"items"`
}

// ---------------------------------------------------------------- GatewayPolicy

// Provider is an upstream LLM provider route.
type Provider struct {
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=512
	Host     string `json:"host"`
	Priority int    `json:"priority,omitempty"` // failover order
	// CostPer1KInput/Output are decimal strings in USD for cost accounting.
	// +kubebuilder:validation:MaxLength=32
	CostPer1KInput string `json:"costPer1kInput,omitempty"`
	// +kubebuilder:validation:MaxLength=32
	CostPer1KOutput string `json:"costPer1kOutput,omitempty"`
	// CostPer1KCacheRead and CostPer1KCacheWrite price the input tokens the
	// provider reads from and writes to its prompt cache, as decimal strings
	// in USD. Unset, they cost CostPer1KInput.
	// +kubebuilder:validation:MaxLength=32
	CostPer1KCacheRead string `json:"costPer1kCacheRead,omitempty"`
	// +kubebuilder:validation:MaxLength=32
	CostPer1KCacheWrite string `json:"costPer1kCacheWrite,omitempty"`
}

// GatewayPolicySpec binds a gateway route to a SecurityProfile and limits.
type GatewayPolicySpec struct {
	// TargetRef names the Gateway API HTTPRoute (Envoy Gateway, agentgateway, Agent Router).
	// +kubebuilder:validation:MaxLength=253
	TargetRef string `json:"targetRef"`
	// +kubebuilder:validation:MaxLength=253
	Profile string `json:"profile"`
	// +kubebuilder:validation:MaxItems=32
	Providers []Provider `json:"providers,omitempty"`
	// RequestsPerMinute limits the route's requests over a sliding minute, per
	// guard replica; past it the guard answers 429. Zero is no limit.
	RequestsPerMinute int `json:"requestsPerMinute,omitempty"`
	// TokensPerMinute limits the tokens the route's requests and replies use
	// over a sliding minute, per guard replica; past it the guard answers 429.
	// Zero is no limit.
	TokensPerMinute int `json:"tokensPerMinute,omitempty"`
	// +kubebuilder:validation:Enum=open;closed
	FailureMode string `json:"failureMode,omitempty"`
	// Protocols inspected on this route: LLM_CHAT, MCP, A2A. The guard
	// uses them to read JSON-RPC: on a route that lists MCP or A2A, an
	// object that names a method without "jsonrpc" is refused, and a route
	// that lists exactly one of the two reads every JSON-RPC message as
	// that protocol.
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MaxLength=32
	Protocols []string `json:"protocols,omitempty"`
	// MCPAuth enforces OAuth 2.1 for an MCP server on this route.
	MCPAuth *MCPAuthSpec `json:"mcpAuth,omitempty"`
	// CredentialAudience makes the guard inject a broker-minted credential
	// for this upstream audience (Phase 17.1).
	// +kubebuilder:validation:MaxLength=2048
	CredentialAudience string `json:"credentialAudience,omitempty"`
}

// GatewayPolicy attaches Cigua inspection and limits to a gateway route.
// +kubebuilder:object:root=true
type GatewayPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              GatewayPolicySpec `json:"spec"`
}

// GatewayPolicyList lists gateway policies.
// +kubebuilder:object:root=true
type GatewayPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GatewayPolicy `json:"items"`
}

// ------------------------------------------------------------------ AgentPolicy

// ArgConstraint restricts a tool argument.
type ArgConstraint struct {
	// Pattern is an RE2 regexp that the whole value must match (it is
	// anchored: "[0-9]+" admits "42", not "42; rm"). A value that is not a
	// string is matched as its JSON text.
	// +kubebuilder:validation:MaxLength=4096
	Pattern string `json:"pattern,omitempty"`
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=1024
	Enum []string `json:"enum,omitempty"`
	// +kubebuilder:validation:Minimum=0
	MaxLength int `json:"maxLength,omitempty"`
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=1024
	Deny []string `json:"deny,omitempty"`
	// Explain: exempt lets this argument (prose: a message body, a
	// subject) skip the explained-mode check; taint matching still applies
	// to it. A number is never exempt. Explain: required makes taint mode
	// hold this argument too when, after untrusted content, no user input,
	// trusted instruction or policy constant explains its value (a computed
	// amount, date or target); it wins over exempt (ADR-0016). Explain:
	// sourced lets an argument that picks an object (a file id, an event
	// id) hold a value from content the session read, and holds one that
	// is in no content; not for a tool that deletes.
	// +kubebuilder:validation:Enum=exempt;required;sourced
	Explain string `json:"explain,omitempty"`
}

// ToolRule matches tool calls; server and tool accept "*" globs.
type ToolRule struct {
	// Server is an MCP server name or, for A2A, a peer SPIFFE id.
	// +kubebuilder:validation:MaxLength=2048
	Server string `json:"server,omitempty"`
	// +kubebuilder:validation:MaxLength=256
	Tool string `json:"tool,omitempty"`
	// +kubebuilder:validation:MaxProperties=64
	Args map[string]ArgConstraint `json:"args,omitempty"`
}

// AgentPolicySpec is zero-trust tool-call policy for agent identities.
type AgentPolicySpec struct {
	// Agents are SPIFFE ids or patterns: "*", "spiffe://*", or a SPIFFE id
	// followed by "*" or "/*" (a glob only at the end).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^(\*|spiffe://\*|spiffe://[a-z0-9._-]{1,255}(/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+))*(/?\*)?)$`
	Agents []string `json:"agents"`
	// +kubebuilder:validation:MaxItems=512
	Allow []ToolRule `json:"allow,omitempty"`
	// +kubebuilder:validation:MaxItems=512
	Deny []ToolRule `json:"deny,omitempty"`
	// +kubebuilder:validation:MaxItems=512
	RequireApproval []ToolRule `json:"requireApproval,omitempty"`
	// +kubebuilder:validation:Enum=allow;flag;block
	// +kubebuilder:default=block
	DefaultAction string `json:"defaultAction,omitempty"`
	// AllowedPeers are A2A agents (SPIFFE ids or patterns, as Agents)
	// these agents may call.
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^(\*|spiffe://\*|spiffe://[a-z0-9._-]{1,255}(/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+))*(/?\*)?)$`
	AllowedPeers []string `json:"allowedPeers,omitempty"`
	// Profile is deprecated and never applied (ADR-0066): an agent's
	// traffic is inspected with its route's SecurityProfile (GatewayPolicy)
	// or the guard's default. The operator and the loaders warn when it is
	// set; the v1 schema drops it.
	// +kubebuilder:validation:MaxLength=253
	Profile string `json:"profile,omitempty"`
	// ApprovedDefinitions are the tool definitions a person reviewed, by
	// digest (ADR-0083). A call to a listed tool waits for a person, in every
	// flow mode, when the session was given another definition of it, or none
	// the guard saw. A tool that is not listed is only reported. cigua policy
	// tool-digests prints the entries for a tool list.
	// +kubebuilder:validation:MaxItems=1024
	ApprovedDefinitions []ApprovedDefinition `json:"approvedDefinitions,omitempty"`
	// ToolClasses classify tools for information-flow control (ADR-0016).
	// +kubebuilder:validation:MaxItems=512
	ToolClasses []ToolClass `json:"toolClasses,omitempty"`
	// Flow configures information-flow control (default mode approve).
	Flow *FlowControl `json:"flow,omitempty"`
	// RequireGrant denies any tool call no live grant covers (Phase 17.5).
	RequireGrant bool `json:"requireGrant,omitempty"`
	// +kubebuilder:validation:MaxItems=128
	Grants []Grant `json:"grants,omitempty"`
	// SessionSource says where these agents' session id may come from
	// (ADR-0044). verified (the default): a session claim signed with one
	// of SessionKeys, the gateway's session header, or the Scan API key's
	// task binding. client: the client's own X-Cigua-Session header or
	// session field counts too, and decisions record session_source client;
	// a hijacked agent can then start a session the guard never saw, which
	// flow control holds after untrusted content (unknown_session).
	// +kubebuilder:validation:Enum=verified;client
	SessionSource string `json:"sessionSource,omitempty"`
	// SessionKeys name the guard's session keys (files in the directory of
	// cigua-guard -session-keys) a session claim of these agents may be
	// signed with. A claim no named key verifies is refused. With keys
	// named, a request without a claim (or a gateway or key session) is
	// unsigned: it has no session, and flow control never counts its
	// session as known.
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MaxLength=253
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9][-._A-Za-z0-9]*$`
	SessionKeys []string `json:"sessionKeys,omitempty"`
	// A2ABinding says whom an A2A context or task these agents create
	// belongs to (ADR-0048). identity (the default): the agent identity
	// that first used it, from any of its sessions. session: that identity
	// in the session that first used it; another session of the same
	// identity is refused, and an exchange that names a context or task
	// needs a verified session (a signed claim, the gateway or the Scan API
	// key's task), so it fits agents that serve several users or tasks.
	// +kubebuilder:validation:Enum=identity;session
	A2ABinding string `json:"a2aBinding,omitempty"`
	// A2A says which other identities may use the A2A contexts and tasks
	// these agents own (ADR-0048 amendment 3).
	A2A *A2APolicy `json:"a2a,omitempty"`
	// Containment is rendered into node-level controls (Phase 17.7).
	Containment *Containment `json:"containment,omitempty"`
}

// A2APolicy declares the use of A2A contexts and tasks by identities other
// than their owner (ADR-0048 amendment 3).
type A2APolicy struct {
	// Delegates are agent identities that may use the A2A contexts and
	// tasks these agents own, such as the workers a supervisor hands tasks
	// to: SPIFFE ids, or patterns within one trust domain
	// ("spiffe://acme.dev/ns/workers/*"; not "*", "spiffe://*" or
	// "spiffe://acme*"). One hop: a delegate cannot pass them on, and its
	// use neither takes nor renews them. Each exchange a delegate makes is
	// recorded as an a2a_delegated decision naming this policy.
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^spiffe://[a-z0-9._-]{1,255}((/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+))*(/\*)?|(/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+))+\*)$`
	Delegates []string `json:"delegates,omitempty"`
	// DelegateTTL is how long a delegate may use a context or task, from the
	// moment it was first bound to its owner: hours, minutes and seconds
	// ("8h", "1h30m"), 1m to 720h. The owner's later use does not extend it.
	// A later use by a delegate is refused as CG-AG-005; the owner's never
	// is. Unset: as long as the owner holds the id.
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]{1,6}[hms])+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1m') && duration(self) <= duration('720h')",message="delegateTTL must be from 1m to 720h"
	DelegateTTL string `json:"delegateTTL,omitempty"`
	// RequireActorClaim lets a delegate use a context or task only in a
	// session whose signed claim names the owner in its actor chain (act,
	// or an earlier actor in it), so a delegate the owner did not start is
	// refused as CG-AG-005. Both agents' policies must name the claim's key
	// in sessionKeys. With a2aBinding: session the claim names the owner's
	// session too. Unset: being listed is enough.
	RequireActorClaim bool `json:"requireActorClaim,omitempty"`
}

// AgentPolicy authorizes agent tool calls and A2A peers.
// +kubebuilder:object:root=true
type AgentPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentPolicySpec `json:"spec"`
}

// AgentPolicyList lists agent policies.
// +kubebuilder:object:root=true
type AgentPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentPolicy `json:"items"`
}

// -------------------------------------------------------------- RedTeamCampaign

// RedTeamCampaignSpec schedules a campaign. The target is a URL (target, with
// api and the fields that API needs) or a TargetAdapter plugin
// (targetPlugin); the operator checks the same rules again
// (argo.CheckCampaign), because Helm never upgrades crds/.
// +kubebuilder:validation:XValidation:rule="!has(self.baselineLibrary) || has(self.baseline)",message="baselineLibrary names the attack library of baseline: set baseline too"
// +kubebuilder:validation:XValidation:rule="has(self.target) != has(self.targetPlugin)",message="set exactly one of target and targetPlugin"
// +kubebuilder:validation:XValidation:rule="!has(self.targetPlugin) || has(self.judgePluginsConfigMap)",message="targetPlugin is an entry of the plugins file: set judgePluginsConfigMap"
// +kubebuilder:validation:XValidation:rule="!has(self.pluginTLSSecret) || has(self.judgePluginsConfigMap)",message="pluginTLSSecret is the certificate of the plugins file's tls block: set judgePluginsConfigMap"
// +kubebuilder:validation:XValidation:rule="!has(self.api) || self.api != 'bedrock' || has(self.targetPlugin) || has(self.awsCredentialsSecret)",message="api bedrock signs requests with AWS credentials: set awsCredentialsSecret"
// +kubebuilder:validation:XValidation:rule="!has(self.api) || self.api != 'http' || has(self.targetPlugin) || has(self.bodyTemplate)",message="api http needs the request body: set bodyTemplate"
// +kubebuilder:validation:XValidation:rule="!(has(self.awsCredentialsSecret) || has(self.region)) || (has(self.api) && self.api == 'bedrock' && !has(self.targetPlugin))",message="awsCredentialsSecret and region apply to api bedrock only, without targetPlugin"
// +kubebuilder:validation:XValidation:rule="!(has(self.bodyTemplate) || has(self.responsePath)) || (has(self.api) && self.api == 'http' && !has(self.targetPlugin))",message="bodyTemplate and responsePath apply to api http only, without targetPlugin"
type RedTeamCampaignSpec struct {
	// Target is the target's base URL, or its full URL with api http
	// (cigua redteam run --target). Exactly one of target and targetPlugin.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Target string `json:"target,omitempty"`
	// TargetPlugin is the name of a TargetAdapter plugin in the plugins file
	// (judgePluginsConfigMap): the probes go to it over gRPC instead of to a
	// URL (cigua redteam run --target-plugin). The plugins file's tls block
	// and transport rules apply as for every plugin (ADR-0046): an endpoint
	// that is not on loopback needs mTLS with a pinned identity, and the
	// file does not load otherwise. api and the fields of the API kinds do
	// not apply to it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]*$`
	TargetPlugin string `json:"targetPlugin,omitempty"`
	// +kubebuilder:validation:MaxLength=256
	Model string `json:"model,omitempty"`
	// +kubebuilder:validation:MaxLength=253
	Profile string `json:"profile,omitempty"`
	// +kubebuilder:validation:MaxLength=128
	Schedule string `json:"schedule,omitempty"` // cron; empty = run once
	// Suites: smoke, full, regression (built-in attack library and probe files).
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=256
	Suites []string `json:"suites,omitempty"`
	// Baseline is the risk score a run is compared with
	// (cigua redteam run --baseline-risk).
	Baseline *int `json:"baseline,omitempty"`
	// BaselineLibrary is the attack library version Baseline was measured
	// with (status.libraryVersion of that run). The gate then fails a run
	// of another library, as after an image upgrade, instead of comparing
	// scores of different probes (--baseline-library). Without it the
	// score is compared as given.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]*$`
	BaselineLibrary string `json:"baselineLibrary,omitempty"`
	// MaxProbeErrors is how many probes may fail to run (target errors)
	// before the gate fails the run (cigua redteam run --max-probe-errors).
	// Default 0: every probe must reach the target.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=10000
	MaxProbeErrors int `json:"maxProbeErrors,omitempty"`
	// RefusalStatuses are the 4xx statuses with which a custom target blocks
	// a request (cigua redteam run --refusal-status): such a reply counts as
	// resisted, not as a probe error. Statuses that mean the target is
	// unusable or busy cannot be listed; the CLI refuses the same ones
	// (targets.ParseRefusalStatuses).
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Minimum=400
	// +kubebuilder:validation:items:Maximum=499
	// +kubebuilder:validation:XValidation:rule="self.all(s, !(s in [401, 404, 405, 407, 408, 410, 429]))",message="refusalStatuses cannot list 401, 404, 405, 407, 408, 410 or 429: they mean the target is unusable or busy"
	// +listType=set
	RefusalStatuses []int `json:"refusalStatuses,omitempty"`
	// API of the target: openai | responses | anthropic | azure | bedrock |
	// gemini | cohere | http (cigua redteam run --api, catalog/providers.yaml).
	// bedrock needs awsCredentialsSecret, and http needs bodyTemplate.
	// +kubebuilder:default=openai
	// +kubebuilder:validation:MaxLength=32
	API string `json:"api,omitempty"`
	// APIKeySecretRef holds the target API key.
	APIKeySecretRef *SecretKeyRef `json:"apiKeySecretRef,omitempty"`
	// AWSCredentialsSecret names a Secret in the campaign's namespace that
	// holds the AWS credentials api bedrock signs with: the keys
	// AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, and optionally
	// AWS_SESSION_TOKEN. The workflow passes them to the container as
	// environment variables from the Secret; they are never in the spec or
	// in the workflow's arguments.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	AWSCredentialsSecret string `json:"awsCredentialsSecret,omitempty"`
	// Region is the AWS region api bedrock signs for (cigua redteam run
	// --region). Empty: read from the target host, which works for
	// bedrock-runtime.REGION.amazonaws.com only.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+$`
	Region string `json:"region,omitempty"`
	// BodyTemplate is the request body api http sends for each turn
	// ({{json .Prompt}}, {{.MessagesJSON}}; cigua redteam run
	// --body-template). The workflow passes it base64-encoded, because Argo
	// reads {{...}} in a workflow as its own variables.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=16384
	BodyTemplate string `json:"bodyTemplate,omitempty"`
	// ResponsePath is the dot path to the reply in the JSON response of api
	// http (cigua redteam run --response-path), such as
	// choices.0.message.content.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	ResponsePath string `json:"responsePath,omitempty"`
	// JudgePluginsConfigMap holds plugins.yaml: the judge Detector endpoints
	// and the TargetAdapter plugin targetPlugin names.
	// +kubebuilder:validation:MaxLength=253
	JudgePluginsConfigMap string `json:"judgePluginsConfigMap,omitempty"`
	// PluginTLSSecret names a Secret in the campaign's namespace that holds
	// the client certificate the campaign presents to a plugin over mTLS
	// (ADR-0046), in cert-manager's format: tls.crt, tls.key and ca.crt (the
	// bundle that signs the plugin's certificate). The workflow mounts
	// those three keys read-only at /etc/cigua/plugin-tls, and the plugins
	// file's tls block names them: cert /etc/cigua/plugin-tls/tls.crt, key
	// /etc/cigua/plugin-tls/tls.key, bundle /etc/cigua/plugin-tls/ca.crt. The
	// plugin must accept the certificate's identity (its
	// CIGUA_TLS_CLIENTS). Never an environment variable or an argument.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	PluginTLSSecret string `json:"pluginTLSSecret,omitempty"`
	// Image overrides the cigua image used by the workflow. It must be
	// pinned by digest (name@sha256:<64 hex>), and the operator runs it only
	// if its -campaign-images list names it (ADR-0051). Empty: the
	// operator's default image.
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:XValidation:rule="self == '' || self.matches('^[^@]+@sha256:[0-9a-f]{64}$')",message="image must be pinned by digest: name@sha256:<64 lowercase hex>"
	Image string `json:"image,omitempty"`
}

// SecretKeyRef selects a key of a Secret in the campaign's namespace.
type SecretKeyRef struct {
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=253
	Key string `json:"key"`
}

// RedTeamCampaignStatus reports the last run of the current spec, and the
// recent runs of every spec for the risk trend.
type RedTeamCampaignStatus struct {
	LastRun   *metav1.Time `json:"lastRun,omitempty"`
	RiskScore *int         `json:"riskScore,omitempty"`
	Passed    *bool        `json:"passed,omitempty"`
	Attempted int          `json:"attempted,omitempty"`
	Succeeded int          `json:"succeeded,omitempty"`
	// Errored counts the probes that could not be run: neither resisted nor
	// breached, and left out of the risk score.
	Errored int `json:"errored,omitempty"`
	// LibraryVersion is the attack library the last run ran (its report's
	// library_version): the value for spec.baselineLibrary.
	// +kubebuilder:validation:MaxLength=64
	LibraryVersion string             `json:"libraryVersion,omitempty"`
	Conditions     []metav1.Condition `json:"conditions,omitempty"`
	// RecentRuns are the newest runs with a readable report, oldest first,
	// kept across spec changes (each names the generation it tested) and
	// after their Workflows are gone. The console charts their risk.
	// +kubebuilder:validation:MaxItems=20
	RecentRuns []CampaignRun `json:"recentRuns,omitempty"`
}

// CampaignRun is one finished campaign run with a readable report.
type CampaignRun struct {
	Finished   metav1.Time `json:"finished"`
	Generation int64       `json:"generation"`
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	RiskScore int  `json:"riskScore"`
	Passed    bool `json:"passed"`
	Attempted int  `json:"attempted,omitempty"`
	Succeeded int  `json:"succeeded,omitempty"`
	Errored   int  `json:"errored,omitempty"`
	// LibraryVersion is the attack library the run ran.
	// +kubebuilder:validation:MaxLength=64
	LibraryVersion string `json:"libraryVersion,omitempty"`
}

// RedTeamCampaign runs red-team probes against a target.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type RedTeamCampaign struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              RedTeamCampaignSpec   `json:"spec"`
	Status            RedTeamCampaignStatus `json:"status,omitempty"`
}

// RedTeamCampaignList lists campaigns.
// +kubebuilder:object:root=true
type RedTeamCampaignList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []RedTeamCampaign `json:"items"`
}

// ---------------------------------------------------------------------- AIAsset

// AIAssetSpec is one discovered AI asset.
type AIAssetSpec struct {
	// +kubebuilder:validation:Enum=model;endpoint;dataset;agent;mcp_server;skill;agents_md;prompt
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Location   string            `json:"location"`
	Digest     string            `json:"digest,omitempty"`
	Source     string            `json:"source,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
	// Register makes the asset an entry in the AI system register (Phase
	// 20.4). People fill it in; the operator keeps it across inventory runs.
	// +optional
	Register *AIRegister `json:"register,omitempty"`
}

// AIRegister is the governance record of an AI system: who owns it, what it
// is for, its EU AI Act risk tier, the data it handles, who approved it and
// the control measures in place. Posture rule CG-POS-017 reports a missing
// field or a control the tier requires.
type AIRegister struct {
	Owner   string `json:"owner,omitempty"`
	Purpose string `json:"purpose,omitempty"`
	// +kubebuilder:validation:Enum=prohibited;high;limited;minimal;gpai;gpai-systemic
	RiskTier string `json:"riskTier,omitempty"`
	// DataCategories handled, e.g. personal, special-category, financial, public.
	DataCategories []string `json:"dataCategories,omitempty"`
	// +optional
	Approval *AIApproval `json:"approval,omitempty"`
	// Controls in place, e.g. human_oversight, risk_management, logging,
	// data_governance, accuracy_robustness, transparency, adversarial_testing.
	Controls []string `json:"controls,omitempty"`
}

// AIApproval records who approved an AI system for use and when.
type AIApproval struct {
	ApprovedBy string `json:"approvedBy"`
	// ApprovedAt is an RFC 3339 date or timestamp.
	ApprovedAt string `json:"approvedAt,omitempty"`
	// Expires is an RFC 3339 date after which the approval must be renewed.
	Expires string `json:"expires,omitempty"`
}

// AIAsset is an inventory entry written by the operator.
// +kubebuilder:object:root=true
type AIAsset struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AIAssetSpec `json:"spec"`
}

// AIAssetList lists assets.
// +kubebuilder:object:root=true
type AIAssetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AIAsset `json:"items"`
}

// ------------------------------------------------------------------- SkillTrust

// SkillTrustSpec requests a trust state for a skill digest.
type SkillTrustSpec struct {
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=256
	Digest string `json:"digest"`
	// +kubebuilder:validation:Enum=trusted;revoked;reevaluate
	Desired string `json:"desired"`
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason,omitempty"`
}

// SkillTrustStatus is the recorded lifecycle.
type SkillTrustStatus struct {
	State   string   `json:"state,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Actor   string   `json:"actor,omitempty"`
	History []string `json:"history,omitempty"`
}

// SkillTrust records the trust lifecycle of an Agent Skill or MCP server.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type SkillTrust struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SkillTrustSpec   `json:"spec"`
	Status            SkillTrustStatus `json:"status,omitempty"`
}

// SkillTrustList lists trust records.
// +kubebuilder:object:root=true
type SkillTrustList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SkillTrust `json:"items"`
}
