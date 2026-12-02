package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ---------------------------------------------------------------- ThureonPlugin

// ThureonPluginSpec declares a plugin (mirrors pluginrt.PluginSpec).
type ThureonPluginSpec struct {
	// +kubebuilder:validation:Enum=Detector;Scanner;TargetAdapter;InventorySource
	Kind string `json:"kind"`
	// Image must be pinned by digest (enforced by the maturity gate and admission).
	// +kubebuilder:validation:Pattern=`@sha256:[a-f0-9]{64}$`
	Image    string            `json:"image,omitempty"`
	Endpoint string            `json:"endpoint,omitempty"`
	Command  []string          `json:"command,omitempty"`
	Kinds    []string          `json:"kinds,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	Replicas *int32            `json:"replicas,omitempty"`
	// TimeoutSeconds bounds batch scanners.
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
}

// ThureonPluginStatus reports readiness and the descriptor.
type ThureonPluginStatus struct {
	Ready        bool               `json:"ready,omitempty"`
	DetectionIDs []string           `json:"detectionIds,omitempty"`
	Verified     bool               `json:"verified,omitempty"` // passed thureon plugin verify
	Conditions   []metav1.Condition `json:"conditions,omitempty"`
}

// ThureonPlugin is a detector, scanner, target adapter or inventory plugin.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=tplugin
type ThureonPlugin struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ThureonPluginSpec   `json:"spec"`
	Status            ThureonPluginStatus `json:"status,omitempty"`
}

// ThureonPluginList lists plugins.
// +kubebuilder:object:root=true
type ThureonPluginList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ThureonPlugin `json:"items"`
}

// -------------------------------------------------------------- SecurityProfile

// DetectionRule configures one catalog detection.
type DetectionRule struct {
	ID string `json:"id"`
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`
	// +kubebuilder:validation:Enum=allow;flag;redact;require_approval;block
	Action string `json:"action,omitempty"`
	// Threshold is a decimal string 0..1 (e.g. "0.7").
	Threshold string `json:"threshold,omitempty"`
}

// SecurityProfileSpec is the single security configuration used by every surface.
type SecurityProfileSpec struct {
	Detections []DetectionRule `json:"detections,omitempty"`
	// +kubebuilder:validation:Enum=allow;flag;redact;require_approval;block
	DefaultAction string `json:"defaultAction,omitempty"`
	// FailureModes per direction (PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT): open|closed.
	FailureModes map[string]string `json:"failureModes,omitempty"`
	Languages    []string          `json:"languages,omitempty"`
	// +kubebuilder:validation:Enum=info;low;medium;high;critical
	FailOn            string   `json:"failOn,omitempty"`
	MaxRiskScore      *int     `json:"maxRiskScore,omitempty"`
	MaxRiskRegression *int     `json:"maxRiskRegression,omitempty"`
	DetectorTimeoutMS int      `json:"detectorTimeoutMs,omitempty"`
	AllowedTopics     []string `json:"allowedTopics,omitempty"`
	BlockedTopics     []string `json:"blockedTopics,omitempty"`
	// AllowedRenderDomains are hosts whose markdown images and links in
	// responses are trusted by the exfiltration detector (TH-EXF-001).
	AllowedRenderDomains []string `json:"allowedRenderDomains,omitempty"`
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
type ScanPolicySpec struct {
	// ImageReferences are glob patterns of images/modelcars the policy covers.
	ImageReferences []string `json:"imageReferences"`
	// RequireSignature requires a cosign/OMS signature by one of the keys or identities.
	RequireSignature bool `json:"requireSignature,omitempty"`
	// PublicKeys are PEM public keys (keyed signing).
	PublicKeys []string `json:"publicKeys,omitempty"`
	// KeylessIdentities are Sigstore keyless identities (issuer + subject regexp).
	KeylessIdentities []KeylessIdentity `json:"keylessIdentities,omitempty"`
	// RequiredAttestations are in-toto predicate types that must be present and pass.
	RequiredAttestations []string `json:"requiredAttestations,omitempty"`
	// Namespaces the policy applies to (empty = all except kube-system).
	Namespaces []string `json:"namespaces,omitempty"`
	// +kubebuilder:validation:Enum=Enforce;Audit
	// +kubebuilder:default=Enforce
	Mode string `json:"mode,omitempty"`
	// Profile is the SecurityProfile used by CI scans for these artifacts.
	Profile string `json:"profile,omitempty"`
	// TransparencyLog requires Rekor inclusion for key-based signatures.
	// Keyless signatures always use the transparency log.
	TransparencyLog bool `json:"transparencyLog,omitempty"`
	// AllowInsecureRegistry permits plain-HTTP registries (development only).
	AllowInsecureRegistry bool `json:"allowInsecureRegistry,omitempty"`
}

// KeylessIdentity is a Sigstore keyless signer identity.
type KeylessIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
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
	Name     string `json:"name"`
	Host     string `json:"host"`
	Priority int    `json:"priority,omitempty"` // failover order
	// CostPer1KInput/Output are decimal strings in USD for cost accounting.
	CostPer1KInput  string `json:"costPer1kInput,omitempty"`
	CostPer1KOutput string `json:"costPer1kOutput,omitempty"`
}

// GatewayPolicySpec binds a gateway route to a SecurityProfile and limits.
type GatewayPolicySpec struct {
	// TargetRef names the Gateway API HTTPRoute (Envoy Gateway, agentgateway, Agent Router).
	TargetRef         string     `json:"targetRef"`
	Profile           string     `json:"profile"`
	Providers         []Provider `json:"providers,omitempty"`
	RequestsPerMinute int        `json:"requestsPerMinute,omitempty"`
	TokensPerMinute   int        `json:"tokensPerMinute,omitempty"`
	// +kubebuilder:validation:Enum=open;closed
	FailureMode string `json:"failureMode,omitempty"`
	// Protocols inspected on this route: LLM_CHAT, MCP, A2A.
	Protocols []string `json:"protocols,omitempty"`
}

// GatewayPolicy attaches Thureon inspection and limits to a gateway route.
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
	Pattern   string   `json:"pattern,omitempty"`
	Enum      []string `json:"enum,omitempty"`
	MaxLength int      `json:"maxLength,omitempty"`
	Deny      []string `json:"deny,omitempty"`
}

// ToolRule matches tool calls; server and tool accept "*" globs.
type ToolRule struct {
	Server string                   `json:"server,omitempty"`
	Tool   string                   `json:"tool,omitempty"`
	Args   map[string]ArgConstraint `json:"args,omitempty"`
}

// AgentPolicySpec is zero-trust tool-call policy for agent identities.
type AgentPolicySpec struct {
	// Agents are SPIFFE ids or globs.
	Agents          []string   `json:"agents"`
	Allow           []ToolRule `json:"allow,omitempty"`
	Deny            []ToolRule `json:"deny,omitempty"`
	RequireApproval []ToolRule `json:"requireApproval,omitempty"`
	// +kubebuilder:validation:Enum=allow;flag;block
	// +kubebuilder:default=block
	DefaultAction string `json:"defaultAction,omitempty"`
	// AllowedPeers are A2A agents (SPIFFE ids/globs) these agents may call.
	AllowedPeers []string `json:"allowedPeers,omitempty"`
	Profile      string   `json:"profile,omitempty"`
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

// RedTeamCampaignSpec schedules a campaign.
type RedTeamCampaignSpec struct {
	// Target is an OpenAI-compatible URL or the name of a TargetAdapter plugin.
	Target   string `json:"target"`
	Model    string `json:"model,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Schedule string `json:"schedule,omitempty"` // cron; empty = run once
	// Suites: smoke, full, regression (built-in attack library and probe files).
	Suites   []string `json:"suites,omitempty"`
	Baseline *int     `json:"baseline,omitempty"`
	// API of the target: openai | responses | anthropic | http.
	// +kubebuilder:default=openai
	API string `json:"api,omitempty"`
	// APIKeySecretRef holds the target API key.
	APIKeySecretRef *SecretKeyRef `json:"apiKeySecretRef,omitempty"`
	// JudgePluginsConfigMap holds plugins.yaml with judge Detector endpoints.
	JudgePluginsConfigMap string `json:"judgePluginsConfigMap,omitempty"`
	// Image overrides the thureon image used by the workflow.
	Image string `json:"image,omitempty"`
}

// SecretKeyRef selects a key of a Secret in the campaign's namespace.
type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// RedTeamCampaignStatus reports the last run.
type RedTeamCampaignStatus struct {
	LastRun    *metav1.Time       `json:"lastRun,omitempty"`
	RiskScore  *int               `json:"riskScore,omitempty"`
	Passed     *bool              `json:"passed,omitempty"`
	Attempted  int                `json:"attempted,omitempty"`
	Succeeded  int                `json:"succeeded,omitempty"`
	Conditions []metav1.Condition `json:"conditions,omitempty"`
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
	Name   string `json:"name"`
	Digest string `json:"digest"`
	// +kubebuilder:validation:Enum=trusted;revoked;reevaluate
	Desired string `json:"desired"`
	Reason  string `json:"reason,omitempty"`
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
