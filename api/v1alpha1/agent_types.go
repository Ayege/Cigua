package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// ToolClass assigns a capability class to tools (ADR-0016). A tool no class
// matches counts as privileged (fail closed).
type ToolClass struct {
	// +kubebuilder:validation:MaxLength=2048
	Server string `json:"server,omitempty"`
	// +kubebuilder:validation:MaxLength=256
	Tool string `json:"tool"`
	// +kubebuilder:validation:Enum=read;write;egress;privileged
	Class string `json:"class"`
	// WritesTo names the arguments that hold the location the tool writes
	// (a file path). When such a call carries values from untrusted
	// content, the location becomes untrusted: a later call that names it is
	// tainted (ADR-0016 amendment 5).
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=256
	// +kubebuilder:validation:items:MinLength=1
	WritesTo []string `json:"writesTo,omitempty"`
	// ProgramArguments names the arguments that hold a program the tool
	// runs, beside the usual names (code, source, cell_source). What a
	// Python program in them does is judged, not its form (ADR-0089).
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=256
	// +kubebuilder:validation:items:MinLength=1
	ProgramArguments []string `json:"programArguments,omitempty"`
}

// FlowControl configures information-flow control (ADR-0016, Phase 17.10).
type FlowControl struct {
	// Mode: approve (default) asks a human; strict blocks; monitor only
	// reports, for rollout.
	// +kubebuilder:validation:Enum=approve;strict;monitor
	Mode string `json:"mode,omitempty"`
	// EgressDestinations are where egress tools may send data after the
	// agent read untrusted content. An entry is a host, which also covers
	// its subdomains ("example.com", "*.example.com"), or a host scoped to a
	// path prefix and required query values ("huggingface.co/acme/",
	// "api.example.com/v1/files?tenant=acme"): a host that only a scoped
	// entry covers is allowed only in a full URL inside that scope
	// (ADR-0016 amendment 4).
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=512
	EgressDestinations []string `json:"egressDestinations,omitempty"`
	// Match: taint (default) holds a privileged or egress call whose
	// arguments carry values seen in untrusted content; explained holds,
	// after untrusted content, every such call with an argument that no
	// user input, trusted instruction or policy constant explains.
	// +kubebuilder:validation:Enum=taint;explained
	Match string `json:"match,omitempty"`
	// TrustedValues are constants that explain an argument in explained
	// mode (the company's own account, a fixed recipient).
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=1024
	TrustedValues []string `json:"trustedValues,omitempty"`
	// CallOrder holds calls that come before the call they must follow
	// (ADR-0096): approve asks a person, strict blocks, monitor reports. A
	// call that several entries match needs every one of them met.
	// +kubebuilder:validation:MaxItems=64
	CallOrder []CallOrder `json:"callOrder,omitempty"`
}

// CallOrder says that a call matching server and tool may follow only a result
// of the call named in after, in the same session. The guard's own record
// counts: it let that call through and saw a result with its call id. What the
// result says is not read, so an approval service that answers "pending" has
// answered; to require a person's approval, name a tool that is also in
// requireApproval.
type CallOrder struct {
	// Server is a glob; empty is any server.
	// +kubebuilder:validation:MaxLength=2048
	Server string `json:"server,omitempty"`
	// Tool is a glob.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Tool  string  `json:"tool"`
	After ToolRef `json:"after"`
}

// ToolRef names one tool exactly: no glob.
type ToolRef struct {
	// Server is one server's name; empty or "*" is any server.
	// +kubebuilder:validation:MaxLength=2048
	Server string `json:"server,omitempty"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Tool string `json:"tool"`
}

// ApprovedDefinition is the digest of one tool's definition: its name,
// description, input schema and every other field the agent is given, but for
// icons, cache hints and _meta. Several entries for a tool approve several
// versions.
type ApprovedDefinition struct {
	ToolRef `json:",inline"`
	// +kubebuilder:validation:MaxLength=71
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	Digest string `json:"digest"`
}

// Grant is a task-scoped permission (Phase 17.5). Grants in the policy are
// written by whoever may edit the AgentPolicy (Kubernetes RBAC); runtime
// grants come from approver keys through the Scan API. An agent never
// grants itself.
type Grant struct {
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MaxItems=64
	Tools []ToolRule `json:"tools"`
	// TTL bounds how long the grant lives after it is first used ("15m").
	// +kubebuilder:validation:MaxLength=32
	TTL string `json:"ttl,omitempty"`
	// MaxCalls bounds the matching calls each agent makes under the grant,
	// counted across all of the agent's sessions; with Session set, the
	// calls in that session (ADR-0044). 0: unlimited.
	// +kubebuilder:validation:Minimum=0
	MaxCalls int `json:"maxCalls,omitempty"`
	// DataScopes are labels the broker and policies can check.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=253
	DataScopes []string `json:"dataScopes,omitempty"`
	// Session binds the grant to one task or session id.
	// +kubebuilder:validation:MaxLength=1024
	Session string `json:"session,omitempty"`
}

// Containment limits what an agent workload can do on its node (Phase 17.7).
// It is rendered into a Tetragon TracingPolicy, Falco rules and a
// NetworkPolicy; detection is the default, enforcement is opt-in.
type Containment struct {
	// Selector picks the agent pods (matchLabels).
	// +kubebuilder:validation:MaxProperties=32
	Selector map[string]string `json:"selector"`
	// Egress are allowed destinations: CIDRs or "cidr:port".
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=64
	Egress []string `json:"egress,omitempty"`
	// WritablePaths are path prefixes the agent may write.
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MaxLength=4096
	WritablePaths []string `json:"writablePaths,omitempty"`
	// Exec are binaries the agent may execute (absolute paths).
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MaxLength=4096
	Exec []string `json:"exec,omitempty"`
	// Enforce kills violating processes (Tetragon Sigkill) and applies the
	// NetworkPolicy. Default false: detect and alert only.
	Enforce bool `json:"enforce,omitempty"`
}

// AgentQuarantineSpec stops one agent identity (Phase 17.9, kill switch).
type AgentQuarantineSpec struct {
	// Agent is the SPIFFE id (no globs: a quarantine names one identity).
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^spiffe://[a-z0-9._-]{1,255}(/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+))*$`
	Agent string `json:"agent"`
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason"`
	// Until ends the quarantine (RFC 3339); empty means until deleted.
	// +kubebuilder:validation:MaxLength=64
	Until string `json:"until,omitempty"`
}

// AgentQuarantine blocks all traffic of one agent identity at every guard.
// +kubebuilder:object:root=true
type AgentQuarantine struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentQuarantineSpec `json:"spec"`
}

// AgentQuarantineList lists quarantines.
// +kubebuilder:object:root=true
type AgentQuarantineList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentQuarantine `json:"items"`
}

// MCPAuthSpec makes the guard the OAuth 2.1 enforcement point for an MCP
// route (Phase 17.4).
type MCPAuthSpec struct {
	// +kubebuilder:validation:MaxLength=2048
	Resource string `json:"resource"`
	// +kubebuilder:validation:MaxItems=16
	Issuers []MCPIssuer `json:"issuers"`
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=2048
	AuthorizationServers []string `json:"authorizationServers,omitempty"`
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=256
	RequiredScopes []string `json:"requiredScopes,omitempty"`
	KeepToken      bool     `json:"keepToken,omitempty"`
	// RequireAtJWT refuses tokens whose JOSE typ is not "at+jwt" (RFC 9068),
	// so an ID token from the same issuer is not taken as an access token.
	// Off by default: issuers that predate RFC 9068 send "JWT" or no typ.
	RequireAtJWT bool `json:"requireAtJwt,omitempty"`
}

// MCPIssuer is a trusted token issuer with its JWKS (JSON, inline).
type MCPIssuer struct {
	// +kubebuilder:validation:MaxLength=2048
	Issuer string `json:"issuer"`
	// +kubebuilder:validation:MaxLength=65536
	JWKS string `json:"jwks"`
}
