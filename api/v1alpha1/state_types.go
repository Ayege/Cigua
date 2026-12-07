package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Shared guard state (prod hardening; ADR-0027). With --state=kubernetes the
// guard keeps approvals, runtime grants, grant use counters and runtime
// quarantines in these resources instead of process memory, so every replica
// sees the same state and a single-use approval is used at most once
// (optimistic concurrency on resourceVersion). Everything lives in spec: one
// Update is one compare-and-swap.

// ToolApprovalSpec is one human-approval request for an exact tool call.
type ToolApprovalSpec struct {
	// CallHash binds the approval to agent + server + tool + canonical
	// arguments, and to the session when the call had one.
	CallHash string `json:"callHash"`
	Agent    string `json:"agent"`
	Server   string `json:"server,omitempty"`
	Tool     string `json:"tool"`
	// Session is the session the call was made in; empty for none.
	Session string `json:"session,omitempty"`
	// Arguments are the exact arguments, as JSON.
	Arguments string `json:"arguments,omitempty"`
	// +kubebuilder:validation:Enum=pending;approved;denied;used;expired
	Status    string       `json:"status"`
	Reason    string       `json:"reason,omitempty"`
	Approver  string       `json:"approver,omitempty"`
	Created   metav1.Time  `json:"created"`
	Decided   *metav1.Time `json:"decided,omitempty"`
	ExpiresAt metav1.Time  `json:"expiresAt"`
}

// ToolApproval is a held tool call waiting for, or carrying, a human decision.
// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=tapproval
// +kubebuilder:printcolumn:name="Tool",type=string,JSONPath=`.spec.tool`
// +kubebuilder:printcolumn:name="Status",type=string,JSONPath=`.spec.status`
// +kubebuilder:printcolumn:name="Agent",type=string,JSONPath=`.spec.agent`
type ToolApproval struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ToolApprovalSpec `json:"spec"`
}

// ToolApprovalList lists approvals.
// +kubebuilder:object:root=true
type ToolApprovalList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ToolApproval `json:"items"`
}

// AgentGrantSpec is a runtime task grant created by an approver.
type AgentGrantSpec struct {
	Agent      string     `json:"agent"`
	Tools      []ToolRule `json:"tools"`
	TTLSeconds int64      `json:"ttlSeconds,omitempty"`
	// MaxCalls bounds the agent's calls under the grant, counted across all
	// its sessions; with Session set, the calls in that session (ADR-0044).
	MaxCalls   int         `json:"maxCalls,omitempty"`
	DataScopes []string    `json:"dataScopes,omitempty"`
	Session    string      `json:"session,omitempty"`
	GrantedBy  string      `json:"grantedBy"`
	ExpiresAt  metav1.Time `json:"expiresAt"`
}

// AgentGrant gives one agent task-scoped tools until it expires.
// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=tgrant
// +kubebuilder:printcolumn:name="Agent",type=string,JSONPath=`.spec.agent`
// +kubebuilder:printcolumn:name="Expires",type=string,JSONPath=`.spec.expiresAt`
type AgentGrant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentGrantSpec `json:"spec"`
}

// AgentGrantList lists grants.
// +kubebuilder:object:root=true
type AgentGrantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentGrant `json:"items"`
}

// GrantUsageSpec counts calls under one grant by one agent: in every session
// of the agent, or in the grant's own session when the grant names one
// (ADR-0044).
type GrantUsageSpec struct {
	GrantID string `json:"grantId"`
	Agent   string `json:"agent"`
	// Session is the grant's session; empty for a grant that covers every
	// session of the agent.
	Session  string      `json:"session,omitempty"`
	Calls    int         `json:"calls"`
	FirstUse metav1.Time `json:"firstUse"`
}

// GrantUsage is a fleet-wide use counter for a grant (maxCalls, ttl).
// +kubebuilder:object:root=true
type GrantUsage struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              GrantUsageSpec `json:"spec"`
}

// GrantUsageList lists usage counters.
// +kubebuilder:object:root=true
type GrantUsageList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GrantUsage `json:"items"`
}
