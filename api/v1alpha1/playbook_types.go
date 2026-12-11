package v1alpha1

import (
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/core/domain"
)

// ResponsePlaybookSpec says what every guard does when it fires one of
// Detections for an agent identity that Agents match (Phase 18.6): it
// quarantines the agent for a bounded time and opens a ticket. Without
// enforce the playbook is a dry run: each run is recorded as a
// playbook_dry_run decision and nothing changes.
type ResponsePlaybookSpec struct {
	// Detections are the catalog ids that trigger the playbook when a guard
	// fires one of them (for example CG-MT-002, probing after blocks).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=64
	Detections []string `json:"detections"`
	// Agents are the identities the playbook may act on: SPIFFE ids or
	// patterns, as in AgentPolicy.spec.agents.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^(\*|spiffe://\*|spiffe://[a-z0-9._-]{1,255}(/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*|\.\.[A-Za-z0-9._-]+))*(/?\*)?)$`
	Agents  []string        `json:"agents"`
	Actions PlaybookActions `json:"actions"`
	// RateLimit bounds the runs on each guard replica (default 5 per hour).
	// An agent is acted on at most once per window.
	RateLimit *PlaybookRateLimit `json:"rateLimit,omitempty"`
	// Enforce runs the actions. Off by default: a new playbook is a dry run
	// until its decisions show it triggers only where it should.
	Enforce bool `json:"enforce,omitempty"`
}

// PlaybookActions are what a run does; at least one is set.
// +kubebuilder:validation:XValidation:rule="has(self.quarantine) || has(self.ticket)",message="set quarantine, ticket or both"
type PlaybookActions struct {
	Quarantine *PlaybookQuarantine `json:"quarantine,omitempty"`
	Ticket     *PlaybookTicket     `json:"ticket,omitempty"`
}

// PlaybookQuarantine quarantines the agent at every guard that shares the
// quarantine store (cigua-guard --state=kubernetes), or at the guard that
// ran the playbook. The quarantine always ends: a longer one is a person's
// decision (AgentQuarantine).
type PlaybookQuarantine struct {
	// +kubebuilder:validation:Minimum=60
	// +kubebuilder:validation:Maximum=86400
	DurationSeconds int `json:"durationSeconds"`
}

// PlaybookTicket opens a ticket in an alert channel (ADR-0030) of the
// guard's -playbook-channels file: jira, github, servicenow, or any other
// channel type.
type PlaybookTicket struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Channel string `json:"channel"`
}

// PlaybookRateLimit is MaxRuns runs per WindowSeconds on each guard.
type PlaybookRateLimit struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	MaxRuns int `json:"maxRuns,omitempty"`
	// +kubebuilder:validation:Minimum=60
	// +kubebuilder:validation:Maximum=86400
	WindowSeconds int `json:"windowSeconds,omitempty"`
}

// ResponsePlaybook quarantines an agent and opens a ticket when a guard
// fires a detection for it (Phase 18.6).
// +kubebuilder:object:root=true
type ResponsePlaybook struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ResponsePlaybookSpec `json:"spec"`
}

// ResponsePlaybookList lists playbooks.
// +kubebuilder:object:root=true
type ResponsePlaybookList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ResponsePlaybook `json:"items"`
}

// ToDomain converts the playbook, with its defaults, and validates it.
func (p *ResponsePlaybook) ToDomain() (domain.Playbook, error) {
	s := p.Spec
	out := domain.Playbook{Name: p.Name, Agents: s.Agents, Enforce: s.Enforce}
	for _, id := range s.Detections {
		out.Detections = append(out.Detections, domain.DetectionID(id))
	}
	if q := s.Actions.Quarantine; q != nil {
		if q.DurationSeconds <= 0 {
			return out, fmt.Errorf("responseplaybook %s: actions.quarantine.durationSeconds is required", p.Name)
		}
		out.Quarantine = time.Duration(q.DurationSeconds) * time.Second
	}
	if t := s.Actions.Ticket; t != nil {
		if t.Channel == "" {
			return out, fmt.Errorf("responseplaybook %s: actions.ticket.channel is required", p.Name)
		}
		out.Ticket = t.Channel
	}
	if r := s.RateLimit; r != nil {
		out.MaxRuns, out.Window = r.MaxRuns, time.Duration(r.WindowSeconds)*time.Second
	}
	out = out.WithDefaults()
	if err := out.Validate(); err != nil {
		return out, fmt.Errorf("responseplaybook %s: %w", p.Name, err)
	}
	return out, nil
}
