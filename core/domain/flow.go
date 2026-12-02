package domain

import "time"

// Information-flow control (ADR-0016) and task grants (Phase 17.5).

// ToolClassName is a tool's capability class.
type ToolClassName string

// Tool classes. A tool no class matches is privileged (fail closed).
const (
	ClassRead       ToolClassName = "read"
	ClassWrite      ToolClassName = "write"
	ClassEgress     ToolClassName = "egress"     // sends data out
	ClassPrivileged ToolClassName = "privileged" // money, identity, deletion, code execution
)

// ToolClass assigns a class to tools matching server and tool globs.
type ToolClass struct {
	Server, Tool string
	Class        ToolClassName
}

// Flow modes.
const (
	FlowApprove = "approve" // default: a human decides
	FlowStrict  = "strict"  // block
	FlowMonitor = "monitor" // report only (rollout)
)

// Provenance labels segments by source (ADR-0016).
type Provenance string

// Provenance labels.
const (
	ProvTrusted   Provenance = "trusted"   // system prompt, operator configuration
	ProvUser      Provenance = "user"      // authenticated principal input
	ProvUntrusted Provenance = "untrusted" // tool results, retrieval, files, other agents, extracted media
)

// Grant is a task-scoped permission. Grants come from the AgentPolicy (whoever
// may edit it) or from an approver at runtime; never from the agent itself.
type Grant struct {
	ID         string
	Name       string
	Agent      string // runtime grants: the identity granted
	Tools      []ToolRule
	TTL        time.Duration // from first use; 0: no limit
	MaxCalls   int           // 0: unlimited
	DataScopes []string
	Session    string // bind to one session (empty: any)
	GrantedBy  string
	ExpiresAt  time.Time // runtime grants: absolute expiry
}

// Quarantine stops all traffic of one agent identity (Phase 17.9).
type Quarantine struct {
	Agent  string
	Reason string
	By     string
	Since  time.Time
	Until  time.Time // zero: until lifted
	Source string    // "crd" or "api"
}
