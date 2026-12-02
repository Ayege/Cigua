package domain

import "time"

// Plan is the set of tools an agent declared for one task before it started
// (Phase 17.6). A tool call outside the plan is a goal-hijack signal: the
// agent is doing something it did not set out to do.
type Plan struct {
	Agent   string // SPIFFE id
	Session string // task or session id the agent runs under
	// Tools are "server/tool" globs ("*" matches any run of characters).
	Tools     []string
	Submitted time.Time
	ExpiresAt time.Time
	// ReplacedBy is the approver that replaced the plan, if any.
	ReplacedBy string
}
