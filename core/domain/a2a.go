package domain

import "time"

// A2ARefKind is the kind of an A2A identifier the guard binds (B209).
type A2ARefKind string

// A2A identifiers: a context groups the tasks and messages of one
// conversation; a task is one unit of work. Both are bound to the agent
// identity that first used them (ADR-0048).
const (
	A2AContext A2ARefKind = "context"
	A2ATask    A2ARefKind = "task"
)

// A2ARef names one A2A context or task.
type A2ARef struct {
	Kind A2ARefKind
	ID   string
}

// A2A binding scopes (AgentPolicy.A2ABinding, B236).
const (
	// A2ABindIdentity, the default: an id belongs to the identity that
	// first used it, from any of its sessions (ADR-0048).
	A2ABindIdentity = "identity"
	// A2ABindSession: an id belongs to the identity and the verified
	// session (SessionOrigin.Verified) that first used it, and an exchange
	// that names an id needs a verified session.
	A2ABindSession = "session"
)

// A2ABinding records which agent identity owns an A2A context or task. The
// session is recorded, and enforced only under A2ABindSession (B236).
type A2ABinding struct {
	Ref       A2ARef
	Agent     string
	Session   string
	Created   time.Time
	ExpiresAt time.Time
}

// ActiveAt reports whether the binding is live at t.
func (b A2ABinding) ActiveAt(t time.Time) bool { return t.Before(b.ExpiresAt) }
