package domain

import (
	"fmt"
	"regexp"
	"time"
)

// A2ARefKind is the kind of an A2A identifier the guard binds.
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

// A2A binding scopes (AgentPolicy.A2ABinding).
const (
	// A2ABindIdentity, the default: an id belongs to the identity that
	// first used it, from any of its sessions (ADR-0048).
	A2ABindIdentity = "identity"
	// A2ABindSession: an id belongs to the identity and the verified
	// session (SessionOrigin.Verified) that first used it, and an exchange
	// that names an id needs a verified session.
	A2ABindSession = "session"
)

// Bounds of spec.a2a.delegateTTL, which the CRD states too. Below a minute
// the clocks of two guard replicas decide; past 30 days it is no limit.
const (
	MinA2ADelegateTTL = time.Minute
	MaxA2ADelegateTTL = 720 * time.Hour
	// A2ADelegateTTLPattern is a duration in whole hours, minutes and seconds.
	A2ADelegateTTLPattern = `^([0-9]{1,6}[hms])+$`
)

var a2aDelegateTTL = regexp.MustCompile(A2ADelegateTTLPattern)

// ParseA2ADelegateTTL parses spec.a2a.delegateTTL ("8h", "1h30m").
func ParseA2ADelegateTTL(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || !a2aDelegateTTL.MatchString(s) || d < MinA2ADelegateTTL || d > MaxA2ADelegateTTL {
		return 0, fmt.Errorf("%q is not a duration from 1m to 720h in h, m and s", CapField(s))
	}
	return d, nil
}

// A2ABinding records which agent identity owns an A2A context or task. The
// session is recorded, and enforced only under A2ABindSession.
type A2ABinding struct {
	Ref       A2ARef
	Agent     string
	Session   string
	Created   time.Time
	ExpiresAt time.Time
}

// ActiveAt reports whether the binding is live at t.
func (b A2ABinding) ActiveAt(t time.Time) bool { return t.Before(b.ExpiresAt) }
