package domain

import (
	"errors"
	"fmt"
	"time"
)

// Playbook is a response playbook (Phase 18.6): when a guard fires one of
// Detections for an agent identity that Agents match, it quarantines the
// agent for a bounded time and opens a ticket. An attacker who can make an
// agent trip a detection can trigger a playbook against it (T113), so every
// playbook is scoped, rate limited and reversible: the quarantine always
// ends by itself, and a person can lift it at once.
type Playbook struct {
	Name       string
	Detections []DetectionID
	// Agents are SPIFFE id patterns, as in AgentPolicy.Agents; none
	// matches nothing.
	Agents []string
	// Quarantine is how long the agent is quarantined (0: no quarantine).
	Quarantine time.Duration
	// Ticket is the alert channel (ADR-0030) a ticket is opened in ("":
	// none).
	Ticket string
	// Enforce runs the actions. A playbook without it is a dry run: each
	// run is recorded with what it would have done, and nothing changes.
	Enforce bool
	// MaxRuns runs per Window, per guard replica; an agent is acted on at
	// most once per Window.
	MaxRuns int
	Window  time.Duration
}

// Playbook bounds and defaults.
const (
	// MaxPlaybookQuarantine is the longest quarantine a playbook may set: a
	// longer one is a person's decision (AgentQuarantine or the Scan API).
	MaxPlaybookQuarantine = 24 * time.Hour
	MinPlaybookQuarantine = time.Minute
	MaxPlaybookDetections = 16
	MaxPlaybookAgents     = 64
	MaxPlaybookRuns       = 100
	DefaultPlaybookRuns   = 5
	MinPlaybookWindow     = time.Minute
	MaxPlaybookWindow     = 24 * time.Hour
	DefaultPlaybookWindow = time.Hour
)

// Decision kinds of playbooks: a playbook acted (playbook_run), would have
// acted (playbook_dry_run), or was triggered past its rate limit and did
// nothing (playbook_limited).
const (
	KindPlaybookRun     DecisionKind = "playbook_run"
	KindPlaybookDryRun  DecisionKind = "playbook_dry_run"
	KindPlaybookLimited DecisionKind = "playbook_limited"
)

// WithDefaults returns p with the default rate limit where none is set.
func (p Playbook) WithDefaults() Playbook {
	if p.MaxRuns == 0 {
		p.MaxRuns = DefaultPlaybookRuns
	}
	if p.Window == 0 {
		p.Window = DefaultPlaybookWindow
	}
	return p
}

// Validate refuses a playbook that could not run as written, or that would
// act without bounds: no trigger, no scope, no action, a quarantine outside
// MinPlaybookQuarantine..MaxPlaybookQuarantine, or a rate limit outside its
// bounds. It checks p as given; call it on WithDefaults.
func (p Playbook) Validate() error {
	switch {
	case p.Name == "":
		return errors.New("a playbook has a name")
	case len(p.Detections) == 0 || len(p.Detections) > MaxPlaybookDetections:
		return fmt.Errorf("detections: 1 to %d", MaxPlaybookDetections)
	case len(p.Agents) == 0 || len(p.Agents) > MaxPlaybookAgents:
		return fmt.Errorf("agents: 1 to %d SPIFFE id patterns", MaxPlaybookAgents)
	case p.Quarantine == 0 && p.Ticket == "":
		return errors.New("actions: set quarantine, ticket or both")
	case p.Quarantine != 0 && (p.Quarantine < MinPlaybookQuarantine || p.Quarantine > MaxPlaybookQuarantine):
		return fmt.Errorf("quarantine: %v to %v (a longer one is a person's decision)", MinPlaybookQuarantine, MaxPlaybookQuarantine)
	case p.MaxRuns < 1 || p.MaxRuns > MaxPlaybookRuns:
		return fmt.Errorf("rateLimit.maxRuns: 1 to %d", MaxPlaybookRuns)
	case p.Window < MinPlaybookWindow || p.Window > MaxPlaybookWindow:
		return fmt.Errorf("rateLimit.window: %v to %v", MinPlaybookWindow, MaxPlaybookWindow)
	}
	for _, a := range p.Agents {
		if err := ValidateSPIFFEPattern(a); err != nil {
			return fmt.Errorf("agents: %w", err)
		}
	}
	return nil
}

// Trigger returns the first of fs whose detection p lists, if any.
func (p Playbook) Trigger(fs []Finding) (Finding, bool) {
	for _, f := range fs {
		for _, id := range p.Detections {
			if f.DetectionID == id {
				return f, true
			}
		}
	}
	return Finding{}, false
}

// Actor is how decisions, audit records and quarantines name the playbook.
func (p Playbook) Actor() string { return "playbook " + p.Name }
