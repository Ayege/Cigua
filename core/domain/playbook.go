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
	// MaxRuns runs per Window, over all guard replicas that share a flow
	// store (-flow-store=jetstream) and per replica otherwise; an agent is
	// acted on at most once per Window (B500).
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

// SlidingWindow is a sliding-window rate limit: the times of the events it
// admitted that are still within the window.
type SlidingWindow []time.Time

// Admit drops the times span or more before now and admits an event at now
// when fewer than limit remain.
func (w *SlidingWindow) Admit(now time.Time, span time.Duration, limit int) bool {
	kept := (*w)[:0]
	for _, t := range *w {
		if now.Sub(t) < span {
			kept = append(kept, t)
		}
	}
	*w = kept
	if len(kept) >= limit {
		return false
	}
	*w = append(kept, now)
	return true
}

// PlaybookAdmission is what a playbook's rate limit lets a trigger do.
type PlaybookAdmission int

const (
	AdmitSkip    PlaybookAdmission = iota // already acted on this agent in the window
	AdmitRun                              // run
	AdmitLimited                          // over the limit: record it once
	AdmitDropped                          // over the limit, and the agent cannot be remembered
)

// MaxPlaybookSeen bounds the agents one playbook remembers; past it, a
// trigger for a new agent is dropped (AdmitDropped) and not recorded.
const MaxPlaybookSeen = 4096

// PlaybookRuns is one playbook's rate limit state: when it ran within the
// window, and when each agent was last run on or limited. Every store
// applies Admit to it, in memory or under a compare-and-swap, so the rule is
// one (B500).
type PlaybookRuns struct {
	Runs SlidingWindow        `json:"runs,omitempty"`
	Seen map[string]time.Time `json:"seen,omitempty"`
}

// Admit applies the rate limit for agent (a key of it: the store may keep a
// keyed hash) at now: at most maxRuns runs per window, and one trigger per
// agent per window, remembering at most maxSeen agents. A trigger over the
// limit still marks the agent, so it is recorded once.
func (s *PlaybookRuns) Admit(agent string, now time.Time, window time.Duration, maxRuns, maxSeen int) PlaybookAdmission {
	if s.Seen == nil {
		s.Seen = map[string]time.Time{}
	}
	cutoff := now.Add(-window)
	if t, ok := s.Seen[agent]; ok && t.After(cutoff) {
		return AdmitSkip
	}
	if len(s.Seen) >= maxSeen {
		for a, t := range s.Seen {
			if !t.After(cutoff) {
				delete(s.Seen, a)
			}
		}
		if len(s.Seen) >= maxSeen {
			return AdmitDropped
		}
	}
	s.Seen[agent] = now
	if !s.Runs.Admit(now, window, maxRuns) {
		return AdmitLimited
	}
	return AdmitRun
}
