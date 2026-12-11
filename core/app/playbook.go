package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Playbooks runs response playbooks (Phase 18.6) on inspection verdicts:
// when a verdict fires a detection a playbook lists, for an identity its
// scope matches, the playbook quarantines the agent for a bounded time and
// opens a ticket, or, as a dry run, records what it would have done.
//
// An attacker who can make an agent trip a detection can trigger its
// playbooks (T113), so a playbook acts at most MaxRuns times per Window and
// once per agent per Window on this replica, never replaces a quarantine in
// force, ends its quarantine by itself, and takes no action the audit log
// refused to record. Playbooks decide nothing about the request itself:
// the verdict stands as the profile decided it.
type Playbooks struct {
	// Source returns the loaded playbooks (hot-reloaded), each valid and
	// with its defaults set.
	Source      func() []domain.Playbook
	Quarantines *Quarantines
	// Tickets delivers tickets to alert channels (ADR-0030). Nil: a ticket
	// action fails, and the run says so.
	Tickets   ports.AlertNotifier
	Decisions *DecisionLog
	// Audit records every action before it is taken. Optional; when set,
	// an action it refuses to record is not taken.
	Audit ports.Auditor
	Clock ports.Clock
	// OnRun is told the outcome of every triggered playbook: run, dry_run,
	// limited or failed. For metrics. Optional.
	OnRun func(playbook, outcome string)

	mu    sync.Mutex
	state map[string]*playbookRuns
	wg    sync.WaitGroup
}

// playbookRuns is one playbook's rate limit on this replica.
type playbookRuns struct {
	at   []time.Time          // runs within the window, oldest first
	seen map[string]time.Time // agent -> when it was last run on or limited
}

const (
	// playbookTimeout bounds one run's actions (audit, store, channel).
	playbookTimeout = 30 * time.Second
	// maxPlaybookSeen bounds the agents one playbook remembers; past it, a
	// trigger for a new agent is counted as limited and not recorded.
	maxPlaybookSeen = 4096
)

var (
	errNoKillSwitch     = errors.New("no kill switch is configured")
	errNoTicketChannels = errors.New("no ticket channels are configured")
)

// Playbook outcomes (OnRun).
const (
	PlaybookRun     = "run"
	PlaybookDryRun  = "dry_run"
	PlaybookLimited = "limited"
	PlaybookFailed  = "failed"
)

// admission is what the rate limit lets a triggered playbook do.
type admission int

const (
	admitSkip    admission = iota // already acted on this agent in the window
	admitRun                      // run
	admitLimited                  // over the limit: record it once
	admitDropped                  // over the limit, and the agent cannot be remembered
)

// Observe runs the playbooks that verdict v on content c triggers. It does
// not wait for their actions: Wait does.
func (uc *Playbooks) Observe(ctx context.Context, c domain.Content, v domain.Verdict) {
	if uc == nil || uc.Source == nil || len(v.Findings) == 0 {
		return
	}
	agent := c.Attributes[AttrAgent]
	for _, p := range uc.Source() {
		f, ok := p.Trigger(v.Findings)
		if !ok || !domain.AgentMatchesAny(p.Agents, agent) {
			continue
		}
		if p.Enforce && p.Quarantine > 0 {
			if _, held := uc.Quarantines.Get(agent); held {
				continue // already stopped; a person's quarantine is never replaced
			}
		}
		now := uc.Clock.Now()
		admitted := uc.admit(p, agent, now)
		switch admitted {
		case admitSkip:
			continue
		case admitDropped:
			uc.outcome(p, PlaybookLimited)
			continue
		}
		e := domain.DecisionEvent{Time: now, Control: domain.ControlPolicy, Agent: agent, Session: c.Attributes[AttrSession],
			Route: c.Attributes["route"], RequestID: c.RequestID, Direction: c.Direction, Profile: v.Profile,
			Detections: []domain.DetectionID{f.DetectionID}, Actor: p.Actor()}
		switch {
		case admitted == admitLimited:
			e.Kind, e.Action = domain.KindPlaybookLimited, domain.ActionAllow
			e.Reasons = []string{fmt.Sprintf("%s fired, but the playbook reached its rate limit (%d runs per %v on this guard)", f.DetectionID, p.MaxRuns, p.Window)}
			uc.Decisions.Record(ctx, e)
			uc.outcome(p, PlaybookLimited)
			continue
		case !p.Enforce:
			e.Kind, e.Action, e.Reasons = domain.KindPlaybookDryRun, domain.ActionAllow, dryRunReasons(p, f)
			uc.Decisions.Record(ctx, e)
			uc.outcome(p, PlaybookDryRun)
			continue
		}
		uc.wg.Add(1)
		go func() {
			defer uc.wg.Done()
			// The request may end first; the run is not tied to it.
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), playbookTimeout)
			defer cancel()
			uc.run(rctx, p, f, e)
		}()
	}
}

// Wait returns when every started run has finished, for shutdown and tests.
func (uc *Playbooks) Wait() {
	if uc != nil {
		uc.wg.Wait()
	}
}

// admit applies the rate limit of p for agent at now.
func (uc *Playbooks) admit(p domain.Playbook, agent string, now time.Time) admission {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	if uc.state == nil {
		uc.state = map[string]*playbookRuns{}
	}
	s := uc.state[p.Name]
	if s == nil {
		s = &playbookRuns{seen: map[string]time.Time{}}
		uc.state[p.Name] = s
	}
	cutoff := now.Add(-p.Window)
	if t, ok := s.seen[agent]; ok && t.After(cutoff) {
		return admitSkip
	}
	if len(s.seen) >= maxPlaybookSeen {
		for a, t := range s.seen {
			if !t.After(cutoff) {
				delete(s.seen, a)
			}
		}
		if len(s.seen) >= maxPlaybookSeen {
			return admitDropped
		}
	}
	s.seen[agent] = now
	i := 0
	for i < len(s.at) && !s.at[i].After(cutoff) {
		i++
	}
	s.at = s.at[i:]
	if len(s.at) >= p.MaxRuns {
		return admitLimited
	}
	s.at = append(s.at, now)
	return admitRun
}

// run takes the actions of an enforcing playbook and records the run.
func (uc *Playbooks) run(ctx context.Context, p domain.Playbook, f domain.Finding, e domain.DecisionEvent) {
	e.Kind, e.Action = domain.KindPlaybookRun, domain.ActionFlag
	failed := false
	note := func(what string, err error) {
		if err != nil {
			failed, what = true, what+" failed: "+err.Error()
		}
		e.Reasons = append(e.Reasons, what)
	}
	if p.Quarantine > 0 {
		until := e.Time.Add(p.Quarantine)
		untilText := until.UTC().Format(time.RFC3339)
		reason := fmt.Sprintf("%s: %s fired", p.Actor(), f.DetectionID)
		err := uc.audited(ctx, p, "agent.quarantine", e.Agent, map[string]string{"reason": reason, "until": untilText}, func() error {
			if uc.Quarantines == nil {
				return errNoKillSwitch
			}
			// Checked again: a person may have quarantined the agent since.
			if q, held := uc.Quarantines.Get(e.Agent); held {
				return fmt.Errorf("already quarantined by %s", q.By)
			}
			_, err := uc.Quarantines.Add(domain.Quarantine{Agent: e.Agent, Reason: reason, By: p.Actor(), Until: until})
			return err
		})
		if err == nil {
			e.Action = domain.ActionBlock
		}
		note("quarantine until "+untilText, err)
	}
	if p.Ticket != "" {
		err := uc.audited(ctx, p, "playbook.ticket", e.Agent, map[string]string{"channel": p.Ticket}, func() error {
			if uc.Tickets == nil {
				return errNoTicketChannels
			}
			return uc.Tickets.Notify(ctx, p.Ticket, ticketFor(p, f, e))
		})
		note("ticket in "+p.Ticket, err)
	}
	uc.Decisions.Record(ctx, e)
	if failed {
		uc.outcome(p, PlaybookFailed)
		return
	}
	uc.outcome(p, PlaybookRun)
}

// audited records action in the audit log, then applies it; an action the
// log refused is not applied, and a failed one is recorded as failed. The
// error is the refusal or the failure.
func (uc *Playbooks) audited(ctx context.Context, p domain.Playbook, action, subject string, detail map[string]string, apply func() error) error {
	rec := func(action string, detail map[string]string) error {
		if uc.Audit == nil {
			return nil
		}
		return uc.Audit.Record(ctx, domain.AuditRecord{Time: uc.Clock.Now(), Actor: p.Actor(), Action: action, Subject: subject, Detail: detail})
	}
	detail["playbook"] = p.Name
	if err := rec(action, detail); err != nil {
		return fmt.Errorf("audit log unavailable, not done: %w", err)
	}
	if err := apply(); err != nil {
		_ = rec(action+".failed", map[string]string{"playbook": p.Name, "error": err.Error()})
		return err
	}
	return nil
}

// ticketFor is the alert a ticket channel receives: the playbook, the
// agent and how to find the run, never content (SEC-09). Its dedup key is
// stable per agent and window, so a channel that looks tickets up opens
// one per agent per window.
func ticketFor(p domain.Playbook, f domain.Finding, e domain.DecisionEvent) domain.Alert {
	window := domain.AlertRule{Name: p.Actor() + ":" + e.Agent, Cooldown: p.Window}
	return domain.Alert{Rule: p.Actor(), Severity: f.Severity, Count: 1, Collection: "decisions",
		Query: "kind:" + string(domain.KindPlaybookRun) + " agent:" + e.Agent,
		Since: e.Time, Until: e.Time, DedupKey: window.DedupKey(e.Time)}
}

func dryRunReasons(p domain.Playbook, f domain.Finding) []string {
	out := []string{string(f.DetectionID) + " fired; dry run (spec.enforce is off)"}
	if p.Quarantine > 0 {
		out = append(out, fmt.Sprintf("would quarantine the agent for %v", p.Quarantine))
	}
	if p.Ticket != "" {
		out = append(out, "would open a ticket in "+p.Ticket)
	}
	return out
}

func (uc *Playbooks) outcome(p domain.Playbook, outcome string) {
	if uc.OnRun != nil {
		uc.OnRun(p.Name, outcome)
	}
}
