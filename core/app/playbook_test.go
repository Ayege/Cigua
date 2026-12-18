package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

const pbAgent = "spiffe://acme.dev/ns/support/sa/bot"

// probing is the playbook of the Phase 18 exit criterion: quarantine an
// agent that keeps probing after blocks (CG-MT-002) and open a ticket.
func probing(enforce bool) domain.Playbook {
	return domain.Playbook{Name: "probe", Detections: []domain.DetectionID{domain.DetectionProbing},
		Agents: []string{"spiffe://acme.dev/ns/support/*"}, Quarantine: time.Hour, Ticket: "jira", Enforce: enforce}.WithDefaults()
}

type playbookRig struct {
	uc      *Playbooks
	limits  *fakes.PlaybookRuns
	clk     *fakes.Clock
	q       *Quarantines
	tickets *fakes.Notifier
	audit   *fakes.Auditor
	sink    *decisionSink
	runs    map[string]int // outcome -> count (OnRun)
	mu      sync.Mutex
}

func newPlaybookRig(pbs ...domain.Playbook) *playbookRig {
	r := &playbookRig{clk: &fakes.Clock{T: t0}, tickets: &fakes.Notifier{}, audit: &fakes.Auditor{}, sink: &decisionSink{}, runs: map[string]int{}}
	log := &DecisionLog{Publisher: r.sink, Clock: r.clk, IDs: &fakes.IDGen{}}
	r.q = &Quarantines{Clock: r.clk, Decisions: log}
	r.limits = &fakes.PlaybookRuns{}
	r.uc = &Playbooks{Source: func() []domain.Playbook { return pbs }, Runs: r.limits, Quarantines: r.q, Tickets: r.tickets,
		Decisions: log, Audit: r.audit, Clock: r.clk, OnRun: func(_, outcome string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.runs[outcome]++
		}}
	return r
}

// observe runs the playbooks on a verdict that fired id for agent, and
// waits for their actions.
func (r *playbookRig) observe(agent string, id domain.DetectionID) {
	c := domain.Content{RequestID: "r1", Direction: domain.DirectionPrompt,
		Attributes: map[string]string{AttrAgent: agent, AttrSession: "s1"}}
	v := domain.Verdict{Action: domain.ActionBlock, Findings: []domain.Finding{{DetectionID: id, Severity: domain.SeverityHigh}}}
	r.uc.Observe(context.Background(), c, v)
	r.uc.Wait()
}

func (r *playbookRig) kinds() []string {
	r.sink.mu.Lock()
	defer r.sink.mu.Unlock()
	var out []string
	for _, e := range r.sink.events {
		out = append(out, string(e.Kind))
	}
	return out
}

func (r *playbookRig) event(kind domain.DecisionKind) domain.DecisionEvent {
	r.sink.mu.Lock()
	defer r.sink.mu.Unlock()
	for _, e := range r.sink.events {
		if e.Kind == kind {
			return e
		}
	}
	return domain.DecisionEvent{}
}

func audited(a *fakes.Auditor) []string {
	var out []string
	for _, r := range a.Records {
		out = append(out, r.Actor+" "+r.Action+" "+r.Subject)
	}
	return out
}

// The Phase 18 exit criterion: a playbook quarantines the agent, opens a
// ticket, and the audit log shows both.
func TestPlaybookQuarantinesAndOpensATicket(t *testing.T) {
	r := newPlaybookRig(probing(true))
	r.observe(pbAgent, domain.DetectionProbing)

	q, ok := r.q.Get(pbAgent)
	if !ok {
		t.Fatal("the agent is not quarantined")
	}
	if q.By != "playbook probe" || !q.Until.Equal(t0.Add(time.Hour)) || !strings.Contains(q.Reason, "CG-MT-002") {
		t.Fatalf("quarantine = %+v, want one by the playbook, for an hour, naming the detection", q)
	}
	sent := r.tickets.Sent["jira"]
	if len(sent) != 1 || sent[0].Rule != "playbook probe" || sent[0].Severity != domain.SeverityHigh ||
		!strings.Contains(sent[0].Query, pbAgent) || sent[0].DedupKey == "" {
		t.Fatalf("tickets = %+v, want one for the playbook naming the agent", r.tickets.Sent)
	}
	want := "playbook probe agent.quarantine " + pbAgent + ",playbook probe playbook.ticket " + pbAgent
	if got := strings.Join(audited(r.audit), ","); got != want {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	if got := strings.Join(r.kinds(), ","); got != "quarantined,playbook_run" {
		t.Fatalf("decisions = %s, want quarantined,playbook_run", got)
	}
	e := r.event(domain.KindPlaybookRun)
	if e.Agent != pbAgent || e.Session != "s1" || e.RequestID != "r1" || e.Actor != "playbook probe" ||
		e.Action != domain.ActionBlock || len(e.Detections) != 1 || e.Detections[0] != domain.DetectionProbing {
		t.Fatalf("playbook_run = %+v", e)
	}
	if r.runs["run"] != 1 {
		t.Fatalf("outcomes = %v, want one run", r.runs)
	}
}

// A dry run changes nothing and records what it would have done.
func TestPlaybookDryRunChangesNothing(t *testing.T) {
	r := newPlaybookRig(probing(false))
	r.observe(pbAgent, domain.DetectionProbing)
	if _, ok := r.q.Get(pbAgent); ok {
		t.Fatal("a dry run quarantined the agent")
	}
	if len(r.tickets.Sent) != 0 || len(r.audit.Records) != 0 {
		t.Fatalf("a dry run acted: tickets %v, audit %v", r.tickets.Sent, audited(r.audit))
	}
	e := r.event(domain.KindPlaybookDryRun)
	reasons := strings.Join(e.Reasons, "; ")
	if e.Agent != pbAgent || !strings.Contains(reasons, "would quarantine") || !strings.Contains(reasons, "would open a ticket in jira") {
		t.Fatalf("playbook_dry_run = %+v", e)
	}
	if got := strings.Join(r.kinds(), ","); got != "playbook_dry_run" || r.runs["dry_run"] != 1 {
		t.Fatalf("decisions = %s, outcomes %v", got, r.runs)
	}
}

// A playbook acts only on a fired detection it lists, for an identity its
// scope matches.
func TestPlaybookScopeAndTrigger(t *testing.T) {
	for name, tc := range map[string]struct {
		agent string
		id    domain.DetectionID
	}{
		"another detection": {pbAgent, domain.DetectionMultiTurnEscalation},
		"out of scope":      {"spiffe://acme.dev/ns/billing/sa/bot", domain.DetectionProbing},
		"no identity":       {"", domain.DetectionProbing},
		"not a SPIFFE id":   {"support-bot", domain.DetectionProbing},
	} {
		t.Run(name, func(t *testing.T) {
			r := newPlaybookRig(probing(true))
			r.observe(tc.agent, tc.id)
			if len(r.kinds()) != 0 || len(r.tickets.Sent) != 0 || len(r.q.List()) != 0 {
				t.Fatalf("the playbook ran: decisions %v, tickets %v, quarantines %v", r.kinds(), r.tickets.Sent, r.q.List())
			}
		})
	}
	// A detection that did not fire (no finding) triggers nothing.
	r := newPlaybookRig(probing(true))
	r.uc.Observe(context.Background(), domain.Content{Attributes: map[string]string{AttrAgent: pbAgent}},
		domain.Verdict{Detections: []domain.Detection{{ID: domain.DetectionProbing, Score: 1}}})
	r.uc.Wait()
	if len(r.kinds()) != 0 {
		t.Fatalf("a detection that did not fire ran the playbook: %v", r.kinds())
	}
}

// T113: an attacker who makes agents trip the detection gets at most
// MaxRuns runs per window, and one per agent; the rest are recorded once.
func TestPlaybookRateLimit(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		t.Run(fmt.Sprintf("enforce=%v", enforce), func(t *testing.T) {
			p := probing(enforce)
			p.MaxRuns = 2
			r := newPlaybookRig(p)
			agents := []string{pbAgent, "spiffe://acme.dev/ns/support/sa/b2", "spiffe://acme.dev/ns/support/sa/b3"}
			for range 3 {
				for _, a := range agents {
					r.observe(a, domain.DetectionProbing)
				}
			}
			run := domain.KindPlaybookDryRun
			if enforce {
				run = domain.KindPlaybookRun
			}
			count := func(k domain.DecisionKind) (n int) {
				for _, got := range r.kinds() {
					if got == string(k) {
						n++
					}
				}
				return n
			}
			if count(run) != 2 || count(domain.KindPlaybookLimited) != 1 {
				t.Fatalf("decisions = %v, want 2 runs and 1 limited", r.kinds())
			}
			if enforce && (len(r.q.List()) != 2 || len(r.tickets.Sent["jira"]) != 2) {
				t.Fatalf("quarantines %v, tickets %d: want 2 of each", r.q.List(), len(r.tickets.Sent["jira"]))
			}
			if e := r.event(domain.KindPlaybookLimited); e.Agent != agents[2] || !strings.Contains(strings.Join(e.Reasons, " "), "rate limit") {
				t.Fatalf("playbook_limited = %+v", e)
			}
			// After the window the playbook runs again.
			r.clk.T = t0.Add(p.Window + time.Minute)
			r.observe(agents[2], domain.DetectionProbing)
			if count(run) != 3 {
				t.Fatalf("after the window: decisions = %v, want a third run", r.kinds())
			}
		})
	}
}

// Concurrent triggers share one rate limit.
func TestPlaybookRateLimitUnderConcurrency(t *testing.T) {
	p := probing(true)
	r := newPlaybookRig(p)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := domain.Content{Attributes: map[string]string{AttrAgent: fmt.Sprintf("spiffe://acme.dev/ns/support/sa/b%d", i)}}
			r.uc.Observe(context.Background(), c, domain.Verdict{Findings: []domain.Finding{{DetectionID: domain.DetectionProbing}}})
		}()
	}
	wg.Wait()
	r.uc.Wait()
	if n := len(r.q.List()); n != p.MaxRuns {
		t.Fatalf("%d agents quarantined, want %d", n, p.MaxRuns)
	}
}

// A playbook never replaces a quarantine that is already in force: a
// person's indefinite quarantine must not become a one-hour one.
func TestPlaybookKeepsAQuarantineInForce(t *testing.T) {
	r := newPlaybookRig(probing(true))
	if _, err := r.q.Add(domain.Quarantine{Agent: pbAgent, By: "alice", Reason: "hijacked"}); err != nil {
		t.Fatal(err)
	}
	r.observe(pbAgent, domain.DetectionProbing)
	q, _ := r.q.Get(pbAgent)
	if q.By != "alice" || !q.Until.IsZero() {
		t.Fatalf("quarantine = %+v, want alice's, with no end", q)
	}
	if len(r.tickets.Sent) != 0 || r.event(domain.KindPlaybookRun).Kind != "" {
		t.Fatalf("the playbook ran on a quarantined agent: %v", r.kinds())
	}
}

// staleList is a shared quarantine store whose list has not caught up yet
// (a cache-backed client): an entry stored a moment ago is not listed.
type staleList struct{ *sharedQuarantines }

func (staleList) List(context.Context) ([]domain.Quarantine, error) { return nil, nil }

// B501: a quarantine a person set after the playbook's check, which the
// playbook cannot see yet, is never replaced: the playbook's write is
// create-only, and the run says the agent was already quarantined.
func TestPlaybookNeverReplacesAQuarantineSetMeanwhile(t *testing.T) {
	r := newPlaybookRig(probing(true))
	st := &sharedQuarantines{}
	r.q.Store = staleList{st}
	if err := st.Put(context.Background(), domain.Quarantine{Agent: pbAgent, By: "alice", Reason: "hijacked", Source: "api"}); err != nil {
		t.Fatal(err)
	}
	r.observe(pbAgent, domain.DetectionProbing)
	if q := st.entries[pbAgent]; q.By != "alice" || q.Reason != "hijacked" || !q.Until.IsZero() {
		t.Fatalf("stored quarantine = %+v, want alice's, with no end", q)
	}
	e := r.event(domain.KindPlaybookRun)
	if !strings.Contains(strings.Join(e.Reasons, " "), "already quarantined") || r.runs["failed"] != 1 {
		t.Fatalf("playbook_run = %+v, outcomes %v", e, r.runs)
	}
}

// No unaudited automatic change: when the audit log refuses the record,
// the playbook neither quarantines nor opens a ticket, and says so.
func TestPlaybookUnauditedActionIsNotTaken(t *testing.T) {
	r := newPlaybookRig(probing(true))
	r.audit.Err = errors.New("disk full")
	r.observe(pbAgent, domain.DetectionProbing)
	if _, ok := r.q.Get(pbAgent); ok || len(r.tickets.Sent) != 0 {
		t.Fatal("an unaudited action was taken")
	}
	e := r.event(domain.KindPlaybookRun)
	if e.Action != domain.ActionFlag || !strings.Contains(strings.Join(e.Reasons, " "), "audit log unavailable") || r.runs["failed"] != 1 {
		t.Fatalf("playbook_run = %+v, outcomes %v", e, r.runs)
	}
}

// A ticket channel that fails does not undo the quarantine; the audit log
// and the decision say the ticket failed.
func TestPlaybookTicketFailureKeepsTheQuarantine(t *testing.T) {
	r := newPlaybookRig(probing(true))
	r.tickets.Fail = map[string]error{"jira": errors.New("503")}
	r.observe(pbAgent, domain.DetectionProbing)
	if _, ok := r.q.Get(pbAgent); !ok {
		t.Fatal("the quarantine was not made")
	}
	if got := strings.Join(audited(r.audit), ","); !strings.Contains(got, "playbook.ticket.failed") {
		t.Fatalf("audit = %s, want the failed ticket", got)
	}
	e := r.event(domain.KindPlaybookRun)
	if e.Action != domain.ActionBlock || !strings.Contains(strings.Join(e.Reasons, " "), "ticket in jira failed") || r.runs["failed"] != 1 {
		t.Fatalf("playbook_run = %+v, outcomes %v", e, r.runs)
	}
}

// B502: findings the guard decides itself reach the playbooks as a
// detector's do: one it reports (A2A and reasoning binding, CG-MT-003,
// CG-AG-001 flow, CG-AG-008) and a tool call denial (CG-AG-002).
func TestSelfReportedFindingsRunPlaybooks(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-AG-002", Title: "Unauthorized tool call", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: domain.DetectionProviderHistory, Title: "Provider history", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
	})
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionBlock, Reasons: []string{"denied"}}
	}}}
	for name, c := range map[string]struct {
		id     domain.DetectionID
		decide func(insp *InspectContent)
	}{
		"a finding the guard reports": {domain.DetectionProviderHistory, func(insp *InspectContent) {
			insp.Report(context.Background(), domain.DetectionProviderHistory, "history held at the provider",
				domain.Content{RequestID: "r1", Direction: domain.DirectionPrompt, Attributes: map[string]string{AttrAgent: pbAgent}}, domain.ActionBlock)
		}},
		"a tool call denial": {"CG-AG-002", func(insp *InspectContent) {
			uc := &DecideToolCall{Policy: pol, Inspect: insp}
			if _, err := uc.Decide(context.Background(), domain.DefaultProfile(), domain.AgentPolicy{}, domain.ToolCall{Agent: pbAgent, Tool: "delete_all", Server: "s"}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newPlaybookRig(domain.Playbook{Name: "own", Detections: []domain.DetectionID{c.id},
				Agents: []string{pbAgent}, Quarantine: time.Hour, Enforce: true}.WithDefaults())
			c.decide(&InspectContent{Policy: pol, Catalog: cat, Clock: r.clk, IDs: &fakes.IDGen{}, Detectors: &fakes.Detectors{}, Playbooks: r.uc})
			r.uc.Wait()
			if q, ok := r.q.Get(pbAgent); !ok || q.By != "playbook own" {
				t.Fatalf("the finding did not run the playbook: %+v %v", q, ok)
			}
		})
	}
}

// Inspection verdicts reach the playbooks.
func TestInspectRunsPlaybooks(t *testing.T) {
	r := newPlaybookRig(domain.Playbook{Name: "pi", Detections: []domain.DetectionID{"CG-PI-001"},
		Agents: []string{pbAgent}, Quarantine: time.Hour, Enforce: true}.WithDefaults())
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "pi"}}, Funcs: map[string]fakes.DetectorFunc{"pi": detector([]domain.DetectionID{"CG-PI-001"}, 0.9, "")}}
	uc := &InspectContent{Detectors: det,
		Policy: pol, Catalog: testCatalog(t), Clock: r.clk, IDs: &fakes.IDGen{}, Playbooks: r.uc}
	_, err := uc.Inspect(context.Background(), domain.DefaultProfile(),
		domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x"), Attributes: map[string]string{AttrAgent: pbAgent}})
	if err != nil {
		t.Fatal(err)
	}
	r.uc.Wait()
	if _, ok := r.q.Get(pbAgent); !ok {
		t.Fatal("the inspection did not run the playbook")
	}
}

func TestPlaybookValidate(t *testing.T) {
	ok := probing(true)
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*domain.Playbook){
		"no name":             func(p *domain.Playbook) { p.Name = "" },
		"no detection":        func(p *domain.Playbook) { p.Detections = nil },
		"no scope":            func(p *domain.Playbook) { p.Agents = nil },
		"bad scope":           func(p *domain.Playbook) { p.Agents = []string{"bot"} },
		"no action":           func(p *domain.Playbook) { p.Quarantine, p.Ticket = 0, "" },
		"too long":            func(p *domain.Playbook) { p.Quarantine = 25 * time.Hour },
		"too short":           func(p *domain.Playbook) { p.Quarantine = time.Second },
		"too many runs":       func(p *domain.Playbook) { p.MaxRuns = 1000 },
		"window out of range": func(p *domain.Playbook) { p.Window = 48 * time.Hour },
	} {
		p := ok
		change(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// B527: a policy denial of a tool call is a finding that playbooks see, and
// the decision event it produces names the session and where the session id
// came from, as it does for a detector's finding.
func TestPlaybookEventOfAToolCallDenialNamesTheSession(t *testing.T) {
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-AG-002", Title: "Unauthorized call", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	if err != nil {
		t.Fatal(err)
	}
	r := newPlaybookRig(domain.Playbook{Name: "deny", Detections: []domain.DetectionID{"CG-AG-002"},
		Agents: []string{pbAgent}, Quarantine: time.Hour, Enforce: false}.WithDefaults())
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionBlock, Reasons: []string{"denied"}}
	}}}
	insp := &InspectContent{Policy: pol, Publisher: &fakes.Publisher{}, Catalog: cat, Clock: r.clk, IDs: &fakes.IDGen{}, Playbooks: r.uc}
	uc := &DecideToolCall{Policy: pol, Inspect: insp}
	_, err = uc.Decide(context.Background(), domain.DefaultProfile(), domain.AgentPolicy{Name: "p"},
		domain.ToolCall{Agent: pbAgent, Server: "crm", Tool: "delete", Session: "sess-7", SessionSource: domain.SessionOrigin("signed")})
	if err != nil {
		t.Fatal(err)
	}
	r.uc.Wait()
	e := r.event(domain.KindPlaybookDryRun)
	if e.Kind == "" {
		t.Fatalf("no playbook event; kinds %v", r.kinds())
	}
	if e.Session != "sess-7" {
		t.Fatalf("playbook event session = %q, want sess-7", e.Session)
	}
}

// B500: a rate limit store that fails, or is missing, stops the playbook
// (fail closed) and says so; the run is counted as failed.
func TestPlaybookWithoutItsRateLimitDoesNotRun(t *testing.T) {
	for name, set := range map[string]func(r *playbookRig){
		"store error": func(r *playbookRig) { r.limits.Err = errors.New("nats down") },
		"no store":    func(r *playbookRig) { r.uc.Runs = nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := newPlaybookRig(probing(true))
			set(r)
			var failed []string
			r.uc.OnError = func(op string) { failed = append(failed, op) }
			r.observe(pbAgent, domain.DetectionProbing)
			if _, held := r.q.Get(pbAgent); held || len(r.tickets.Sent["jira"]) != 0 {
				t.Fatal("a playbook whose rate limit could not be checked acted")
			}
			e := r.event(domain.KindPlaybookLimited)
			if e.Kind == "" || !strings.Contains(strings.Join(e.Reasons, " "), "fail closed") {
				t.Fatalf("decision events %v, want one playbook_limited naming the failure", r.kinds())
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.runs[PlaybookFailed] != 1 {
				t.Fatalf("outcomes %v, want one failed", r.runs)
			}
		})
	}
}
