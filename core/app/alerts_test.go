package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

type alertRig struct {
	clock     *fakes.Clock
	findings  *fakes.Records[domain.Finding]
	decisions *fakes.Records[domain.DecisionEvent]
	sink      *decisionSink
	notifier  *fakes.Notifier
	sup       *Suppressions
	alerts    *Alerts
}

func newAlertRig(t *testing.T, rules ...domain.AlertRule) *alertRig {
	t.Helper()
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-DLP-001", Title: "pii", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
	})
	ff, df := FindingFields(cat), DecisionFields()
	r := &alertRig{clock: &fakes.Clock{T: t0}, sink: &decisionSink{}, notifier: &fakes.Notifier{}}
	r.findings = &fakes.Records[domain.Finding]{Match: ff.Match, Time: func(f domain.Finding) time.Time { return f.Time }}
	r.decisions = &fakes.Records[domain.DecisionEvent]{Match: df.Match, Time: func(d domain.DecisionEvent) time.Time { return d.Time }}
	log := &DecisionLog{Publisher: r.sink, Clock: r.clock, IDs: &fakes.IDGen{}}
	r.sup = &Suppressions{Store: &fakes.Suppressions{}, Clock: r.clock, IDs: &fakes.IDGen{}, Log: log, FindingFields: ff, DecisionFields: df}
	r.alerts = &Alerts{FindingStore: r.findings, DecisionStore: r.decisions, FindingFields: ff, DecisionFields: df,
		Views: []domain.View{
			{Name: "high", Collection: "findings", Query: "severity>=high"},
			{Name: "blocked-calls", Collection: "decisions", Query: "kind:tool_call action:block"},
		},
		Rules: rules, Suppressions: r.sup, Notifier: r.notifier, Clock: r.clock, Log: log, LinkBase: "https://console.example/"}
	if err := r.alerts.Validate(); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *alertRig) finding(agent string, sev domain.Severity, action domain.Action, ago time.Duration) {
	_ = r.findings.Put(context.Background(), domain.Finding{ID: agent + ago.String(), DetectionID: "CG-PI-001", Severity: sev, Action: action,
		Time: r.clock.T.Add(-ago), Attributes: map[string]string{AttrAgent: agent}})
}

func TestAlertFiresOnceThenAfterCooldown(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "pi-burst", View: "high", Threshold: 2, Window: 10 * time.Minute, Channels: []string{"ops"}})
	ctx := context.Background()
	r.finding("a", domain.SeverityHigh, domain.ActionFlag, time.Minute)
	if got, _ := r.alerts.Evaluate(ctx); len(got) != 0 {
		t.Fatalf("below threshold fired: %+v", got)
	}
	r.finding("b", domain.SeverityCritical, domain.ActionBlock, 2*time.Minute)
	r.finding("c", domain.SeverityLow, domain.ActionFlag, time.Minute)     // not in the view
	r.finding("d", domain.SeverityHigh, domain.ActionFlag, 20*time.Minute) // outside the window
	got, err := r.alerts.Evaluate(ctx)
	if err != nil || len(got) != 1 || got[0].Count != 2 || len(r.notifier.Sent["ops"]) != 1 {
		t.Fatalf("want one alert counting 2: %+v %v", got, err)
	}
	if a := got[0]; a.Link != "https://console.example/findings?q=severity%3E%3Dhigh" || a.DedupKey == "" || a.Collection != "findings" {
		t.Fatalf("alert fields: %+v", a)
	}
	if got, _ := r.alerts.Evaluate(ctx); len(got) != 0 {
		t.Fatal("a rule fires at most once per cooldown")
	}
	r.clock.T = r.clock.T.Add(11 * time.Minute)
	r.finding("e", domain.SeverityHigh, domain.ActionFlag, 0)
	r.finding("f", domain.SeverityHigh, domain.ActionFlag, 0)
	if got, _ := r.alerts.Evaluate(ctx); len(got) != 1 || len(r.notifier.Sent["ops"]) != 2 {
		t.Fatalf("after the cooldown it fires again: %+v", got)
	}
	fired := 0
	for _, e := range r.sink.events {
		if e.Kind == domain.KindAlertFired {
			fired++
		}
	}
	if fired != 2 {
		t.Fatalf("every firing is in the decision log: %d", fired)
	}
}

// Suppressions hide matching records from alerts until they expire, and
// never hide a blocked record.
func TestSuppressionsNeverHideBlocks(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "pi", View: "high", Window: time.Hour, Cooldown: time.Second, Channels: []string{"ops"}})
	ctx := context.Background()
	s, err := r.sup.Create(ctx, domain.Suppression{Collection: "findings", Query: "agent:spiffe://acme/noisy", Reason: "known test agent",
		By: "alice", Expires: r.clock.T.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	r.finding("spiffe://acme/noisy", domain.SeverityHigh, domain.ActionFlag, time.Minute)
	if got, _ := r.alerts.Evaluate(ctx); len(got) != 0 {
		t.Fatalf("a suppressed flag must not alert: %+v", got)
	}
	r.finding("spiffe://acme/noisy", domain.SeverityHigh, domain.ActionBlock, 2*time.Minute)
	r.clock.T = r.clock.T.Add(2 * time.Second)
	got, _ := r.alerts.Evaluate(ctx)
	if len(got) != 1 || got[0].Count != 1 || got[0].Suppressed != 1 {
		t.Fatalf("a block always counts; the flag stays hidden: %+v", got)
	}
	r.clock.T = r.clock.T.Add(2 * time.Hour) // suppression expired; records are now outside the window
	r.finding("spiffe://acme/noisy", domain.SeverityHigh, domain.ActionFlag, 0)
	if got, _ := r.alerts.Evaluate(ctx); len(got) != 1 || got[0].Suppressed != 0 {
		t.Fatalf("an expired suppression hides nothing: %+v", got)
	}
	if ok, err := r.sup.Remove(ctx, s.ID, "bob"); !ok || err != nil {
		t.Fatal("remove", ok, err)
	}
	kinds := map[domain.DecisionKind]string{}
	for _, e := range r.sink.events {
		kinds[e.Kind] = e.Actor
	}
	if kinds[domain.KindSuppressionCreated] != "alice" || kinds[domain.KindSuppressionRemoved] != "bob" {
		t.Fatalf("suppression changes are recorded with the actor: %v", kinds)
	}
}

func TestSuppressionValidation(t *testing.T) {
	r := newAlertRig(t)
	ctx := context.Background()
	ok := domain.Suppression{Collection: "decisions", Query: "kind:tool_call tool:refund", Reason: "r", By: "alice", Expires: r.clock.T.Add(time.Hour)}
	for name, mutate := range map[string]func(*domain.Suppression){
		"no reason":      func(s *domain.Suppression) { s.Reason = " " },
		"no approver":    func(s *domain.Suppression) { s.By = "" },
		"past expiry":    func(s *domain.Suppression) { s.Expires = r.clock.T },
		"too long":       func(s *domain.Suppression) { s.Expires = r.clock.T.Add(MaxSuppressionTTL + time.Hour) },
		"time bound":     func(s *domain.Suppression) { s.Query = "tool:refund since:1h" },
		"no filter":      func(s *domain.Suppression) { s.Query = "" },
		"bad field":      func(s *domain.Suppression) { s.Query = "nosuchfield:x" },
		"bad collection": func(s *domain.Suppression) { s.Collection = "secrets" },
	} {
		s := ok
		mutate(&s)
		if _, err := r.sup.Create(ctx, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := r.sup.Create(ctx, ok); err != nil {
		t.Fatal(err)
	}
}

func TestAlertRuleValidationAndFailingChannel(t *testing.T) {
	r := newAlertRig(t)
	for name, rule := range map[string]domain.AlertRule{
		"unknown view": {Name: "x", View: "nope", Window: time.Minute, Channels: []string{"ops"}},
		"no channel":   {Name: "x", View: "high", Window: time.Minute},
		"no window":    {Name: "x", View: "high", Channels: []string{"ops"}},
		"bad query":    {Name: "x", View: "high", Query: "nosuchfield:1", Window: time.Minute, Channels: []string{"ops"}},
	} {
		r.alerts.Rules = []domain.AlertRule{rule}
		if err := r.alerts.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r.alerts.Rules = []domain.AlertRule{{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: []string{"down", "ops"}}}
	r.notifier.Fail = map[string]error{"down": errors.New("unreachable")}
	_ = r.decisions.Put(context.Background(), domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	got, err := r.alerts.Evaluate(context.Background())
	if err == nil || len(got) != 1 || len(r.notifier.Sent["ops"]) != 1 {
		t.Fatalf("a failing channel is reported and does not stop the others: %+v %v", got, err)
	}
	r.alerts.Rules[0].Channels = []string{"down"}
	r.clock.T = r.clock.T.Add(2 * time.Hour)
	_ = r.decisions.Put(context.Background(), domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: r.clock.T})
	if got, err := r.alerts.Evaluate(context.Background()); err == nil || len(got) != 0 {
		t.Fatalf("an alert no channel took is not fired: %+v %v", got, err)
	}
	r.notifier.Fail = nil
	if got, _ := r.alerts.Evaluate(context.Background()); len(got) != 1 {
		t.Fatal("the next evaluation retries it")
	}
}
