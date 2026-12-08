package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	if err := r.sup.Removable(ctx, "no-such-id"); !errors.Is(err, ErrSuppressionNotFound) {
		t.Fatalf("Removable(unknown) = %v, want ErrSuppressionNotFound", err)
	}
	if err := r.sup.Remove(ctx, s.ID, "bob"); err != nil {
		t.Fatal("remove", err)
	}
	if err := r.sup.Remove(ctx, s.ID, "bob"); !errors.Is(err, ErrSuppressionNotFound) {
		t.Fatalf("second remove = %v, want ErrSuppressionNotFound", err)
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
	if got, err := r.alerts.Evaluate(context.Background()); err == nil || len(got) != 1 {
		t.Fatalf("an alert no channel took has fired and its delivery failure is reported: %+v %v", got, err)
	}
	r.notifier.Fail = nil
	r.clock.T = r.clock.T.Add(time.Minute)
	if got, err := r.alerts.Evaluate(context.Background()); err != nil || len(got) != 0 || len(r.notifier.Sent["down"]) != 1 {
		t.Fatalf("the next evaluation retries the delivery without firing again: %+v %v", got, err)
	}
}

// The alert state is read back from the decision log, so a rule whose state
// outlives the store's retention (its cooldown, or the retry window of its
// deliveries) is refused at load: after a restart it could fire again
// (B104).
func TestAlertRuleStateMustFitTheRetention(t *testing.T) {
	r := newAlertRig(t)
	day := 24 * time.Hour
	for _, tc := range []struct {
		name      string
		cooldown  time.Duration
		retention time.Duration
		ok        bool
	}{
		{"retention not known", 60 * day, 0, true},
		{"cooldown within the retention", 7 * day, 30 * day, true},
		{"cooldown as long as the retention", 30 * day, 30 * day, true},
		{"cooldown past the retention", 31 * day, 30 * day, false},
		{"retry window past the retention", time.Minute, time.Hour, false},
	} {
		r.alerts.Rules = []domain.AlertRule{{Name: "slow", View: "blocked-calls", Window: time.Minute, Cooldown: tc.cooldown, Channels: []string{"ops"}}}
		r.alerts.Retention = tc.retention
		if err := r.alerts.Validate(); (err == nil) != tc.ok || err != nil && !strings.Contains(err.Error(), "retention") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// A window or cooldown under a second is refused at load, and a rule that
// carries one anyway is evaluated without a crash.
func TestAlertSubSecondWindowAndCooldown(t *testing.T) {
	r := newAlertRig(t)
	for name, rule := range map[string]domain.AlertRule{
		"window 500ms":      {Name: "fast", View: "blocked-calls", Window: 500 * time.Millisecond, Channels: []string{"ops"}},
		"cooldown 5ms":      {Name: "fast", View: "blocked-calls", Window: time.Hour, Cooldown: 5 * time.Millisecond, Channels: []string{"ops"}},
		"negative cooldown": {Name: "fast", View: "blocked-calls", Window: time.Hour, Cooldown: -time.Minute, Channels: []string{"ops"}},
	} {
		r.alerts.Rules = []domain.AlertRule{rule}
		if err := r.alerts.Validate(); !errors.Is(err, ErrAlert) || !strings.Contains(err.Error(), "fast") {
			t.Errorf("%s: want a validation error naming the rule, got %v", name, err)
		}
	}
	r.alerts.Rules = []domain.AlertRule{{Name: "fast", View: "blocked-calls", Window: 500 * time.Millisecond, Channels: []string{"ops"}}}
	_ = r.decisions.Put(context.Background(), domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	if got, err := r.alerts.Evaluate(context.Background()); err != nil || len(got) != 1 || got[0].DedupKey == "" {
		t.Fatalf("a sub-second rule still evaluates: %+v %v", got, err)
	}
}

// flakyNotifier counts every attempt per channel, also the failed ones.
type flakyNotifier struct {
	fakes.Notifier
	mu       sync.Mutex
	attempts map[string]int
}

func (n *flakyNotifier) Notify(ctx context.Context, ch string, a domain.Alert) error {
	n.mu.Lock()
	if n.attempts == nil {
		n.attempts = map[string]int{}
	}
	n.attempts[ch]++
	n.mu.Unlock()
	return n.Notifier.Notify(ctx, ch, a)
}

func countKind(events []domain.DecisionEvent, kind domain.DecisionKind) int {
	n := 0
	for _, e := range events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// A channel that failed is retried at the following evaluations; a channel
// that took the alert is never sent it again.
func TestAlertRetriesOnlyTheChannelsThatFailed(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: []string{"teams", "opsgenie", "jira"}})
	ctx := context.Background()
	r.notifier.Fail = map[string]error{"opsgenie": errors.New("HTTP 429"), "jira": errors.New("HTTP 503")}
	_ = r.decisions.Put(ctx, domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	got, err := r.alerts.Evaluate(ctx)
	if len(got) != 1 || err == nil || !strings.Contains(err.Error(), "opsgenie") || !strings.Contains(err.Error(), "jira") {
		t.Fatalf("the rule fires and the failed channels are reported: %+v %v", got, err)
	}
	if st := r.alerts.Status()[0]; st.LastFired.IsZero() || len(st.Pending) != 2 || len(st.Failed) != 0 {
		t.Fatalf("status shows the channels still owed: %+v", st)
	}
	r.notifier.Fail = nil // both services recover
	for i := 0; i < 59; i++ {
		r.clock.T = r.clock.T.Add(time.Minute)
		if got, err := r.alerts.Evaluate(ctx); len(got) != 0 || err != nil {
			t.Fatalf("minute %d: %v %v", i, got, err)
		}
	}
	for _, ch := range []string{"teams", "opsgenie", "jira"} {
		if sent := r.notifier.Sent[ch]; len(sent) != 1 || sent[0].DedupKey != got[0].DedupKey {
			t.Errorf("%s: want the one alert exactly once, got %+v", ch, sent)
		}
	}
	if st := r.alerts.Status()[0]; len(st.Pending) != 0 || len(st.Failed) != 0 {
		t.Fatalf("nothing is owed after the retries: %+v", st)
	}
	if fired, late := countKind(r.sink.events, domain.KindAlertFired), countKind(r.sink.events, domain.KindAlertDelivered); fired != 1 || late != 2 {
		t.Fatalf("one firing and two late deliveries are recorded: %d %d", fired, late)
	}
}

// A channel that keeps failing is retried with backoff a bounded number of
// times, then given up, and the give-up is recorded.
func TestAlertDeliveryGivesUpAfterBoundedAttempts(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: []string{"jira"}})
	n := &flakyNotifier{}
	n.Fail = map[string]error{"jira": errors.New("HTTP 401")}
	r.alerts.Notifier = n
	ctx := context.Background()
	_ = r.decisions.Put(ctx, domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	failures := 0
	for i := 0; i < 45; i++ {
		got, err := r.alerts.Evaluate(ctx)
		if (len(got) == 1) != (i == 0) {
			t.Fatalf("minute %d: the rule fires once: %+v", i, got)
		}
		if err != nil {
			failures++
		}
		r.clock.T = r.clock.T.Add(time.Minute)
	}
	if n.attempts["jira"] != alertDeliveryAttempts || failures != alertDeliveryAttempts {
		t.Fatalf("want %d attempts, each reported: %d attempts, %d errors", alertDeliveryAttempts, n.attempts["jira"], failures)
	}
	if st := r.alerts.Status()[0]; len(st.Pending) != 0 || len(st.Failed) != 1 || st.Failed[0] != "jira" {
		t.Fatalf("status shows the channel that was given up: %+v", st)
	}
	failed, gaveUp := countKind(r.sink.events, domain.KindAlertDeliveryFailed), 0
	for _, e := range r.sink.events {
		gaveUp += len(reasonValues(e, reasonFailed))
	}
	if fired := countKind(r.sink.events, domain.KindAlertFired); fired != 1 || failed != alertDeliveryAttempts || gaveUp != 1 {
		t.Fatalf("the firing, every failed attempt and the give-up are recorded: %d fired, %d failed, %d given up", fired, failed, gaveUp)
	}
}

// barrierNotifier holds every notification until all of them are in flight.
type barrierNotifier struct {
	fakes.Notifier
	mu      sync.Mutex
	waiting int
	all     chan struct{}
}

func (n *barrierNotifier) Notify(ctx context.Context, ch string, a domain.Alert) error {
	n.mu.Lock()
	if n.waiting--; n.waiting == 0 {
		close(n.all)
	}
	n.mu.Unlock()
	select {
	case <-n.all:
	case <-ctx.Done():
		return ctx.Err()
	}
	return n.Notifier.Notify(ctx, ch, a)
}

// A slow channel does not hold the others: the channels of a firing are
// notified at the same time.
func TestAlertChannelsAreNotifiedTogether(t *testing.T) {
	channels := []string{"teams", "opsgenie", "jira"}
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: channels})
	n := &barrierNotifier{waiting: len(channels), all: make(chan struct{})}
	r.alerts.Notifier = n
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = r.decisions.Put(ctx, domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	if got, err := r.alerts.Evaluate(ctx); err != nil || len(got) != 1 {
		t.Fatalf("the channels were not notified together: %+v %v", got, err)
	}
	for _, ch := range channels {
		if len(n.Sent[ch]) != 1 {
			t.Errorf("%s: %d alerts", ch, len(n.Sent[ch]))
		}
	}
}

// gateNotifier holds every notification until released, and counts how many
// are held at once.
type gateNotifier struct {
	fakes.Notifier
	entered chan struct{}
	release chan struct{}
	held    atomic.Int32
	most    atomic.Int32
}

func (n *gateNotifier) Notify(ctx context.Context, ch string, a domain.Alert) error {
	held := n.held.Add(1)
	defer n.held.Add(-1)
	for m := n.most.Load(); held > m && !n.most.CompareAndSwap(m, held); m = n.most.Load() {
	}
	n.entered <- struct{}{}
	select {
	case <-n.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return n.Notifier.Notify(ctx, ch, a)
}

// Rules are evaluated together, a bounded number at a time: rules whose
// channels hang do not wait for one another (B102).
func TestAlertRulesAreEvaluatedTogetherUpToABound(t *testing.T) {
	var rules []domain.AlertRule
	for i := range alertRuleWorkers + 2 {
		rules = append(rules, domain.AlertRule{Name: fmt.Sprintf("blocked-%d", i), View: "blocked-calls", Window: time.Hour, Channels: []string{"ops"}})
	}
	r := newAlertRig(t, rules...)
	n := &gateNotifier{entered: make(chan struct{}, len(rules)), release: make(chan struct{})}
	r.alerts.Notifier = n
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = r.decisions.Put(ctx, domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	type result struct {
		fired []domain.Alert
		err   error
	}
	done := make(chan result, 1)
	go func() {
		fired, err := r.alerts.Evaluate(ctx)
		done <- result{fired, err}
	}()
	for i := range alertRuleWorkers {
		select {
		case <-n.entered:
		case <-ctx.Done():
			t.Fatalf("only %d rules were notified before the first one finished: rules are evaluated one after another", i)
		}
	}
	// No further rule starts while the bound is taken.
	select {
	case <-n.entered:
		t.Fatalf("a rule started beyond the bound of %d", alertRuleWorkers)
	case <-time.After(100 * time.Millisecond):
	}
	close(n.release)
	res := <-done
	if res.err != nil || len(res.fired) != len(rules) || len(n.Sent["ops"]) != len(rules) {
		t.Fatalf("every rule fires and is delivered: %d fired, %d sent, %v", len(res.fired), len(n.Sent["ops"]), res.err)
	}
	for i, a := range res.fired {
		if a.Rule != rules[i].Name {
			t.Errorf("alert %d is %s: alerts come in rule order", i, a.Rule)
		}
	}
	if most := n.most.Load(); most > alertRuleWorkers {
		t.Fatalf("%d rules were notified at once, the bound is %d", most, alertRuleWorkers)
	}
}

// A channel that may hold the alert already (a ticket create that timed out)
// is not sent it again: the unknown outcome is recorded instead.
func TestAlertWithUnknownOutcomeIsNotSentAgain(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: []string{"jira"}})
	n := &flakyNotifier{}
	n.Fail = map[string]error{"jira": &domain.AlertDeliveryError{Err: errors.New("HTTP 504"), Unknown: true}}
	r.alerts.Notifier = n
	ctx := context.Background()
	_ = r.decisions.Put(ctx, domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	if got, err := r.alerts.Evaluate(ctx); len(got) != 1 || err == nil || !strings.Contains(err.Error(), "may hold the alert") {
		t.Fatalf("the unknown outcome is reported: %+v %v", got, err)
	}
	for i := 0; i < 59; i++ {
		r.clock.T = r.clock.T.Add(time.Minute)
		if got, err := r.alerts.Evaluate(ctx); len(got) != 0 || err != nil {
			t.Fatalf("minute %d: %v %v", i, got, err)
		}
	}
	if n.attempts["jira"] != 1 {
		t.Fatalf("want one request, got %d", n.attempts["jira"])
	}
	if st := r.alerts.Status()[0]; len(st.Pending) != 0 || len(st.Failed) != 1 {
		t.Fatalf("status shows the channel as failed: %+v", st)
	}
	if gaveUp := countKind(r.sink.events, domain.KindAlertDeliveryFailed); gaveUp != 1 {
		t.Fatalf("the unknown outcome is recorded once: %d", gaveUp)
	}
}

// A channel that asked to wait is not retried before that.
func TestAlertRetryWaitsAsLongAsTheChannelAsked(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: []string{"github"}})
	n := &flakyNotifier{}
	n.Fail = map[string]error{"github": &domain.AlertDeliveryError{Err: errors.New("HTTP 403"), RetryAfter: 5 * time.Minute}}
	r.alerts.Notifier = n
	ctx := context.Background()
	_ = r.decisions.Put(ctx, domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	_, _ = r.alerts.Evaluate(ctx)
	n.Fail = nil
	for i := 1; i <= 5; i++ {
		r.clock.T = r.clock.T.Add(time.Minute)
		_, _ = r.alerts.Evaluate(ctx)
		if want := map[bool]int{false: 1, true: 2}[i == 5]; n.attempts["github"] != want {
			t.Fatalf("minute %d: %d attempts, want %d", i, n.attempts["github"], want)
		}
	}
	if len(n.Sent["github"]) != 1 {
		t.Fatalf("the alert is delivered once the wait is over: %+v", n.Sent)
	}
}

// storeLog writes the decision log into the decision store, as the store
// service does.
type storeLog struct {
	store *fakes.Records[domain.DecisionEvent]
}

func (s storeLog) PublishDecisions(ctx context.Context, es ...domain.DecisionEvent) error {
	return s.store.Put(ctx, es...)
}

// restart replaces the evaluator with a new one over the same stores, as a
// new process would.
func (r *alertRig) restart() {
	old := r.alerts
	r.alerts = &Alerts{FindingStore: old.FindingStore, DecisionStore: old.DecisionStore, FindingFields: old.FindingFields,
		DecisionFields: old.DecisionFields, Views: old.Views, Rules: old.Rules, Suppressions: old.Suppressions, Notifier: old.Notifier,
		Clock: old.Clock, Log: old.Log, LinkBase: old.LinkBase}
}

// A restart neither fires a rule again within its cooldown nor forgets the
// channel a firing still owes: the state comes back from the decision log.
func TestAlertStateSurvivesARestart(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: 2 * time.Hour, Cooldown: time.Hour,
		Severity: domain.SeverityHigh, Channels: []string{"teams", "opsgenie", "jira"}})
	r.alerts.Log = &DecisionLog{Publisher: storeLog{r.decisions}, Clock: r.clock, IDs: &fakes.IDGen{}}
	ctx := context.Background()
	r.notifier.Fail = map[string]error{"opsgenie": errors.New("HTTP 503")}
	_ = r.decisions.Put(ctx, domain.DecisionEvent{ID: "call", Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	first, err := r.alerts.Evaluate(ctx)
	if len(first) != 1 || err == nil {
		t.Fatalf("the rule fires and opsgenie fails: %+v %v", first, err)
	}
	for i := 0; i < 5; i++ {
		r.restart()
		r.clock.T = r.clock.T.Add(time.Minute)
		if got, err := r.alerts.Evaluate(ctx); len(got) != 0 || err == nil == (i == 0) {
			t.Fatalf("restart %d: a rule in its cooldown fired again or the retry went wrong: %+v %v", i, got, err)
		}
		if st := r.alerts.Status()[0]; !st.LastFired.Equal(t0) || len(st.Pending) != map[bool]int{true: 1}[i == 0] {
			t.Fatalf("restart %d: status %+v", i, st)
		}
		r.notifier.Fail = nil // opsgenie is back after the first restart
	}
	for _, ch := range []string{"teams", "opsgenie", "jira"} {
		if sent := r.notifier.Sent[ch]; len(sent) != 1 || sent[0] != first[0] {
			t.Errorf("%s: want the one alert exactly once, got %+v", ch, sent)
		}
	}
	r.restart()
	r.clock.T = t0.Add(time.Hour)
	if got, err := r.alerts.Evaluate(ctx); err != nil || len(got) != 1 || got[0].DedupKey == first[0].DedupKey {
		t.Fatalf("after the cooldown the rule fires again under a new key: %+v %v", got, err)
	}
}

// Every failed attempt is in the decision log, so a store that restarts
// before each evaluation (a crash loop) keeps the backoff the channel asked
// for and gives the channel up after alertDeliveryAttempts in all (B105).
func TestAlertRetryLimitHoldsAcrossRestarts(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: 4 * time.Hour, Channels: []string{"teams", "jira"}})
	r.alerts.Log = &DecisionLog{Publisher: storeLog{r.decisions}, Clock: r.clock, IDs: &fakes.IDGen{}}
	n := &flakyNotifier{}
	n.Fail = map[string]error{"jira": &domain.AlertDeliveryError{Err: errors.New("HTTP 429"), RetryAfter: 10 * time.Minute}}
	r.alerts.Notifier = n
	ctx := context.Background()
	_ = r.decisions.Put(ctx, domain.DecisionEvent{ID: "call", Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	for i := 0; i < 3*alertDeliveryAttempts; i++ { // an evaluation every 5 minutes, each in a new process
		got, _ := r.alerts.Evaluate(ctx)
		if len(got) != map[bool]int{true: 1}[i == 0] {
			t.Fatalf("evaluation %d: the rule fires once: %+v", i, got)
		}
		// The channel asked for 10 minutes: one attempt every other evaluation.
		if want := min(1+i/2, alertDeliveryAttempts); n.attempts["jira"] != want {
			t.Fatalf("evaluation %d: %d attempts, want %d", i, n.attempts["jira"], want)
		}
		r.restart()
		r.clock.T = r.clock.T.Add(5 * time.Minute)
	}
	_, _ = r.alerts.Evaluate(ctx)
	if n.attempts["teams"] != 1 {
		t.Fatalf("teams took the alert once: %d", n.attempts["teams"])
	}
	if st := r.alerts.Status()[0]; len(st.Pending) != 0 || len(st.Failed) != 1 || st.Failed[0] != "jira" {
		t.Fatalf("after the restarts jira is given up: %+v", st)
	}
	page, _ := r.decisions.Query(ctx, domain.Query{})
	var failed []domain.DecisionEvent
	for _, e := range page.Items {
		if e.Kind == domain.KindAlertDeliveryFailed {
			failed = append(failed, e)
		}
	}
	if len(failed) != alertDeliveryAttempts || !strings.Contains(failed[0].Reasons[len(failed[0].Reasons)-1], "HTTP 429") {
		t.Fatalf("each failed attempt is recorded with its error: %+v", failed)
	}
}

// A firing interrupted by shutdown is in the decision log with what each
// channel got, so the next process sends only what is missing.
func TestAlertFiringInterruptedByShutdownIsRecorded(t *testing.T) {
	r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: []string{"teams", "jira"}})
	r.alerts.Log = &DecisionLog{Publisher: storeLog{r.decisions}, Clock: r.clock, IDs: &fakes.IDGen{}}
	ctx, cancel := context.WithCancel(context.Background())
	r.alerts.Notifier = notifyFunc(func(ctx context.Context, ch string, a domain.Alert) error {
		if ch == "jira" {
			cancel() // the process stops while jira is being told
			return ctx.Err()
		}
		return r.notifier.Notify(ctx, ch, a)
	})
	_ = r.decisions.Put(ctx, domain.DecisionEvent{ID: "call", Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
	if _, err := r.alerts.Evaluate(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("want the shutdown reported, got %v", err)
	}
	r.restart()
	r.alerts.Notifier = r.notifier
	r.clock.T = r.clock.T.Add(time.Minute)
	if got, err := r.alerts.Evaluate(context.Background()); err != nil || len(got) != 0 {
		t.Fatalf("the next process fired again: %+v %v", got, err)
	}
	if len(r.notifier.Sent["teams"]) != 1 || len(r.notifier.Sent["jira"]) != 1 {
		t.Fatalf("each channel gets the alert once: %+v", r.notifier.Sent)
	}
}

type notifyFunc func(context.Context, string, domain.Alert) error

func (f notifyFunc) Notify(ctx context.Context, ch string, a domain.Alert) error {
	return f(ctx, ch, a)
}

// publishFunc is a decision publisher.
type publishFunc func(context.Context, ...domain.DecisionEvent) error

func (f publishFunc) PublishDecisions(ctx context.Context, es ...domain.DecisionEvent) error {
	return f(ctx, es...)
}

// An error text that reads like a stored marker is never read as one after
// a restart: the error is stored after "error: ", and an event written
// before that, which ends with the bare error text, is read without it
// (B327).
func TestAlertErrorTextIsNotReadAsAMarker(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		bare       bool // stored as before B327
	}{
		{"delivered", "delivered: jira", false},
		{"failed", "failed: jira", false},
		{"delivered stored bare", "delivered: jira", true},
		{"failed stored bare", "failed: jira", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newAlertRig(t, domain.AlertRule{Name: "blocked", View: "blocked-calls", Window: time.Hour, Channels: []string{"teams", "jira"}})
			store := storeLog{r.decisions}
			r.alerts.Log = &DecisionLog{Clock: r.clock, IDs: &fakes.IDGen{}, Publisher: publishFunc(func(ctx context.Context, es ...domain.DecisionEvent) error {
				for i, e := range es {
					if tc.bare {
						e.Reasons = slices.Clone(e.Reasons)
						for j, reason := range e.Reasons {
							e.Reasons[j] = strings.TrimPrefix(reason, reasonError)
						}
						es[i] = e
					}
				}
				return store.PublishDecisions(ctx, es...)
			})}
			n := &flakyNotifier{}
			n.Fail = map[string]error{"jira": errors.New(tc.text)}
			r.alerts.Notifier = n
			ctx := context.Background()
			_ = r.decisions.Put(ctx, domain.DecisionEvent{ID: "call", Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
			if got, err := r.alerts.Evaluate(ctx); len(got) != 1 || err == nil {
				t.Fatalf("the rule fires and jira fails: %+v %v", got, err)
			}
			r.restart()
			n.Fail = nil
			r.clock.T = r.clock.T.Add(time.Minute)
			if _, err := r.alerts.Evaluate(ctx); err != nil {
				t.Fatal(err)
			}
			if n.attempts["jira"] != 2 || len(n.Sent["jira"]) != 1 {
				t.Fatalf("jira is retried after the restart: %d attempts, sent %+v", n.attempts["jira"], n.Sent["jira"])
			}
		})
	}
}
