package app

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Alerting and suppression (ADR-0030). Rules reuse the saved views and the
// query language of search (ADR-0028); suppressions reuse the same query
// language. Neither changes an enforcement decision: they only decide what
// is counted for alerts.

// Alerting limits.
const (
	// MaxSuppressionTTL is the longest a suppression may last.
	MaxSuppressionTTL = 30 * 24 * time.Hour
	// alertCountCap bounds the records read per rule evaluation; counts at
	// the cap are reported as at least the cap.
	alertCountCap = 10000
)

// ErrAlert wraps rule and suppression validation errors.
var ErrAlert = errors.New("invalid alert configuration")

// recordSource is one collection to count over: its store and field registry.
type recordSource[T any] struct {
	store  ports.RecordStore[T]
	fields *FieldSet[T]
}

// count returns how many records match q, and how many of those an active
// suppression hides. A record whose action is block is never hidden.
func (s recordSource[T]) count(ctx context.Context, q domain.Query, sup []domain.Query) (n, hidden int, err error) {
	action, _ := s.fields.Lookup("action")
	q.Limit = MaxQueryLimit
	for {
		page, err := s.store.Query(ctx, q)
		if err != nil {
			return n, hidden, err
		}
		for _, rec := range page.Items {
			if suppressed(s.fields, sup, rec, action) {
				hidden++
				continue
			}
			n++
		}
		if page.Next == "" || n+hidden >= alertCountCap {
			return n, hidden, nil
		}
		q.Cursor = page.Next
	}
}

func suppressed[T any](fs *FieldSet[T], sup []domain.Query, rec T, action Field[T]) bool {
	if action.Get != nil {
		for _, a := range action.Get(rec) {
			if a == domain.ActionBlock.String() {
				return false
			}
		}
	}
	for _, q := range sup {
		if fs.Match(q, rec) {
			return true
		}
	}
	return false
}

// Suppressions manages suppressions: created by an approver with a reason
// and an expiry, recorded in the decision log (and the audit log by the
// caller), and read by alert evaluation.
type Suppressions struct {
	Store          ports.SuppressionStore
	Clock          ports.Clock
	IDs            ports.IDGen
	Log            *DecisionLog // optional
	FindingFields  *FieldSet[domain.Finding]
	DecisionFields *FieldSet[domain.DecisionEvent]
}

// Create validates and stores a suppression. By must be the approver's name
// from its key; the query must parse for its collection and may not carry
// time bounds (the expiry is the time bound).
func (uc *Suppressions) Create(ctx context.Context, s domain.Suppression) (domain.Suppression, error) {
	if err := uc.Validate(s); err != nil {
		return s, err
	}
	s.ID, s.Created = uc.IDs.NewID(), uc.Clock.Now()
	if err := uc.Store.Create(ctx, s); err != nil {
		return s, err
	}
	uc.record(ctx, domain.KindSuppressionCreated, s, s.By)
	return s, nil
}

// Validate checks a suppression before it is created, so a caller can audit
// only valid changes.
func (uc *Suppressions) Validate(s domain.Suppression) error {
	now := uc.Clock.Now()
	if strings.TrimSpace(s.Reason) == "" || s.By == "" {
		return fmt.Errorf("%w: a suppression needs a reason and an approver", ErrAlert)
	}
	if !s.Expires.After(now) || s.Expires.Sub(now) > MaxSuppressionTTL {
		return fmt.Errorf("%w: expiry must be in the future and at most %s away", ErrAlert, MaxSuppressionTTL)
	}
	q, err := uc.parse(s.Collection, s.Query, now)
	if err != nil {
		return err
	}
	if !q.Since.IsZero() || !q.Until.IsZero() {
		return fmt.Errorf("%w: a suppression query has no since/until; its expiry bounds it", ErrAlert)
	}
	if len(q.Filters) == 0 && len(q.Text) == 0 {
		return fmt.Errorf("%w: a suppression must be narrowed by a filter", ErrAlert)
	}
	return nil
}

// Remove deletes a suppression before it expires.
func (uc *Suppressions) Remove(ctx context.Context, id, by string) (bool, error) {
	all, err := uc.Store.List(ctx)
	if err != nil {
		return false, err
	}
	ok, err := uc.Store.Delete(ctx, id)
	if err != nil || !ok {
		return ok, err
	}
	for _, s := range all {
		if s.ID == id {
			uc.record(ctx, domain.KindSuppressionRemoved, s, by)
		}
	}
	return true, nil
}

// Active returns the suppressions in effect now.
func (uc *Suppressions) Active(ctx context.Context) ([]domain.Suppression, error) {
	if uc == nil || uc.Store == nil {
		return nil, nil
	}
	all, err := uc.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	now := uc.Clock.Now()
	var out []domain.Suppression
	for _, s := range all {
		if s.Active(now) {
			out = append(out, s)
		}
	}
	return out, nil
}

// queries returns the parsed queries of the active suppressions for one
// collection (none on a nil receiver).
func (uc *Suppressions) queries(ctx context.Context, collection string) ([]domain.Query, error) {
	active, err := uc.Active(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.Query
	for _, s := range active {
		if s.Collection != collection {
			continue
		}
		q, err := uc.parse(s.Collection, s.Query, uc.Clock.Now())
		if err != nil {
			continue // validated at creation; a registry change may have broken it
		}
		out = append(out, q)
	}
	return out, nil
}

func (uc *Suppressions) parse(collection, query string, now time.Time) (domain.Query, error) {
	switch collection {
	case uc.FindingFields.Name:
		return uc.FindingFields.Parse(query, now)
	case uc.DecisionFields.Name:
		return uc.DecisionFields.Parse(query, now)
	}
	return domain.Query{}, fmt.Errorf("%w: unknown collection %q", ErrAlert, collection)
}

func (uc *Suppressions) record(ctx context.Context, kind domain.DecisionKind, s domain.Suppression, actor string) {
	uc.Log.Record(ctx, domain.DecisionEvent{Kind: kind, Actor: actor,
		Reasons: []string{s.Collection + ": " + s.Query, "reason: " + s.Reason, "expires: " + s.Expires.UTC().Format(time.RFC3339)}})
}

// Alerts evaluates alert rules over the store and delivers the alerts that
// fire. A rule fires at most once per cooldown (deduplicated in memory; a
// restart may repeat the last alert once).
type Alerts struct {
	FindingStore   ports.FindingStore
	DecisionStore  ports.DecisionStore
	FindingFields  *FieldSet[domain.Finding]
	DecisionFields *FieldSet[domain.DecisionEvent]
	Views          []domain.View
	Rules          []domain.AlertRule
	Suppressions   *Suppressions // optional
	Notifier       ports.AlertNotifier
	Clock          ports.Clock
	Log            *DecisionLog // optional: records alert_fired
	// LinkBase prefixes links to the matching records, e.g. the console URL
	// or the store's "https://…/v1"; the link is LinkBase/<collection>?q=…
	LinkBase string

	mu   sync.Mutex
	last map[string]time.Time
}

// Validate checks every rule against the views and the query language.
func (uc *Alerts) Validate() error {
	seen := map[string]bool{}
	for _, r := range uc.Rules {
		if r.Name == "" || seen[r.Name] {
			return fmt.Errorf("%w: rule names must be set and unique (%q)", ErrAlert, r.Name)
		}
		seen[r.Name] = true
		if r.Window <= 0 || len(r.Channels) == 0 || r.Threshold < 0 {
			return fmt.Errorf("%w: rule %s needs a window, a channel and a threshold of at least 1", ErrAlert, r.Name)
		}
		if _, _, err := uc.query(r, time.Now()); err != nil {
			return fmt.Errorf("rule %s: %w", r.Name, err)
		}
	}
	return nil
}

// query builds the rule's query: the view's, then the rule's, bounded to
// the window (a tighter since in the query wins).
func (uc *Alerts) query(r domain.AlertRule, now time.Time) (domain.View, domain.Query, error) {
	var view domain.View
	for _, v := range uc.Views {
		if v.Name == r.View {
			view = v
		}
	}
	if view.Name == "" {
		return view, domain.Query{}, fmt.Errorf("%w: unknown view %q", ErrAlert, r.View)
	}
	text := strings.TrimSpace(view.Query + " " + r.Query)
	var q domain.Query
	var err error
	switch view.Collection {
	case uc.FindingFields.Name:
		q, err = uc.FindingFields.Parse(text, now)
	case uc.DecisionFields.Name:
		q, err = uc.DecisionFields.Parse(text, now)
	default:
		err = fmt.Errorf("%w: view %s has unknown collection %q", ErrAlert, view.Name, view.Collection)
	}
	if err != nil {
		return view, q, err
	}
	if from := now.Add(-r.Window); q.Since.Before(from) {
		q.Since = from
	}
	return view, q, nil
}

// Evaluate checks every rule once and returns the alerts that fired. A rule
// whose query or delivery fails is skipped and reported in the error; the
// other rules still run.
func (uc *Alerts) Evaluate(ctx context.Context) ([]domain.Alert, error) {
	now := uc.Clock.Now()
	var fired []domain.Alert
	var errs []error
	for _, r := range uc.Rules {
		a, ok, err := uc.evaluate(ctx, r, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %s: %w", r.Name, err))
		}
		if ok {
			fired = append(fired, a)
		}
	}
	return fired, errors.Join(errs...)
}

func (uc *Alerts) evaluate(ctx context.Context, r domain.AlertRule, now time.Time) (domain.Alert, bool, error) {
	cooldown := r.Cooldown
	if cooldown <= 0 {
		cooldown = r.Window
	}
	uc.mu.Lock()
	if uc.last == nil {
		uc.last = map[string]time.Time{}
	}
	last, seen := uc.last[r.Name]
	uc.mu.Unlock()
	if seen && now.Sub(last) < cooldown {
		return domain.Alert{}, false, nil
	}
	view, q, err := uc.query(r, now)
	if err != nil {
		return domain.Alert{}, false, err
	}
	sup, err := uc.Suppressions.queries(ctx, view.Collection)
	if err != nil {
		return domain.Alert{}, false, err
	}
	var n, hidden int
	if view.Collection == uc.FindingFields.Name {
		n, hidden, err = recordSource[domain.Finding]{uc.FindingStore, uc.FindingFields}.count(ctx, q, sup)
	} else {
		n, hidden, err = recordSource[domain.DecisionEvent]{uc.DecisionStore, uc.DecisionFields}.count(ctx, q, sup)
	}
	if err != nil {
		return domain.Alert{}, false, err
	}
	threshold := max(r.Threshold, 1)
	if n < threshold {
		return domain.Alert{}, false, nil
	}
	text := strings.TrimSpace(view.Query + " " + r.Query)
	a := domain.Alert{Rule: r.Name, Severity: r.Severity, Count: n, Suppressed: hidden, Collection: view.Collection, Query: text,
		Since: q.Since, Until: now, DedupKey: r.Name + ":" + strconv.FormatInt(now.Unix()/int64(cooldown.Seconds()), 10)}
	if uc.LinkBase != "" {
		a.Link = strings.TrimRight(uc.LinkBase, "/") + "/" + view.Collection + "?q=" + url.QueryEscape(text)
	}
	var errs []error
	for _, ch := range r.Channels {
		if err := uc.Notifier.Notify(ctx, ch, a); err != nil {
			errs = append(errs, fmt.Errorf("channel %s: %w", ch, err))
		}
	}
	if len(errs) == len(r.Channels) {
		// Nobody was told: not fired, so the next evaluation retries.
		return domain.Alert{}, false, errors.Join(errs...)
	}
	uc.mu.Lock()
	uc.last[r.Name] = now
	uc.mu.Unlock()
	uc.Log.Record(ctx, domain.DecisionEvent{Kind: domain.KindAlertFired, Time: now,
		Reasons: []string{"rule " + r.Name + ": " + strconv.Itoa(n) + " records", a.Query}})
	return a, true, errors.Join(errs...)
}

// Run evaluates the rules every interval until ctx ends, reporting errors
// to report (which may be nil).
func (uc *Alerts) Run(ctx context.Context, every time.Duration, report func(error)) {
	if len(uc.Rules) == 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := uc.Evaluate(ctx); err != nil && report != nil {
			report(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RuleStatus is one rule and when it last fired (zero if never, since start).
type RuleStatus struct {
	Rule      domain.AlertRule
	LastFired time.Time
}

// Status lists the rules with their last firing.
func (uc *Alerts) Status() []RuleStatus {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	out := make([]RuleStatus, 0, len(uc.Rules))
	for _, r := range uc.Rules {
		out = append(out, RuleStatus{Rule: r, LastFired: uc.last[r.Name]})
	}
	return out
}
