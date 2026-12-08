package app

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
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
	// A channel that failed is retried at the following evaluations with a
	// doubling backoff (at least the wait the channel asked for), then given
	// up after alertDeliveryAttempts in all.
	alertDeliveryAttempts = 6
	alertRetryBase        = 30 * time.Second
	alertRetryMax         = 15 * time.Minute
	// alertCountCap bounds the records read per rule evaluation; counts at
	// the cap are reported as at least the cap.
	alertCountCap = 10000
	// alertRuleWorkers bounds the rules evaluated at once: a rule whose
	// channels hang does not hold the others, and the store and the
	// channels see a few rules at a time.
	alertRuleWorkers = 4
)

// ErrAlert wraps rule and suppression validation errors.
var ErrAlert = domain.Refusal(domain.ErrInvalid, "invalid alert configuration")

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

// ErrSuppressionNotFound: no suppression has the id.
var ErrSuppressionNotFound = domain.Refusal(domain.ErrNotFound, "no such suppression")

// Removable returns ErrSuppressionNotFound when Remove would delete nothing,
// or the store's error; nothing is changed, so a caller can refuse before it
// audits the removal (B129).
func (uc *Suppressions) Removable(ctx context.Context, id string) error {
	_, err := uc.find(ctx, id)
	return err
}

// Remove deletes a suppression before it expires; ErrSuppressionNotFound
// when there is none.
func (uc *Suppressions) Remove(ctx context.Context, id, by string) error {
	s, err := uc.find(ctx, id)
	if err != nil {
		return err
	}
	ok, err := uc.Store.Delete(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrSuppressionNotFound, id)
	}
	uc.record(ctx, domain.KindSuppressionRemoved, s, by)
	return nil
}

func (uc *Suppressions) find(ctx context.Context, id string) (domain.Suppression, error) {
	all, err := uc.Store.List(ctx)
	if err != nil {
		return domain.Suppression{}, err
	}
	for _, s := range all {
		if s.ID == id {
			return s, nil
		}
	}
	return domain.Suppression{}, fmt.Errorf("%w: %s", ErrSuppressionNotFound, id)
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
// fire. A rule fires at most once per cooldown; each channel is sent a
// firing's alert at most once, and a channel that failed is retried. The
// state is rebuilt after a restart from the alert events in DecisionStore,
// so Log must write there (a crash during a delivery may repeat that alert).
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
	Log            *DecisionLog // optional: records alert_fired and delivery outcomes
	// LinkBase prefixes links to the matching records, e.g. the console URL
	// or the store's "https://…/v1"; the link is LinkBase/<collection>?q=…
	LinkBase string
	// Retention is how long DecisionStore keeps events (0: not known).
	// Validate refuses a rule whose state would outlive it (B104).
	Retention time.Duration

	run      sync.Mutex // one evaluation at a time: a delivery is never sent twice
	restored bool       // the firings were read back from the decision log
	mu       sync.Mutex
	firings  map[string]*firing // the last firing of each rule, by rule name
}

// firing is one firing of a rule and where its delivery stands.
type firing struct {
	at      time.Time
	alert   domain.Alert
	pending map[string]*delivery // channels that have not taken the alert yet
	failed  []string             // channels given up
}

// delivery counts the failed attempts on one channel and holds the next.
type delivery struct {
	attempts int
	next     time.Time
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
		if r.Window < time.Second || r.Cooldown != 0 && r.Cooldown < time.Second {
			return fmt.Errorf("%w: rule %s: window and cooldown must be at least 1s", ErrAlert, r.Name)
		}
		if _, _, err := uc.query(r, time.Now()); err != nil {
			return fmt.Errorf("rule %s: %w", r.Name, err)
		}
		// The state is read back from the decision log at start: a firing
		// the store has dropped is forgotten, and the rule fires again.
		if need := stateHorizon(r); uc.Retention > 0 && need > uc.Retention {
			return fmt.Errorf("%w: rule %s: its state lasts %s (the cooldown, or the retry window of its deliveries), longer than the store's retention of %s: after a restart it could fire again; shorten the cooldown or raise -retention",
				ErrAlert, r.Name, need, uc.Retention)
		}
	}
	return nil
}

// alertRetryWindow bounds the deliveries of a firing.
const alertRetryWindow = alertDeliveryAttempts * alertRetryMax

// stateHorizon is how far back restore must read to rebuild the rule's
// state: its cooldown, or the retry window of its deliveries.
func stateHorizon(r domain.AlertRule) time.Duration {
	return max(alertRetryWindow, r.EffectiveCooldown())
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

// Evaluate checks every rule once and returns the alerts that fired, and
// retries the deliveries that earlier firings still owe. Rules are checked
// alertRuleWorkers at a time, so channels that hang cost one notification
// bound per alertRuleWorkers rules, not one per rule. A rule whose query or
// delivery fails is reported in the error; the other rules still run.
// Alerts and errors come in rule order.
func (uc *Alerts) Evaluate(ctx context.Context) ([]domain.Alert, error) {
	uc.run.Lock()
	defer uc.run.Unlock()
	now := uc.Clock.Now()
	if !uc.restored {
		// Without the state a rule in its cooldown would fire again.
		if err := uc.restore(ctx, now); err != nil {
			return nil, fmt.Errorf("alert state: %w", err)
		}
		uc.restored = true
	}
	type outcome struct {
		alert domain.Alert
		fired bool
		err   error
	}
	// Each rule touches only its own firing; the map is shared under mu.
	out := make([]outcome, len(uc.Rules))
	slots := make(chan struct{}, alertRuleWorkers)
	var wg sync.WaitGroup
	for i, r := range uc.Rules {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			a, ok, err := uc.evaluate(ctx, r, now)
			if err != nil {
				err = fmt.Errorf("rule %s: %w", r.Name, err)
			}
			out[i] = outcome{a, ok, err}
		})
	}
	wg.Wait()
	var fired []domain.Alert
	var errs []error
	for _, o := range out {
		if o.fired {
			fired = append(fired, o.alert)
		}
		errs = append(errs, o.err)
	}
	return fired, errors.Join(errs...)
}

func (uc *Alerts) evaluate(ctx context.Context, r domain.AlertRule, now time.Time) (domain.Alert, bool, error) {
	uc.mu.Lock()
	f := uc.firings[r.Name]
	uc.mu.Unlock()
	var last time.Time
	if f != nil {
		last = f.at
	}
	a, fired, err := uc.trip(ctx, r, last, now)
	if fired {
		// A new firing replaces what the previous one still owed.
		f = &firing{at: now, alert: a, pending: map[string]*delivery{}}
		for _, ch := range r.Channels {
			f.pending[ch] = &delivery{}
		}
		uc.mu.Lock()
		if uc.firings == nil {
			uc.firings = map[string]*firing{}
		}
		uc.firings[r.Name] = f
		uc.mu.Unlock()
	}
	return a, fired, errors.Join(err, uc.deliver(ctx, r, f, now, fired))
}

// trip reports whether the rule fires now: its cooldown since the last
// firing is over and enough records match.
func (uc *Alerts) trip(ctx context.Context, r domain.AlertRule, last, now time.Time) (domain.Alert, bool, error) {
	if r.StateAt(last, now) == domain.AlertRuleFiring {
		return domain.Alert{}, false, nil // within the cooldown of the last firing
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
	if err != nil || n < max(r.Threshold, 1) {
		return domain.Alert{}, false, err
	}
	return uc.alert(r, view, q, now, n, hidden), true, nil
}

// alert builds the alert of a firing at now.
func (uc *Alerts) alert(r domain.AlertRule, view domain.View, q domain.Query, now time.Time, n, hidden int) domain.Alert {
	text := strings.TrimSpace(view.Query + " " + r.Query)
	a := domain.Alert{Rule: r.Name, Severity: r.Severity, Count: n, Suppressed: hidden, Collection: view.Collection, Query: text,
		Since: q.Since, Until: now, DedupKey: r.DedupKey(now)}
	if uc.LinkBase != "" {
		a.Link = strings.TrimRight(uc.LinkBase, "/") + "/" + view.Collection + "?q=" + url.QueryEscape(text)
	}
	return a
}

// Reason prefixes of the alert events: they name the firing, its counts and
// the channels, and for a failed attempt that is retried the attempts so far
// and when the next is due. restore reads them back, so they are a stored
// format. A failed attempt's error text comes last, after reasonError, so it
// never reads as a marker (B327).
const (
	reasonRule        = "rule "
	reasonRecords     = " records"
	reasonSuppressed  = "suppressed: "
	reasonDedup       = "dedup: "
	reasonDelivered   = "delivered: "
	reasonUndelivered = "undelivered: "
	reasonFailed      = "failed: "
	reasonRetry       = "retry: "
	reasonAttempts    = "attempts: "
	reasonNext        = "next: "
	reasonError       = "error: "
)

// storedReasons are the reasons of an alert event that may hold a marker.
// A failed attempt's event written before B327 ends with the bare error
// text, which could start like a marker, so that last reason is left out.
func storedReasons(e domain.DecisionEvent) []string {
	if e.Kind != domain.KindAlertDeliveryFailed || len(e.Reasons) == 0 || reasonValues(e, reasonError) != nil {
		return e.Reasons
	}
	return e.Reasons[:len(e.Reasons)-1]
}

// reasonValues returns what follows prefix in the event's reasons.
func reasonValues(e domain.DecisionEvent, prefix string) []string {
	var out []string
	for _, r := range e.Reasons {
		if v, ok := strings.CutPrefix(r, prefix); ok {
			out = append(out, v)
		}
	}
	return out
}

// reasonValue returns what follows prefix in the first reason that has it
// ("" if none): for the prefixes an event carries once.
func reasonValue(e domain.DecisionEvent, prefix string) string {
	for _, r := range e.Reasons {
		if v, ok := strings.CutPrefix(r, prefix); ok {
			return v
		}
	}
	return ""
}

// restore rebuilds the last firing of each rule, and what it still owes its
// channels, from the alert events of the decision log. An event that no
// longer matches a rule is skipped: that rule may fire once more.
func (uc *Alerts) restore(ctx context.Context, now time.Time) error {
	if uc.DecisionStore == nil || len(uc.Rules) == 0 {
		return nil
	}
	rules := map[string]domain.AlertRule{}
	var horizon time.Duration
	for _, r := range uc.Rules {
		rules[r.Name] = r
		horizon = max(horizon, stateHorizon(r))
	}
	q, err := uc.DecisionFields.Parse("kind:"+string(domain.KindAlertFired)+","+string(domain.KindAlertDelivered)+","+string(domain.KindAlertDeliveryFailed), now)
	if err != nil {
		return err
	}
	q.Since, q.Asc, q.Limit = now.Add(-horizon), true, MaxQueryLimit
	var events []domain.DecisionEvent
	for {
		page, err := uc.DecisionStore.Query(ctx, q)
		if err != nil {
			return err
		}
		events = append(events, page.Items...)
		if page.Next == "" {
			break
		}
		q.Cursor = page.Next
	}
	// Oldest first; a firing comes before the outcomes recorded with it.
	slices.SortStableFunc(events, func(a, b domain.DecisionEvent) int {
		if c := a.Time.Compare(b.Time); c != 0 || a.Kind == b.Kind {
			return c
		}
		if a.Kind == domain.KindAlertFired {
			return -1
		}
		if b.Kind == domain.KindAlertFired {
			return 1
		}
		return 0
	})
	firings := map[string]*firing{}
	for _, e := range events {
		e.Reasons = storedReasons(e)
		key := reasonValue(e, reasonDedup)
		r, ok := rules[domain.DedupKeyRule(key)]
		if !ok {
			continue
		}
		if e.Kind == domain.KindAlertFired {
			if f := uc.restoreFiring(r, e, key); f != nil {
				firings[r.Name] = f
			}
			continue
		}
		f := firings[r.Name]
		if f == nil || f.alert.DedupKey != key {
			continue
		}
		for _, ch := range reasonValues(e, reasonDelivered) {
			delete(f.pending, ch)
		}
		for _, ch := range reasonValues(e, reasonFailed) {
			if f.pending[ch] != nil {
				delete(f.pending, ch)
				f.failed = append(f.failed, ch)
			}
		}
		for _, ch := range reasonValues(e, reasonRetry) {
			if d := f.pending[ch]; d != nil {
				restoreAttempt(d, e)
			}
		}
	}
	uc.mu.Lock()
	uc.firings = firings
	uc.mu.Unlock()
	return nil
}

// restoreFiring rebuilds a firing from its alert_fired event (nil when the
// event does not parse or the rule's view is gone).
func (uc *Alerts) restoreFiring(r domain.AlertRule, e domain.DecisionEvent, key string) *firing {
	view, q, err := uc.query(r, e.Time)
	if err != nil || len(e.Reasons) == 0 {
		return nil
	}
	count, ok := strings.CutPrefix(e.Reasons[0], reasonRule+r.Name+": ")
	n, err := strconv.Atoi(strings.TrimSuffix(count, reasonRecords))
	if !ok || err != nil {
		return nil
	}
	hidden, _ := strconv.Atoi(reasonValue(e, reasonSuppressed))
	f := &firing{at: e.Time, alert: uc.alert(r, view, q, e.Time, n, hidden), pending: map[string]*delivery{}}
	f.alert.DedupKey = key
	// Due at once with no attempt counted: a failed attempt has its own
	// event, which sets the count and the wait; an attempt cut short by
	// shutdown does not count.
	for _, ch := range reasonValues(e, reasonUndelivered) {
		if slices.Contains(r.Channels, ch) {
			f.pending[ch] = &delivery{}
		}
	}
	return f
}

// retryReasons are the reasons of a failed attempt that will be retried:
// the channel, the attempts so far and when the next is due.
func retryReasons(ch string, d *delivery) []string {
	return []string{reasonRetry + ch, reasonAttempts + strconv.Itoa(d.attempts), reasonNext + d.next.UTC().Format(time.RFC3339Nano)}
}

// restoreAttempt sets d from a failed attempt's event (left as it is when
// the event does not parse), so the attempt limit and the wait hold across
// restarts.
func restoreAttempt(d *delivery, e domain.DecisionEvent) {
	n, err := strconv.Atoi(reasonValue(e, reasonAttempts))
	next, terr := time.Parse(time.RFC3339Nano, reasonValue(e, reasonNext))
	if err == nil && terr == nil && n > 0 {
		d.attempts, d.next = n, next
	}
}

// deliver sends the firing's alert to the channels that are owed it and
// due. A channel that took the alert is never sent it again, nor is one that
// may hold it; one that keeps failing is given up after
// alertDeliveryAttempts. Every failed attempt is in the returned error and
// in the decision log, where a restart reads the attempt count back.
func (uc *Alerts) deliver(ctx context.Context, r domain.AlertRule, f *firing, now time.Time, first bool) error {
	if f == nil {
		return nil
	}
	uc.mu.Lock()
	var due []string
	for _, ch := range r.Channels {
		if d := f.pending[ch]; d != nil && !now.Before(d.next) && !slices.Contains(due, ch) {
			due = append(due, ch)
		}
	}
	uc.mu.Unlock()
	if len(due) == 0 && !first {
		return nil
	}
	// The channels are notified together: a slow one does not hold the rest.
	results := make([]error, len(due))
	var wg sync.WaitGroup
	for i, ch := range due {
		wg.Go(func() { results[i] = uc.Notifier.Notify(ctx, ch, f.alert) })
	}
	wg.Wait()
	stopping := ctx.Err() != nil
	key := reasonDedup + f.alert.DedupKey
	fired := domain.DecisionEvent{Kind: domain.KindAlertFired, Time: now,
		Reasons: []string{reasonRule + r.Name + ": " + strconv.Itoa(f.alert.Count) + reasonRecords, f.alert.Query, key}}
	if f.alert.Suppressed > 0 {
		fired.Reasons = append(fired.Reasons, reasonSuppressed+strconv.Itoa(f.alert.Suppressed))
	}
	var events []domain.DecisionEvent
	var errs []error
	if stopping {
		errs = append(errs, ctx.Err())
	}
	uc.mu.Lock()
	for i, ch := range due {
		d, err := f.pending[ch], results[i]
		if err == nil {
			delete(f.pending, ch)
			fired.Reasons = append(fired.Reasons, reasonDelivered+ch)
			if !first {
				events = append(events, domain.DecisionEvent{Kind: domain.KindAlertDelivered, Time: now,
					Reasons: []string{"rule " + r.Name + ": channel " + ch + " took the alert on a retry", key, reasonDelivered + ch}})
			}
			continue
		}
		if stopping {
			// Shutting down: the attempt does not count.
			fired.Reasons = append(fired.Reasons, reasonUndelivered+ch)
			continue
		}
		errs = append(errs, fmt.Errorf("channel %s: %w", ch, err))
		var de *domain.AlertDeliveryError
		unknown := errors.As(err, &de) && de.Unknown
		if d.attempts++; d.attempts < alertDeliveryAttempts && !unknown {
			wait := alertRetryBase << (d.attempts - 1)
			if de != nil {
				wait = max(wait, de.RetryAfter)
			}
			d.next = now.Add(min(wait, alertRetryMax))
			fired.Reasons = append(fired.Reasons, reasonUndelivered+ch)
			why := "failed attempt " + strconv.Itoa(d.attempts) + " of " + strconv.Itoa(alertDeliveryAttempts) +
				", retried from " + d.next.UTC().Format(time.RFC3339)
			events = append(events, domain.DecisionEvent{Kind: domain.KindAlertDeliveryFailed, Time: now,
				Reasons: slices.Concat([]string{"rule " + r.Name + ": channel " + ch + " " + why, key}, retryReasons(ch, d), []string{reasonError + err.Error()})})
			continue
		}
		delete(f.pending, ch)
		f.failed = append(f.failed, ch)
		why := "given up after " + strconv.Itoa(d.attempts) + " attempts"
		if unknown {
			// Sending again could deliver it twice (a second ticket).
			why = "may hold the alert: not sent again"
		}
		errs = append(errs, fmt.Errorf("channel %s: %s", ch, why))
		events = append(events, domain.DecisionEvent{Kind: domain.KindAlertDeliveryFailed, Time: now,
			Reasons: []string{"rule " + r.Name + ": channel " + ch + " " + why, key, reasonFailed + ch, reasonError + err.Error()}})
	}
	uc.mu.Unlock()
	if first {
		events = append([]domain.DecisionEvent{fired}, events...)
	}
	// Recorded also when ctx has ended: the next process reads it back.
	for _, e := range events {
		uc.Log.Record(context.WithoutCancel(ctx), e)
	}
	return errors.Join(errs...)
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

// RuleStatus is one rule and when it last fired (zero if never, as far back
// as the decision log was read at start).
// Pending lists the channels the last firing has not reached yet (they are
// retried), Failed the channels it gave up on.
type RuleStatus struct {
	Rule            domain.AlertRule
	LastFired       time.Time
	Pending, Failed []string
}

// Status lists the rules with their last firing and its delivery.
func (uc *Alerts) Status() []RuleStatus {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	out := make([]RuleStatus, 0, len(uc.Rules))
	for _, r := range uc.Rules {
		st := RuleStatus{Rule: r}
		if f := uc.firings[r.Name]; f != nil {
			st.LastFired, st.Failed = f.at, slices.Clone(f.failed)
			for _, ch := range r.Channels {
				if f.pending[ch] != nil && !slices.Contains(st.Pending, ch) {
					st.Pending = append(st.Pending, ch)
				}
			}
		}
		out = append(out, st)
	}
	return out
}
