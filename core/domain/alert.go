package domain

import "time"

// Alerting and suppression (ADR-0030). An alert rule is a saved view plus a
// threshold and a window; a suppression hides matching records from alerts
// and reports for a while. Neither ever changes an enforcement decision.

// AlertRule fires when at least Threshold records match View (narrowed by
// Query) within Window. It fires at most once per Cooldown.
type AlertRule struct {
	Name      string
	View      string // a saved view name (catalog/views.yaml)
	Query     string // optional: narrows the view
	Threshold int    // default 1
	Window    time.Duration
	Cooldown  time.Duration // default: Window
	Severity  Severity
	Channels  []string // names of configured channels
}

// AlertRuleState is where an alert rule is in its cycle.
type AlertRuleState string

// Alert rule states: never (not fired since the evaluator started), firing
// (fired, and within its cooldown: it cannot fire again yet) and quiet
// (cooldown over: it fires again on the next evaluation that trips).
const (
	AlertRuleNever  AlertRuleState = "never"
	AlertRuleFiring AlertRuleState = "firing"
	AlertRuleQuiet  AlertRuleState = "quiet"
)

// EffectiveCooldown is Cooldown, or Window when Cooldown is not set.
func (r AlertRule) EffectiveCooldown() time.Duration {
	if r.Cooldown > 0 {
		return r.Cooldown
	}
	return r.Window
}

// StateAt is the rule's state at now, given when it last fired (zero: never).
// The evaluator and every view of a rule use it, so "firing" means the same
// thing everywhere.
func (r AlertRule) StateAt(lastFired, now time.Time) AlertRuleState {
	switch {
	case lastFired.IsZero():
		return AlertRuleNever
	case now.Sub(lastFired) < r.EffectiveCooldown():
		return AlertRuleFiring
	}
	return AlertRuleQuiet
}

// Alert is one firing of a rule. It carries counts and the query, never
// record content (records hold none, SEC-09).
type Alert struct {
	Rule       string
	Severity   Severity
	Count      int
	Suppressed int // matching records hidden by an active suppression
	Collection string
	Query      string // the effective query (view query, then the rule's)
	Since      time.Time
	Until      time.Time
	Link       string // console or API link to the matching records
	DedupKey   string // stable per rule and firing window
}

// Suppression hides records matching Query in Collection from alerts and
// reports until Expires. Records whose action is block are never
// suppressed: a blocked attack always counts.
type Suppression struct {
	ID         string
	Collection string // "findings" or "decisions"
	Query      string
	Reason     string
	By         string // the approver who created it (from the key)
	Created    time.Time
	Expires    time.Time
}

// Active reports whether the suppression applies at t.
func (s Suppression) Active(t time.Time) bool { return t.Before(s.Expires) }
