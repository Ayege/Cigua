package wiring

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/outbound/events"
	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// alertsFile is the alert rules file (ADR-0030). Channel secrets (Slack and
// PagerDuty URLs, routing keys, header values) are named by environment
// variable, so the file can live in a ConfigMap and the values in a Secret.
type alertsFile struct {
	Rules []struct {
		Name      string   `json:"name"`
		View      string   `json:"view"`
		Query     string   `json:"query"`
		Threshold int      `json:"threshold"`
		Window    string   `json:"window"`
		Cooldown  string   `json:"cooldown"`
		Severity  string   `json:"severity"`
		Channels  []string `json:"channels"`
	} `json:"rules"`
	Channels map[string]struct {
		Type          string            `json:"type"`
		URL           string            `json:"url"`    // a non-secret URL, e.g. an in-cluster broker
		URLEnv        string            `json:"urlEnv"` // or the variable holding it
		RoutingKeyEnv string            `json:"routingKeyEnv"`
		HeadersEnv    map[string]string `json:"headersEnv"` // header name -> variable
		Project       string            `json:"project"`    // jira
		IssueType     string            `json:"issueType"`  // jira (default Task)
		Repo          string            `json:"repo"`       // github: owner/name
		Labels        []string          `json:"labels"`     // jira, github, opsgenie tags
	} `json:"channels"`
}

// LoadAlerts reads an alert rules file. getenv resolves the secret
// variables; a variable that is named but empty is an error.
func LoadAlerts(path string, getenv func(string) string) ([]domain.AlertRule, *events.AlertChannels, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var f alertsFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, nil, fmt.Errorf("alerts %s: %w", path, err)
	}
	secret := func(ch, v string) (string, error) {
		s, err := envValue(getenv, v)
		if err != nil {
			return "", fmt.Errorf("alerts: channel %s: %w", ch, err)
		}
		return s, nil
	}
	chans := &events.AlertChannels{Channels: map[string]events.AlertChannel{}, Source: "cigua/store"}
	for name, c := range f.Channels {
		ch := events.AlertChannel{Type: c.Type, URL: c.URL, Headers: map[string]string{},
			Project: c.Project, IssueType: c.IssueType, Repo: c.Repo, Labels: c.Labels}
		if c.URLEnv != "" {
			if ch.URL, err = secret(name, c.URLEnv); err != nil {
				return nil, nil, err
			}
		}
		if ch.RoutingKey, err = secret(name, c.RoutingKeyEnv); err != nil {
			return nil, nil, err
		}
		for h, v := range c.HeadersEnv {
			if ch.Headers[h], err = secret(name, v); err != nil {
				return nil, nil, err
			}
		}
		chans.Channels[name] = ch
	}
	rules := make([]domain.AlertRule, 0, len(f.Rules))
	for _, r := range f.Rules {
		rule := domain.AlertRule{Name: r.Name, View: r.View, Query: r.Query, Threshold: r.Threshold, Channels: r.Channels}
		if rule.Window, err = parseDur(r.Window); err != nil {
			return nil, nil, fmt.Errorf("alerts: rule %s: window: %w", r.Name, err)
		}
		if rule.Cooldown, err = parseDur(r.Cooldown); err != nil {
			return nil, nil, fmt.Errorf("alerts: rule %s: cooldown: %w", r.Name, err)
		}
		if r.Severity != "" {
			if rule.Severity, err = domain.ParseSeverity(r.Severity); err != nil {
				return nil, nil, fmt.Errorf("alerts: rule %s: %w", r.Name, err)
			}
		}
		for _, c := range r.Channels {
			if _, ok := chans.Channels[c]; !ok {
				return nil, nil, fmt.Errorf("alerts: rule %s: unknown channel %q", r.Name, c)
			}
			if err := chans.Check(c); err != nil {
				return nil, nil, fmt.Errorf("alerts: rule %s: %w", r.Name, err)
			}
		}
		rules = append(rules, rule)
	}
	// The channels no rule uses are checked too.
	if err := chans.Validate(); err != nil {
		return nil, nil, fmt.Errorf("alerts: %w", err)
	}
	return rules, chans, nil
}

// PlaybookChannels reads the ticket channels of ResponsePlaybooks for a
// guard (cigua-guard -playbook-channels): an alert rules file (ADR-0030)
// with channels only. Alert rules are evaluated by cigua-store, so a file
// with rules is refused rather than half read.
func PlaybookChannels(path string, getenv func(string) string) (*events.AlertChannels, error) {
	rules, chans, err := LoadAlerts(path, getenv)
	if err != nil {
		return nil, err
	}
	if len(rules) > 0 {
		return nil, fmt.Errorf("playbook channels %s: holds alert rules; a guard takes channels only (rules run in cigua-store)", path)
	}
	chans.Source = "cigua/guard"
	return chans, nil
}

func parseDur(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	return time.ParseDuration(s)
}

// StoreAlerting builds suppressions (kept in dir/suppressions.json) and, when
// rulesPath is set, alert evaluation over the store. Both record their
// changes in the store's decision log.
func StoreAlerting(st *findingstore.Store, dir, rulesPath, linkBase string, views []domain.View, cat *domain.Catalog) (*app.Suppressions, *app.Alerts, error) {
	ff, df := app.FindingFields(cat), app.DecisionFields()
	log := &app.DecisionLog{Publisher: st, Clock: sys.Clock{}, IDs: sys.IDGen{}}
	sup := &app.Suppressions{Store: &store.Suppressions{Path: filepath.Join(dir, "suppressions.json")}, Clock: sys.Clock{}, IDs: sys.IDGen{},
		Log: log, FindingFields: ff, DecisionFields: df}
	if rulesPath == "" {
		return sup, nil, nil
	}
	rules, chans, err := LoadAlerts(rulesPath, os.Getenv)
	if err != nil {
		return nil, nil, err
	}
	al := &app.Alerts{FindingStore: st.Findings, DecisionStore: st.Decisions, FindingFields: ff, DecisionFields: df, Views: views,
		Rules: rules, Suppressions: sup, Notifier: chans, Clock: sys.Clock{}, Log: log, LinkBase: linkBase, Retention: st.Decisions.Retention()}
	if err := al.Validate(); err != nil {
		return nil, nil, err
	}
	return sup, al, nil
}
