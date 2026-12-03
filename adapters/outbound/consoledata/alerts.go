package consoledata

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
)

// Alerts implements console.Data from the store's GET /v1/alerts (ADR-0030).
func (s *Source) Alerts(ctx context.Context) ([]console.AlertRule, error) {
	if s.Store == nil {
		return nil, console.ErrNotConfigured
	}
	rs, err := s.Store.Alerts(ctx)
	if errors.Is(err, scanapi.ErrNotFound) {
		return nil, console.ErrNoAlerting
	}
	if err != nil {
		return nil, err
	}
	out := make([]console.AlertRule, 0, len(rs))
	for _, r := range rs {
		out = append(out, console.AlertRule{Name: r.Name, View: r.View, Query: r.Query, Window: r.Window, Cooldown: r.Cooldown,
			Severity: r.Severity, Threshold: max(r.Threshold, 1), Channels: r.Channels, LastFired: r.LastFired})
	}
	return out, nil
}

// Suppressions implements console.Data from GET /v1/suppressions.
func (s *Source) Suppressions(ctx context.Context) ([]console.Suppression, error) {
	if s.Store == nil {
		return nil, console.ErrNotConfigured
	}
	ss, err := s.Store.Suppressions(ctx)
	if errors.Is(err, scanapi.ErrNotFound) {
		return nil, console.ErrNoAlerting
	}
	if err != nil {
		return nil, err
	}
	out := make([]console.Suppression, 0, len(ss))
	for _, x := range ss {
		out = append(out, console.Suppression{Suppression: x.Suppression, Active: x.Active})
	}
	return out, nil
}

// Sources implements console.Data. Locations never carry credentials.
func (s *Source) Sources() []console.SourceInfo {
	mode, loc := "local", s.ConfigDir
	if s.Cluster != nil {
		mode, loc = "cluster", "Kubernetes API (kubeconfig or in-cluster)"
	}
	keyed := func(c *scanapi.Client) (bool, string, string) {
		if c == nil {
			return false, "", ""
		}
		d := "no key"
		if c.Token != "" {
			d = "key set"
		}
		return true, redact(c.BaseURL), d
	}
	scan, scanLoc, scanKey := keyed(s.ScanAPI)
	store, storeLoc, storeKey := keyed(s.Store)
	audit := ""
	if s.AuditDir != "" {
		audit = "no trusted key: hash chain only"
		if n := len(s.AuditKeys); n > 0 {
			audit = strconv.Itoa(n) + " trusted key(s)"
		}
	}
	return []console.SourceInfo{
		{Key: "config", Configured: s.Cluster != nil || s.ConfigDir != "", Location: loc, Detail: mode + " mode"},
		{Key: "inventory", Configured: s.Cluster != nil || s.Discover != nil, Location: s.inventoryLocation()},
		{Key: "scorecards", Configured: s.Scorecards != nil, Location: s.ScorecardsDir},
		{Key: "metrics", Configured: s.Prometheus != "", Location: redact(s.Prometheus)},
		{Key: "scanapi", Configured: scan, Location: scanLoc, Detail: scanKey},
		{Key: "store", Configured: store, Location: storeLoc, Detail: storeKey},
		{Key: "intel", Configured: s.IntelDir != "", Location: s.IntelDir},
		{Key: "trust", Configured: s.Cluster != nil || s.TrustFile != "", Location: map[bool]string{true: "SkillTrust resources", false: s.TrustFile}[s.Cluster != nil]},
		{Key: "compliance", Configured: s.ComplianceDir != "", Location: s.ComplianceDir},
		{Key: "audit", Configured: s.AuditDir != "", Location: redact(s.AuditDir), Detail: audit},
	}
}

func (s *Source) inventoryLocation() string {
	switch {
	case s.Cluster != nil:
		return "AIAssets and PolicyReports"
	case s.Discover != nil:
		return "discovery and posture rules over " + strings.Join(s.InventoryPaths, ", ") + " (every 5 minutes)"
	}
	return ""
}

// redact removes user info and the query from a URL; other strings pass.
func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}
