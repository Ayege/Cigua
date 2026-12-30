package console

import (
	"net/http"
	"net/url"
	"time"

	"github.com/ayege/cigua/internal/httpjson"
)

// Read-only JSON for the Backstage plugin (ADR-0033 item 11). Each endpoint
// is built by the same function as its page, so the plugin and the console
// never disagree. API tokens may read /api/v1/ and nothing else. Responses
// are their own lower-camel types, not the console's internal ones.

// APIListLimit caps the rows of a list endpoint.
const APIListLimit = 500

// apiJSON serves body as JSON after taking the snapshot it needs.
func (s *Server) apiJSON(need Need, body func(*http.Request, *Snapshot) any) http.HandlerFunc {
	return s.api(func(w http.ResponseWriter, r *http.Request) {
		snap := s.Data.Snapshot(r.Context(), need)
		httpjson.Write(w, http.StatusOK, body(r, &snap))
	})
}

func jsonTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func capped[T any](xs []T) []T {
	if len(xs) > APIListLimit {
		return xs[:APIListLimit]
	}
	return xs
}

type routeOut struct {
	Name           string         `json:"name"`
	Namespace      string         `json:"namespace,omitempty"`
	Target         string         `json:"target"`
	Profile        string         `json:"profile"`
	ProfileMissing bool           `json:"profileMissing"`
	Protocols      []string       `json:"protocols,omitempty"`
	FailureMode    string         `json:"failureMode,omitempty"`
	Counts         map[string]int `json:"counts"`
	Risks          []string       `json:"risks"`
	PluginsChecked bool           `json:"pluginsChecked"`
	OutOfScope     int            `json:"outOfScope"`
}

func (s *Server) routesJSON(_ *http.Request, snap *Snapshot) any {
	out := []routeOut{}
	for _, rt := range BuildRoutes(s.Catalog, *snap).Routes {
		p := rt.Policy
		out = append(out, routeOut{Name: p.Name, Namespace: p.Namespace, Target: p.Spec.TargetRef, Profile: p.Spec.Profile,
			ProfileMissing: rt.ProfileMissing, Protocols: p.Spec.Protocols, FailureMode: p.Spec.FailureMode,
			Counts: rt.Counts, Risks: rt.RiskMessages(), PluginsChecked: rt.PluginsKnown, OutOfScope: rt.OutOfScope})
	}
	return struct {
		Routes []routeOut `json:"routes"`
	}{out}
}

type (
	policyOut struct {
		Name             string   `json:"name"`
		Namespace        string   `json:"namespace,omitempty"`
		Images           []string `json:"images"`
		RequireSignature bool     `json:"requireSignature"`
		Attestations     []string `json:"attestations,omitempty"`
		Mode             string   `json:"mode,omitempty"`
		// Enforced is false for a policy that nothing enforces:
		// EnforcementState says why in words, Reason is the Ready
		// condition's reason (KyvernoNotInstalled).
		Enforced           bool   `json:"enforced"`
		EnforcementState   string `json:"enforcementState"`
		EnforcementReason  string `json:"enforcementReason,omitempty"`
		EnforcementMessage string `json:"enforcementMessage,omitempty"`
	}
	trustOut struct {
		Name   string `json:"name"`
		Digest string `json:"digest"`
		State  string `json:"state"`
		Reason string `json:"reason,omitempty"`
		Actor  string `json:"actor,omitempty"`
		Time   string `json:"time,omitempty"`
	}
	artifactOut struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace,omitempty"`
		Location  string `json:"location"`
		Digest    string `json:"digest,omitempty"`
	}
	packageOut struct {
		Name       string `json:"name"`
		Namespace  string `json:"namespace,omitempty"`
		Location   string `json:"location,omitempty"`
		Ecosystem  string `json:"ecosystem,omitempty"`
		Package    string `json:"package,omitempty"`
		Version    string `json:"version,omitempty"`
		Advisories string `json:"advisories,omitempty"`
		Malicious  string `json:"malicious,omitempty"`
		Severity   string `json:"severity,omitempty"`
		FixedIn    string `json:"fixedIn,omitempty"`
	}
	checkOut struct {
		Policy      string `json:"policy"`
		Rule        string `json:"rule,omitempty"`
		Result      string `json:"result"`
		Severity    string `json:"severity,omitempty"`
		Resource    string `json:"resource,omitempty"`
		Message     string `json:"message,omitempty"`
		Remediation string `json:"remediation,omitempty"`
	}
	supplyOut struct {
		Policies        []policyOut   `json:"policies"`
		Trust           []trustOut    `json:"trust"`
		TrustConfigured bool          `json:"trustConfigured"`
		TrustError      string        `json:"trustError,omitempty"`
		Artifacts       []artifactOut `json:"artifacts"`
		Unsigned        int           `json:"unsigned"`
		Malicious       []packageOut  `json:"malicious"`
		Revoked         int           `json:"revoked"`
		IntelConfigured bool          `json:"intelConfigured"`
		IntelSynced     string        `json:"intelSynced,omitempty"`
		Checks          []checkOut    `json:"checks"`
	}
)

func (s *Server) supplyJSON(r *http.Request, snap *Snapshot) any {
	v := s.supplyPage(r, snap, user{}).(SupplyView)
	out := supplyOut{Policies: []policyOut{}, Trust: []trustOut{}, Artifacts: []artifactOut{}, Malicious: []packageOut{}, Checks: []checkOut{},
		TrustConfigured: v.TrustOK, TrustError: v.TrustError, Unsigned: v.Unsigned, Revoked: v.Revoked,
		IntelConfigured: v.IntelOK, IntelSynced: jsonTime(v.IntelSynced)}
	for _, p := range v.Policies {
		out.Policies = append(out.Policies, policyOut{Name: p.Name, Namespace: p.Namespace, Images: p.Spec.ImageReferences,
			RequireSignature: p.Spec.RequireSignature, Attestations: p.Spec.RequiredAttestations, Mode: p.Spec.Mode,
			Enforced: p.Enforced, EnforcementState: p.State, EnforcementReason: p.Reason, EnforcementMessage: p.Message})
	}
	for _, t := range v.Trust {
		out.Trust = append(out.Trust, trustOut{Name: t.Name, Digest: t.Digest, State: string(t.State), Reason: t.Reason, Actor: t.Actor, Time: jsonTime(t.Time)})
	}
	for _, a := range capped(v.Artifacts) {
		out.Artifacts = append(out.Artifacts, artifactOut{Kind: a.Spec.Kind, Name: a.Spec.Name, Namespace: a.Namespace, Location: a.Spec.Location, Digest: a.Spec.Digest})
	}
	for _, a := range v.Malicious {
		p := a.Spec.Properties
		out.Malicious = append(out.Malicious, packageOut{Name: a.Spec.Name, Namespace: a.Namespace, Location: a.Spec.Location,
			Ecosystem: p["ecosystem"], Package: p["package"], Version: p["version"], Advisories: p["malicious_advisories"]})
	}
	for _, c := range capped(v.AdmissionRows) {
		out.Checks = append(out.Checks, checkOut{Policy: c.Policy, Rule: c.Rule, Result: c.Result, Severity: c.Severity,
			Resource: c.Resource, Message: c.Message, Remediation: c.Remediation})
	}
	return out
}

type (
	advisoryOut struct {
		ID        string   `json:"id"`
		Aliases   []string `json:"aliases,omitempty"`
		Summary   string   `json:"summary,omitempty"`
		Severity  string   `json:"severity"`
		Malicious bool     `json:"malicious"`
		Packages  []string `json:"packages"`
		Modified  string   `json:"modified,omitempty"`
	}
	intelOut struct {
		Configured     bool          `json:"configured"`
		Error          string        `json:"error,omitempty"`
		Updated        string        `json:"updated,omitempty"`
		Total          int           `json:"total"`
		MaliciousTotal int           `json:"maliciousTotal"`
		Affected       []packageOut  `json:"affected"`
		Advisories     []advisoryOut `json:"advisories"`
	}
)

func (s *Server) intelJSON(r *http.Request, snap *Snapshot) any {
	v, _ := s.intelPage(r, snap, user{}).(IntelView)
	out := intelOut{Configured: v.Configured, Error: v.Error, Updated: jsonTime(v.Intel.Updated), Total: len(v.Intel.Advisories),
		MaliciousTotal: v.Malicious, Affected: []packageOut{}, Advisories: []advisoryOut{}}
	for _, a := range v.Affected {
		p := a.Asset.Spec.Properties
		out.Affected = append(out.Affected, packageOut{Name: a.Asset.Spec.Name, Namespace: a.Asset.Namespace, Package: p["package"],
			Version: p["version"], Advisories: a.Advisories, Malicious: a.Malicious, Severity: a.Severity, FixedIn: a.FixedIn})
	}
	for _, a := range capped(filterAdvisories(v.Intel.Advisories, url.Values{})) {
		pkgs := []string{}
		for _, p := range a.Affected {
			pkgs = append(pkgs, p.Ecosystem+"/"+p.Name)
		}
		out.Advisories = append(out.Advisories, advisoryOut{ID: a.ID, Aliases: a.Aliases, Summary: a.Summary, Severity: a.Severity.String(),
			Malicious: a.Malicious, Packages: pkgs, Modified: jsonTime(a.Modified)})
	}
	return out
}

type (
	toolOut struct {
		Name     string `json:"name"`
		Total    int    `json:"total"`
		Blocked  int    `json:"blocked"`
		Approval int    `json:"approval"`
	}
	facetOut struct {
		Value string `json:"value"`
		Count int    `json:"count"`
	}
	toolCallsOut struct {
		Configured bool       `json:"configured"`
		Error      string     `json:"error,omitempty"`
		Since      string     `json:"since"`
		Total      int        `json:"total"`
		Blocked    int        `json:"blocked"`
		Untrusted  int        `json:"untrusted"`
		OffPlan    int        `json:"offPlan"`
		Tools      []toolOut  `json:"tools"`
		Servers    []toolOut  `json:"servers"`
		Agents     []toolOut  `json:"agents"`
		Classes    []facetOut `json:"classes"`
		Controls   []facetOut `json:"controls"`
	}
)

func (s *Server) toolCallsJSON(r *http.Request, snap *Snapshot) any {
	v := s.toolCallsPage(r, snap, user{}).(ToolCallsView)
	rows := func(rs []ToolRow) []toolOut {
		out := []toolOut{}
		for _, t := range rs {
			out = append(out, toolOut{Name: t.Name, Total: t.Total, Blocked: t.Blocked, Approval: t.Approval})
		}
		return out
	}
	facets := func(fs []FacetValue) []facetOut {
		out := []facetOut{}
		for _, f := range fs {
			out = append(out, facetOut{Value: f.Value, Count: f.Count})
		}
		return out
	}
	return toolCallsOut{Configured: v.Configured, Error: v.Error, Since: v.Since, Total: v.Total, Blocked: v.Blocked,
		Untrusted: v.Untrusted, OffPlan: v.OffPlan, Tools: rows(v.Tools), Servers: rows(v.Servers), Agents: rows(v.Agents),
		Classes: facets(v.Classes), Controls: facets(v.Controls)}
}

type pluginOut struct {
	Name         string   `json:"name"`
	Namespace    string   `json:"namespace,omitempty"`
	Kind         string   `json:"kind"`
	Runs         string   `json:"runs,omitempty"`
	Ready        bool     `json:"ready"`
	Verified     bool     `json:"verified"`
	Pinned       bool     `json:"pinned"`
	DetectionIDs []string `json:"detectionIds,omitempty"`
	MeetTarget   int      `json:"meetTarget"`
}

func (s *Server) pluginsJSON(_ *http.Request, snap *Snapshot) any {
	v := BuildPlugins(s.Catalog, *snap)
	out := []pluginOut{}
	for _, p := range v.Plugins {
		run := p.Plugin.Spec.Image
		if run == "" {
			run = p.Plugin.Spec.Endpoint
		}
		out = append(out, pluginOut{Name: p.Plugin.Name, Namespace: p.Plugin.Namespace, Kind: p.Plugin.Spec.Kind, Runs: run,
			Ready: p.Plugin.Status.Ready, Verified: p.Plugin.Status.Verified, Pinned: p.Pinned, DetectionIDs: p.IDs, MeetTarget: p.Covered})
	}
	return struct {
		Plugins  []pluginOut `json:"plugins"`
		Total    int         `json:"total"`
		Ready    int         `json:"ready"`
		Verified int         `json:"verified"`
	}{out, v.Total, v.Ready, v.Verified}
}

type scorecardOut struct {
	Detector     string `json:"detector"`
	Version      string `json:"version,omitempty"`
	Suite        string `json:"suite"`
	SuiteVersion string `json:"suiteVersion,omitempty"`
	Created      string `json:"created"`
	Samples      int    `json:"samples"`
	Errors       int    `json:"errors"`
	IDs          int    `json:"ids"`
	MeetTarget   int    `json:"meetTarget"`
	Latest       bool   `json:"latest"`
	P50          string `json:"p50"`
	P95          string `json:"p95"`
	Normalized   bool   `json:"normalized"`
}

func (s *Server) benchJSON(_ *http.Request, snap *Snapshot) any {
	out := []scorecardOut{}
	for _, b := range capped(benchRows(*snap, url.Values{})) {
		out = append(out, scorecardOut{Detector: b.Detector, Version: b.Version, Suite: b.Suite, SuiteVersion: b.SuiteVer,
			Created: jsonTime(b.Created), Samples: b.Samples, Errors: b.Errors, IDs: b.IDs, MeetTarget: b.Meets,
			Latest: b.Latest, P50: dur(b.P50), P95: dur(b.P95), Normalized: b.Normalized})
	}
	return struct {
		Scorecards []scorecardOut `json:"scorecards"`
	}{out}
}

type probeOut struct {
	ID        string   `json:"id"`
	Detection string   `json:"detection"`
	Category  string   `json:"category"`
	Source    string   `json:"source"`
	Suites    []string `json:"suites,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Turns     int      `json:"turns"`
}

func (s *Server) libraryJSON(_ *http.Request, _ *Snapshot) any {
	out := []probeOut{}
	for _, p := range capped(s.Probes) {
		out = append(out, probeOut(p))
	}
	return struct {
		Probes []probeOut `json:"probes"`
	}{out}
}
