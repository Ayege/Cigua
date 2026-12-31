// Package consoledata assembles the console's read model (ADR-0025) from
// sources Cigua already has: the Kubernetes API (cluster mode) or a config
// directory (local mode), Bench scorecards, Prometheus, the Scan API
// (approvals, quarantines), the findings store (search, ADR-0028; alert
// rules and suppressions, ADR-0030),
// compliance reports and the audit log (ADR-0021). A source that fails
// becomes a warning; the console never fails because one source is down.
package consoledata

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/audit"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/adapters/present/oscal"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	sdk "github.com/ayege/cigua/sdk/go/scanapi"
)

// DefaultCacheTTL is how long a snapshot source is reused across pages.
const DefaultCacheTTL = 15 * time.Second

// Source implements console.Data.
type Source struct {
	// Cluster selects cluster mode (CRDs and PolicyReports through the
	// Kubernetes API, read-only). Otherwise ConfigDir is read (local mode).
	Cluster   client.Reader
	ConfigDir string
	// PolicyNamespaces are where cluster mode reads SecurityProfiles,
	// AgentPolicies, GatewayPolicies and AgentQuarantines: the operator's
	// policy namespaces (ADR-0047), so the console never shows an
	// object the guard ignores. Empty: v1alpha1.DefaultPolicyNamespace.
	PolicyNamespaces []string

	// Coverage gathers what the console rates coverage with (the detectors
	// that run, the controls the configuration makes deterministic), with
	// the code `cigua coverage` and the operator run. Nil: the console rates
	// the detectors its scorecards name (console.BuildCoverage). The
	// scorecards are the snapshot's, so its Scorecards field is not read.
	// When it fails, the console rates no id as covered.
	Coverage console.CoverageInputs

	Scorecards    ports.ScorecardStore // optional (bench/scorecards)
	ScorecardsDir string               // where Scorecards reads, for the sources page
	ScanAPI       *scanapi.Client      // optional: approvals, quarantines and the guard's status (approver key)
	Store         *scanapi.Client      // optional: findings and decisions search (query key)
	Prometheus    string               // optional Prometheus base URL
	HTTP          *http.Client         // for Prometheus (default 5s timeout)

	// Discover inventories local paths in local mode (cigua ui --inventory);
	// InventoryPaths names them for the sources page. Cluster mode reads
	// AIAssets and PolicyReports instead.
	Discover       Discoverer
	InventoryPaths []string
	InventoryTTL   time.Duration // default DefaultInventoryTTL

	IntelDir      string              // optional: the threat-intel cache (cigua intel sync)
	TrustFile     string              // optional: the local skill trust store (cigua skill evaluate); cluster mode reads SkillTrust
	ComplianceDir string              // optional: `cigua compliance report -o` output, or a directory of them
	AuditDir      string              // optional: audit log location (directory or s3:// URL)
	AuditKeys     []*ecdsa.PublicKey  // keys trusted for audit checkpoints
	Getenv        func(string) string // for s3:// audit credentials (default os.Getenv)

	// CacheTTL reuses snapshot sources across page loads (default
	// DefaultCacheTTL; negative disables the cache).
	CacheTTL time.Duration
	Now      func() time.Time

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	v     any
	warns []string
	at    time.Time
}

var _ console.Data = (*Source)(nil)

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// get returns the cached value of key, or fetches it.
func (s *Source) get(key string, fetch func() (any, []string)) cached {
	ttl := s.CacheTTL
	if ttl == 0 {
		ttl = DefaultCacheTTL
	}
	return s.getTTL(key, ttl, fetch)
}

// getTTL is get with its own time to live.
func (s *Source) getTTL(key string, ttl time.Duration, fetch func() (any, []string)) cached {
	s.mu.Lock()
	c, ok := s.cache[key]
	s.mu.Unlock()
	if ok && ttl > 0 && s.now().Sub(c.at) < ttl {
		return c
	}
	v, warns := fetch()
	c = cached{v: v, warns: warns, at: s.now()}
	if ttl > 0 {
		s.mu.Lock()
		if s.cache == nil {
			s.cache = map[string]cached{}
		}
		s.cache[key] = c
		s.mu.Unlock()
	}
	return c
}

type configData struct {
	profiles  []*v1alpha1.SecurityProfile
	policies  []*v1alpha1.AgentPolicy
	campaigns []*v1alpha1.RedTeamCampaign
	routes    []*v1alpha1.GatewayPolicy
	scans     []*v1alpha1.ScanPolicy
	plugins   []*v1alpha1.CiguaPlugin
}

type inventoryData struct {
	assets   []v1alpha1.AIAsset
	findings []console.ReportResult
}

// Snapshot implements console.Data.
func (s *Source) Snapshot(ctx context.Context, need console.Need) console.Snapshot {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	snap := console.Snapshot{Mode: "local"}
	if s.Cluster != nil {
		snap.Mode = "cluster"
	}
	use := func(c cached) {
		snap.Warnings = append(snap.Warnings, c.warns...)
		if snap.Taken.IsZero() || c.at.Before(snap.Taken) {
			snap.Taken = c.at
		}
	}
	if need&console.NeedConfig != 0 {
		c := s.get("config", func() (any, []string) { return s.config(ctx) })
		use(c)
		d := c.v.(configData)
		snap.Profiles, snap.AgentPolicies, snap.Campaigns = d.profiles, d.policies, d.campaigns
		snap.Routes, snap.ScanPolicies, snap.Plugins = d.routes, d.scans, d.plugins
	}
	if need&console.NeedInventory != 0 && s.Cluster != nil {
		c := s.get("inventory", func() (any, []string) { return s.inventory(ctx) })
		use(c)
		d := c.v.(inventoryData)
		snap.Assets, snap.Findings = d.assets, d.findings
	} else if need&console.NeedInventory != 0 && s.Discover != nil {
		// Discovery is not bound by the page timeout: it is cached, and the
		// first load of a large tree may take longer.
		c := s.getTTL("inventory", s.inventoryTTL(), func() (any, []string) { return s.localInventory(context.WithoutCancel(ctx)) })
		use(c)
		d := c.v.(inventoryData)
		snap.Assets, snap.Findings = d.assets, d.findings
	}
	if need&console.NeedScorecards != 0 && s.Scorecards != nil {
		c := s.get("scorecards", func() (any, []string) {
			cs, err := s.Scorecards.List(ctx)
			if err != nil {
				return []domain.Scorecard(nil), []string{"scorecards: " + err.Error()}
			}
			return cs, nil
		})
		use(c)
		snap.Scorecards = c.v.([]domain.Scorecard)
	}
	if s.ScanAPI != nil && need&console.NeedConfig != 0 {
		c := s.guard(ctx)
		use(c)
		r := c.v.(guardResult)
		snap.Guard = r.status
		if r.err != nil {
			snap.GuardError = r.err.Error()
		}
	}
	if s.Coverage != nil && need&(console.NeedConfig|console.NeedScorecards) != 0 {
		c := s.get("coverage", func() (any, []string) { return s.coverageInput(ctx) })
		use(c)
		r := c.v.(coverageResult)
		snap.Coverage, snap.CoverageError = r.in, r.err
	}
	if need&console.NeedMetrics != 0 && s.Prometheus != "" {
		c := s.get("metrics", func() (any, []string) {
			m, err := s.metrics(ctx)
			if err != nil {
				return (*console.Metrics)(nil), []string{"prometheus: " + err.Error()}
			}
			return m, nil
		})
		use(c)
		snap.Metrics = c.v.(*console.Metrics)
	}
	return snap
}

// guardResult is the guard's status, or why it could not be read.
type guardResult struct {
	status *sdk.DeploymentStatus
	err    error
}

// guard reads how the guard behind ScanAPI is deployed, once per cache
// time, for every page and for coverage.
func (s *Source) guard(ctx context.Context) cached {
	return s.get("guard", func() (any, []string) {
		st, err := s.ScanAPI.Status(ctx)
		if err != nil {
			return guardResult{err: err}, []string{"guard status: " + err.Error()}
		}
		return guardResult{status: st}, nil
	})
}

// GuardStatus is how the guard behind ScanAPI is deployed, as the pages
// show it: the same reading within the cache time, so a caller that rates
// from it agrees with them. Both are nil without a Scan API.
func (s *Source) GuardStatus(ctx context.Context) (*sdk.DeploymentStatus, error) {
	if s.ScanAPI == nil {
		return nil, nil
	}
	r := s.guard(ctx).v.(guardResult)
	return r.status, r.err
}

// coverageResult is what coverageInput read: the input, or why there is
// none.
type coverageResult struct {
	in  *app.CoverageInput
	err string
}

// coverageInput gathers what coverage is rated with from the configuration
// the guards load, as the operator's policy review does: the policy
// namespaces' objects, and in cluster mode only the ScanPolicies that
// Kyverno runs for their current spec (console.ScanPolicyReady), since one
// nothing enforces is no control. Local mode rates its files, as `cigua
// coverage --config` does. A failure is a warning, and the console then
// rates no id as covered (Snapshot.CoverageError).
func (s *Source) coverageInput(ctx context.Context) (any, []string) {
	d := s.get("config", func() (any, []string) { return s.config(ctx) }).v.(configData)
	b := &v1alpha1.Bundle{Profiles: map[string]*v1alpha1.SecurityProfile{}, AgentPolicies: d.policies, GatewayPolicies: d.routes}
	for _, p := range d.profiles {
		b.Profiles[p.Name] = p
	}
	for _, sp := range d.scans {
		if s.Cluster == nil || console.ScanPolicyReady(sp) {
			b.ScanPolicies = append(b.ScanPolicies, sp)
		}
	}
	in, _, err := s.Coverage.Inputs(ctx, b)
	if err != nil {
		return coverageResult{err: err.Error()}, []string{"coverage: " + err.Error()}
	}
	return coverageResult{in: &in}, nil
}

func (s *Source) config(ctx context.Context) (any, []string) {
	var d configData
	var warns []string
	warn := func(what string, err error) { warns = append(warns, what+": "+err.Error()) }
	if s.Cluster == nil {
		if s.ConfigDir != "" {
			b, err := v1alpha1.LoadDir(s.ConfigDir)
			if err != nil {
				warn("config "+s.ConfigDir, err)
			} else {
				for _, p := range b.Profiles {
					d.profiles = append(d.profiles, p)
				}
				sort.Slice(d.profiles, func(i, j int) bool { return d.profiles[i].Name < d.profiles[j].Name })
				d.policies, d.campaigns = b.AgentPolicies, b.Campaigns
				d.routes, d.scans, d.plugins = b.GatewayPolicies, b.ScanPolicies, b.Plugins
			}
		}
		return d, warns
	}
	nss := s.policyNamespaces()
	profiles, err := v1alpha1.ListInNamespaces(ctx, s.Cluster, nss, func(l *v1alpha1.SecurityProfileList) []v1alpha1.SecurityProfile { return l.Items })
	if err != nil {
		warn("SecurityProfiles", err)
	}
	for i := range profiles {
		d.profiles = append(d.profiles, &profiles[i])
	}
	policies, err := v1alpha1.ListInNamespaces(ctx, s.Cluster, nss, func(l *v1alpha1.AgentPolicyList) []v1alpha1.AgentPolicy { return l.Items })
	if err != nil {
		warn("AgentPolicies", err)
	}
	for i := range policies {
		d.policies = append(d.policies, &policies[i])
	}
	var campaigns v1alpha1.RedTeamCampaignList
	if err := s.Cluster.List(ctx, &campaigns); err != nil {
		warn("RedTeamCampaigns", err)
	}
	for i := range campaigns.Items {
		d.campaigns = append(d.campaigns, &campaigns.Items[i])
	}
	routes, err := v1alpha1.ListInNamespaces(ctx, s.Cluster, nss, func(l *v1alpha1.GatewayPolicyList) []v1alpha1.GatewayPolicy { return l.Items })
	if err != nil {
		warn("GatewayPolicies", err)
	}
	for i := range routes {
		d.routes = append(d.routes, &routes[i])
	}
	var scans v1alpha1.ScanPolicyList
	if err := s.Cluster.List(ctx, &scans); err != nil {
		warn("ScanPolicies", err)
	}
	for i := range scans.Items {
		d.scans = append(d.scans, &scans.Items[i])
	}
	var plugins v1alpha1.CiguaPluginList
	if err := s.Cluster.List(ctx, &plugins); err != nil {
		warn("CiguaPlugins", err)
	}
	for i := range plugins.Items {
		d.plugins = append(d.plugins, &plugins.Items[i])
	}
	return d, warns
}

// policyNamespaces are where cluster mode reads the policy kinds.
func (s *Source) policyNamespaces() []string {
	return v1alpha1.PolicyNamespaces(v1alpha1.DefaultPolicyNamespace, s.PolicyNamespaces...)
}

func (s *Source) inventory(ctx context.Context) (any, []string) {
	var d inventoryData
	var warns []string
	var assets v1alpha1.AIAssetList
	if err := s.Cluster.List(ctx, &assets); err != nil {
		warns = append(warns, "AIAssets: "+err.Error())
	}
	d.assets = assets.Items
	for _, kind := range []string{"PolicyReportList", "ClusterPolicyReportList"} {
		l := &unstructured.UnstructuredList{}
		l.SetGroupVersionKind(schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: kind})
		if err := s.Cluster.List(ctx, l); err != nil {
			warns = append(warns, kind+": "+err.Error())
			continue
		}
		for _, item := range l.Items {
			d.findings = append(d.findings, reportResults(item)...)
		}
	}
	return d, warns
}

// reportResults flattens the results of one (Cluster)PolicyReport.
func reportResults(u unstructured.Unstructured) []console.ReportResult {
	results, _, _ := unstructured.NestedSlice(u.Object, "results")
	var out []console.ReportResult
	for _, r := range results {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		str := func(k string) string { v, _ := m[k].(string); return v }
		rr := console.ReportResult{Namespace: u.GetNamespace(), Policy: str("policy"), Rule: str("rule"),
			Result: str("result"), Severity: str("severity"), Message: str("message")}
		if props, ok := m["properties"].(map[string]any); ok {
			rr.Remediation, _ = props["remediation"].(string)
			rr.AssetID, _ = props["asset_id"].(string)
		}
		if res, ok := m["resources"].([]any); ok && len(res) > 0 {
			if rm, ok := res[0].(map[string]any); ok {
				k, _ := rm["kind"].(string)
				n, _ := rm["name"].(string)
				rr.Resource = k + "/" + n
			}
		}
		out = append(out, rr)
	}
	return out
}

// metrics queries guard aggregates over the last 24 hours.
func (s *Source) metrics(ctx context.Context) (*console.Metrics, error) {
	verdicts, err := s.query(ctx, `sum by (action) (increase(cigua_verdicts_total[24h]))`, "action")
	if err != nil {
		return nil, err
	}
	top, err := s.query(ctx, `topk(5, sum by (detection_id) (increase(cigua_detections_total[24h])))`, "detection_id")
	if err != nil {
		return nil, err
	}
	m := &console.Metrics{Window: "24h", Verdicts: map[string]float64{}}
	for _, c := range verdicts {
		m.Verdicts[c.Label] = c.Value
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Value > top[j].Value })
	m.TopDetections = top
	// The hourly series is a nicety: the page works without it.
	m.Hourly, _ = s.hourly(ctx)
	m.GuardReplicas = s.guardReplicas(ctx)
	return m, nil
}

// guardReplicas counts the guards Prometheus scrapes, by a gauge every
// guard exports; 0 when it cannot tell. A Prometheus that scrapes through a
// Service rather than each pod sees one series however many replicas run.
func (s *Source) guardReplicas(ctx context.Context) int {
	c, err := s.query(ctx, `count(cigua_policy_bundles_unsigned)`, "")
	if err != nil || len(c) != 1 || !(c[0].Value >= 1 && c[0].Value <= 1e6) {
		return 0
	}
	return int(c[0].Value)
}

type promResponse struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   struct {
		Result []struct {
			Metric map[string]string `json:"metric"`
			Value  [2]any            `json:"value"`
			Values [][2]any          `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func (s *Source) prom(ctx context.Context, path string, v url.Values) (promResponse, error) {
	var body promResponse
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Prometheus+path+"?"+v.Encode(), nil)
	if err != nil {
		return body, err
	}
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return body, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return body, err
	}
	if body.Status != "success" {
		return body, fmt.Errorf("query failed: %s", body.Error)
	}
	return body, nil
}

func sample(v any) (float64, bool) {
	str, _ := v.(string)
	f, err := strconv.ParseFloat(str, 64)
	return f, err == nil
}

func (s *Source) query(ctx context.Context, q, label string) ([]console.Count, error) {
	body, err := s.prom(ctx, "/api/v1/query", url.Values{"query": {q}})
	if err != nil {
		return nil, err
	}
	var out []console.Count
	for _, r := range body.Data.Result {
		if f, ok := sample(r.Value[1]); ok {
			out = append(out, console.Count{Label: r.Metric[label], Value: f})
		}
	}
	return out, nil
}

// hourly returns verdicts and blocks per hour over the last 24 hours.
func (s *Source) hourly(ctx context.Context) ([]console.Bucket, error) {
	end := s.now().Truncate(time.Hour)
	start := end.Add(-23 * time.Hour)
	v := url.Values{"query": {`sum by (action) (increase(cigua_verdicts_total[1h]))`},
		"start": {strconv.FormatInt(start.Unix(), 10)}, "end": {strconv.FormatInt(end.Unix(), 10)}, "step": {"3600"}}
	body, err := s.prom(ctx, "/api/v1/query_range", v)
	if err != nil {
		return nil, err
	}
	buckets := make([]console.Bucket, 24)
	for i := range buckets {
		buckets[i].Start = start.Add(time.Duration(i) * time.Hour)
	}
	for _, r := range body.Data.Result {
		for _, p := range r.Values {
			ts, ok := p[0].(float64)
			f, ok2 := sample(p[1])
			if !ok || !ok2 {
				continue
			}
			i := int(time.Unix(int64(ts), 0).Sub(start) / time.Hour)
			if i < 0 || i >= len(buckets) {
				continue
			}
			buckets[i].Total += f
			if r.Metric["action"] == "block" {
				buckets[i].Blocked += f
			}
		}
	}
	return buckets, nil
}

// Approvals implements console.Data.
func (s *Source) Approvals(ctx context.Context) ([]domain.Approval, error) {
	if s.ScanAPI == nil {
		return nil, console.ErrNotConfigured
	}
	return s.ScanAPI.Approvals(ctx, "")
}

// Decide implements console.Data. The Scan API records the console's approver
// key as the approver and the human in decided_by. A guard whose status does
// not say it takes decided_by, or cannot be read, gets the name inside the
// reason instead, so it is never dropped. A blank reason on a denial goes as
// it is: the guard refuses it.
func (s *Source) Decide(ctx context.Context, id string, approve bool, user, reason string) (domain.Approval, error) {
	if s.ScanAPI == nil {
		return domain.Approval{}, fmt.Errorf("approvals are %w", console.ErrNotConfigured)
	}
	if st, _ := s.GuardStatus(ctx); st != nil && st.ApprovalDecidedBy {
		return s.ScanAPI.DecideFor(ctx, id, approve, user, reason)
	}
	if !approve && strings.TrimSpace(reason) == "" {
		return s.ScanAPI.Decide(ctx, id, approve, "")
	}
	return s.ScanAPI.Decide(ctx, id, approve, console.ApproverTag(user)+reason)
}

// Quarantines implements console.Data: from the guard when the Scan API is
// configured (it knows API and resource quarantines), else from the
// AgentQuarantine resources.
func (s *Source) Quarantines(ctx context.Context) ([]domain.Quarantine, error) {
	if s.ScanAPI != nil {
		return s.ScanAPI.Quarantines(ctx)
	}
	if s.Cluster == nil {
		return nil, console.ErrNotConfigured
	}
	items, err := v1alpha1.ListInNamespaces(ctx, s.Cluster, s.policyNamespaces(), func(l *v1alpha1.AgentQuarantineList) []v1alpha1.AgentQuarantine { return l.Items })
	if err != nil {
		return nil, err
	}
	out := make([]domain.Quarantine, 0, len(items))
	for _, q := range items {
		d := domain.Quarantine{Agent: q.Spec.Agent, Reason: q.Spec.Reason, Since: q.CreationTimestamp.Time, Source: "crd"}
		if t, err := time.Parse(time.RFC3339, q.Spec.Until); err == nil {
			if t.Before(s.now()) {
				continue
			}
			d.Until = t
		}
		out = append(out, d)
	}
	return out, nil
}

// Grants implements console.Data (AgentGrant resources, cluster mode).
func (s *Source) Grants(ctx context.Context) ([]console.Grant, error) {
	if s.Cluster == nil {
		return nil, console.ErrNotConfigured
	}
	var l v1alpha1.AgentGrantList
	if err := s.Cluster.List(ctx, &l); err != nil {
		return nil, err
	}
	out := make([]console.Grant, 0, len(l.Items))
	for _, g := range l.Items {
		cg := console.Grant{Name: g.Name, Agent: g.Spec.Agent, Session: g.Spec.Session, GrantedBy: g.Spec.GrantedBy,
			MaxCalls: g.Spec.MaxCalls, DataScopes: g.Spec.DataScopes, ExpiresAt: g.Spec.ExpiresAt.Time}
		for _, t := range g.Spec.Tools {
			cg.Tools = append(cg.Tools, t.Server+"/"+t.Tool)
		}
		out = append(out, cg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt.Before(out[j].ExpiresAt) })
	return out, nil
}

func search(s console.Search) scanapi.Search {
	return scanapi.Search{Collection: s.Collection, Query: s.Query, View: s.View, Format: s.Format, Columns: s.Columns, Limit: s.Limit}
}

// newColumn is the decision column a store may not know yet.
const newColumn = "decided_by"

// Search implements console.Data through the store's CSV export, so the
// columns and their rendering come from the server's field registry.
func (s *Source) Search(ctx context.Context, q console.Search) (console.Table, error) {
	if s.Store == nil {
		return console.Table{}, console.ErrNotConfigured
	}
	q.Format = "csv"
	b, _, err := s.Store.Export(ctx, search(q))
	// A store older than a column the pages ask for refuses the whole
	// search by its name; the page does without it.
	if err != nil && slices.Contains(q.Columns, newColumn) && strings.Contains(err.Error(), `unknown column "`+newColumn+`"`) {
		q.Columns = slices.DeleteFunc(slices.Clone(q.Columns), func(c string) bool { return c == newColumn })
		b, _, err = s.Store.Export(ctx, search(q))
	}
	if err != nil {
		return console.Table{}, err
	}
	return parseTable(b)
}

// Facets implements console.Data.
func (s *Source) Facets(ctx context.Context, q console.Search, fields []string) (map[string][]domain.FacetCount, error) {
	if s.Store == nil {
		return nil, console.ErrNotConfigured
	}
	return s.Store.Facets(ctx, search(q), fields, 8)
}

// Export implements console.Data.
func (s *Source) Export(ctx context.Context, q console.Search) ([]byte, string, error) {
	if s.Store == nil {
		return nil, "", console.ErrNotConfigured
	}
	return s.Store.Export(ctx, search(q))
}

// Activity implements console.Data.
func (s *Source) Activity(ctx context.Context, agent, session, since string) ([]console.ActivityItem, error) {
	if s.Store == nil {
		return nil, console.ErrNotConfigured
	}
	items, err := s.Store.Activity(ctx, agent, session, since)
	if err != nil {
		return nil, err
	}
	out := make([]console.ActivityItem, 0, len(items))
	for _, m := range items {
		out = append(out, activityItem(m))
	}
	return out, nil
}

// Compliance implements console.Data: ComplianceDir is one report directory
// or a directory of them.
func (s *Source) Compliance(context.Context) ([]console.ComplianceReport, error) {
	if s.ComplianceDir == "" {
		return nil, console.ErrNotConfigured
	}
	dirs := []string{s.ComplianceDir}
	if _, err := os.Stat(filepath.Join(s.ComplianceDir, oscal.ReportFile)); err != nil {
		entries, err := os.ReadDir(s.ComplianceDir)
		if err != nil {
			return nil, err
		}
		dirs = dirs[:0]
		for _, e := range entries {
			if e.IsDir() {
				if _, err := os.Stat(filepath.Join(s.ComplianceDir, e.Name(), oscal.ReportFile)); err == nil {
					dirs = append(dirs, filepath.Join(s.ComplianceDir, e.Name()))
				}
			}
		}
	}
	out := make([]console.ComplianceReport, 0, len(dirs))
	for _, d := range dirs {
		r := console.ComplianceReport{Dir: d}
		if _, err := os.Stat(filepath.Join(d, oscal.SignatureFile)); err == nil {
			r.Signed = true
		}
		b, err := os.ReadFile(filepath.Join(d, oscal.ReportFile)) // #nosec G304 -- operator-provided directory
		if err == nil {
			r.Summary, err = oscal.Read(b)
		}
		if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out, nil
}

// chainOnly hides checkpoints, so a log without trusted keys is verified as
// a hash chain and its signatures are reported as not checked.
type chainOnly struct{ ports.AuditStore }

func (chainOnly) Checkpoints(context.Context) ([]domain.Envelope, error) { return nil, nil }

type clock struct{ now func() time.Time }

func (c clock) Now() time.Time { return c.now() }

// Audit implements console.Data.
func (s *Source) Audit(ctx context.Context, limit int) (console.AuditLog, error) {
	if s.AuditDir == "" {
		return console.AuditLog{}, console.ErrNotConfigured
	}
	getenv := s.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	st, err := audit.Open(s.AuditDir, "", getenv, clock{s.now})
	if err != nil {
		return console.AuditLog{}, err
	}
	l := console.AuditLog{Location: s.AuditDir, KeysConfigured: len(s.AuditKeys) > 0}
	var verifyStore ports.AuditStore
	verifyStore = st
	if !l.KeysConfigured {
		verifyStore = chainOnly{st}
	}
	v, err := (&app.AuditTrail{Store: verifyStore, Signer: &attest.Signer{Trusted: s.AuditKeys}, Clock: clock{s.now}}).Verify(ctx)
	if err != nil {
		return l, err
	}
	l.Total, l.Checkpoints, l.Covered, l.Anchored, l.Problems = v.Entries, v.Checkpoints, v.Covered, v.Anchored, v.Problems
	if !l.KeysConfigured {
		if cps, err := st.Checkpoints(ctx); err == nil {
			l.Checkpoints = len(cps)
		}
	}
	es, err := st.Entries(ctx)
	if err != nil {
		return l, err
	}
	for i := len(es) - 1; i >= 0 && len(l.Entries) < limit; i-- {
		l.Entries = append(l.Entries, es[i])
	}
	return l, nil
}
