// Package consoledata assembles the console's read model (ADR-0025) from
// sources Thureon already has: the Kubernetes API (cluster mode) or a config
// directory (local mode), Bench scorecards, Prometheus and the Scan API. A
// source that fails becomes a warning; the console never fails because one
// source is down.
package consoledata

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/thureon/thureon/adapters/inbound/console"
	"github.com/thureon/thureon/adapters/outbound/scanapi"
	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Source implements console.Data.
type Source struct {
	// Cluster selects cluster mode (CRDs and PolicyReports through the
	// Kubernetes API, read-only). Otherwise ConfigDir is read (local mode).
	Cluster   client.Reader
	ConfigDir string

	Scorecards ports.ScorecardStore // optional (bench/scorecards)
	ScanAPI    *scanapi.Client      // optional: enables the approvals page (approver key)
	Prometheus string               // optional Prometheus base URL
	HTTP       *http.Client         // for Prometheus (default 5s timeout)
}

var _ console.Data = (*Source)(nil)

// Snapshot implements console.Data.
func (s *Source) Snapshot(ctx context.Context) console.Snapshot {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var snap console.Snapshot
	warn := func(what string, err error) { snap.Warnings = append(snap.Warnings, what+": "+err.Error()) }
	if s.Cluster != nil {
		snap.Mode = "cluster"
		s.fromCluster(ctx, &snap, warn)
	} else {
		snap.Mode = "local"
		if s.ConfigDir != "" {
			b, err := v1alpha1.LoadDir(s.ConfigDir)
			if err != nil {
				warn("config "+s.ConfigDir, err)
			} else {
				for _, p := range b.Profiles {
					snap.Profiles = append(snap.Profiles, p)
				}
				sort.Slice(snap.Profiles, func(i, j int) bool { return snap.Profiles[i].Name < snap.Profiles[j].Name })
				snap.AgentPolicies, snap.Campaigns = b.AgentPolicies, b.Campaigns
			}
		}
	}
	if s.Scorecards != nil {
		if cs, err := s.Scorecards.List(ctx); err != nil {
			warn("scorecards", err)
		} else {
			snap.Scorecards = cs
		}
	}
	if s.Prometheus != "" {
		if m, err := s.metrics(ctx); err != nil {
			warn("prometheus", err)
		} else {
			snap.Metrics = m
		}
	}
	return snap
}

func (s *Source) fromCluster(ctx context.Context, snap *console.Snapshot, warn func(string, error)) {
	var profiles v1alpha1.SecurityProfileList
	if err := s.Cluster.List(ctx, &profiles); err != nil {
		warn("SecurityProfiles", err)
	}
	for i := range profiles.Items {
		snap.Profiles = append(snap.Profiles, &profiles.Items[i])
	}
	var policies v1alpha1.AgentPolicyList
	if err := s.Cluster.List(ctx, &policies); err != nil {
		warn("AgentPolicies", err)
	}
	for i := range policies.Items {
		snap.AgentPolicies = append(snap.AgentPolicies, &policies.Items[i])
	}
	var campaigns v1alpha1.RedTeamCampaignList
	if err := s.Cluster.List(ctx, &campaigns); err != nil {
		warn("RedTeamCampaigns", err)
	}
	for i := range campaigns.Items {
		snap.Campaigns = append(snap.Campaigns, &campaigns.Items[i])
	}
	var assets v1alpha1.AIAssetList
	if err := s.Cluster.List(ctx, &assets); err != nil {
		warn("AIAssets", err)
	}
	snap.Assets = assets.Items
	for _, kind := range []string{"PolicyReportList", "ClusterPolicyReportList"} {
		l := &unstructured.UnstructuredList{}
		l.SetGroupVersionKind(schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: kind})
		if err := s.Cluster.List(ctx, l); err != nil {
			warn(kind, err)
			continue
		}
		for _, item := range l.Items {
			snap.Findings = append(snap.Findings, reportResults(item)...)
		}
	}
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
	verdicts, err := s.query(ctx, `sum by (action) (increase(thureon_verdicts_total[24h]))`, "action")
	if err != nil {
		return nil, err
	}
	top, err := s.query(ctx, `topk(5, sum by (detection_id) (increase(thureon_detections_total[24h])))`, "detection_id")
	if err != nil {
		return nil, err
	}
	m := &console.Metrics{Window: "24h", Verdicts: map[string]float64{}}
	for _, c := range verdicts {
		m.Verdicts[c.Label] = c.Value
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Value > top[j].Value })
	m.TopDetections = top
	return m, nil
}

func (s *Source) query(ctx context.Context, q, label string) ([]console.Count, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Prometheus+"/api/v1/query?query="+url.QueryEscape(q), nil)
	if err != nil {
		return nil, err
	}
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("query failed: %s", body.Error)
	}
	var out []console.Count
	for _, r := range body.Data.Result {
		v, _ := r.Value[1].(string)
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			continue
		}
		out = append(out, console.Count{Label: r.Metric[label], Value: f})
	}
	return out, nil
}

// Approvals implements console.Data.
func (s *Source) Approvals(ctx context.Context) ([]domain.Approval, bool, error) {
	if s.ScanAPI == nil {
		return nil, false, nil
	}
	as, err := s.ScanAPI.Approvals(ctx, domain.ApprovalPending)
	return as, true, err
}

// Decide implements console.Data. The Scan API records the console's approver
// key as the approver; the human is recorded in the reason and in the
// console's audit log.
func (s *Source) Decide(ctx context.Context, id string, approve bool, user, reason string) (domain.Approval, error) {
	if s.ScanAPI == nil {
		return domain.Approval{}, fmt.Errorf("approvals are not configured")
	}
	return s.ScanAPI.Decide(ctx, id, approve, "[console:"+user+"] "+reason)
}
