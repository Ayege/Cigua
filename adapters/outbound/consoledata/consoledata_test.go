package consoledata

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/audit"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/adapters/present/oscal"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func promServer(t *testing.T, calls *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		if r.URL.Path == "/api/v1/query_range" {
			start := r.URL.Query().Get("start")
			var ts float64
			_ = json.Unmarshal([]byte(start), &ts)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{
				map[string]any{"metric": map[string]string{"action": "block"}, "values": []any{[]any{ts, "2"}, []any{ts + 3600, "3"}}},
				map[string]any{"metric": map[string]string{"action": "allow"}, "values": []any{[]any{ts, "8"}}},
			}}})
			return
		}
		label := "action"
		if strings.Contains(r.URL.Query().Get("query"), "detection_id") {
			label = "detection_id"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{
			map[string]any{"metric": map[string]string{label: "block"}, "value": []any{1, "7"}},
			map[string]any{"metric": map[string]string{label: "allow"}, "value": []any{1, "93"}},
		}}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLocalModeAndPrometheus(t *testing.T) {
	calls := 0
	prom := promServer(t, &calls)
	s := &Source{ConfigDir: "../../../examples/guard/config", Prometheus: prom.URL}
	snap := s.Snapshot(context.Background(), console.NeedAll)
	if snap.Mode != "local" || len(snap.Profiles) == 0 || len(snap.AgentPolicies) == 0 || len(snap.Warnings) != 0 || snap.Taken.IsZero() {
		t.Fatalf("local snapshot: %+v", snap)
	}
	m := snap.Metrics
	if m == nil || m.Verdicts["block"] != 7 || len(m.TopDetections) != 2 || m.TopDetections[0].Value != 93 {
		t.Fatalf("metrics: %+v", m)
	}
	if len(m.Hourly) != 24 || m.Hourly[0].Total != 10 || m.Hourly[0].Blocked != 2 || m.Hourly[1].Blocked != 3 {
		t.Fatalf("hourly: %+v", m.Hourly[:2])
	}
	bad := (&Source{ConfigDir: "/does/not/exist", Prometheus: "http://127.0.0.1:1"}).Snapshot(context.Background(), console.NeedAll)
	if len(bad.Warnings) != 2 {
		t.Fatalf("failing sources must become warnings: %v", bad.Warnings)
	}
	none := &Source{}
	for name, err := range map[string]error{
		"approvals": second(none.Approvals(context.Background())), "quarantines": second(none.Quarantines(context.Background())),
		"grants": second(none.Grants(context.Background())), "search": second(none.Search(context.Background(), console.Search{})),
		"compliance": second(none.Compliance(context.Background())), "audit": second(none.Audit(context.Background(), 10)),
	} {
		if !errors.Is(err, console.ErrNotConfigured) {
			t.Fatalf("%s must report not configured: %v", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

func TestSnapshotReadsOnlyWhatIsNeededAndCaches(t *testing.T) {
	calls := 0
	prom := promServer(t, &calls)
	now := time.Now()
	s := &Source{ConfigDir: "../../../examples/guard/config", Prometheus: prom.URL, Now: func() time.Time { return now }}
	if snap := s.Snapshot(context.Background(), console.NeedConfig); calls != 0 || snap.Metrics != nil {
		t.Fatal("a page that does not show metrics must not query Prometheus")
	}
	s.Snapshot(context.Background(), console.NeedMetrics)
	first := calls
	s.Snapshot(context.Background(), console.NeedMetrics)
	if calls != first {
		t.Fatal("metrics must be reused within the cache TTL")
	}
	now = now.Add(DefaultCacheTTL + time.Second)
	s.Snapshot(context.Background(), console.NeedMetrics)
	if calls == first {
		t.Fatal("metrics must be read again after the TTL")
	}
}

func clusterScheme() *runtime.Scheme {
	sch := runtime.NewScheme()
	_ = v1alpha1.AddToScheme(sch)
	for _, k := range []string{"PolicyReport", "ClusterPolicyReport"} {
		sch.AddKnownTypeWithName(schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: k}, &unstructured.Unstructured{})
		sch.AddKnownTypeWithName(schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: k + "List"}, &unstructured.UnstructuredList{})
	}
	return sch
}

func TestClusterMode(t *testing.T) {
	pr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
		"metadata": map[string]any{"name": "cigua", "namespace": "ai"},
		"results": []any{map[string]any{"policy": "CG-POS-004", "rule": "privileged", "result": "fail", "severity": "high",
			"message": "privileged", "properties": map[string]any{"remediation": "drop it"},
			"resources": []any{map[string]any{"kind": "Deployment", "name": "vllm"}}}},
	}}
	soon := metav1.NewTime(time.Now().Add(time.Hour))
	c := fake.NewClientBuilder().WithScheme(clusterScheme()).WithObjects(
		&v1alpha1.AIAsset{ObjectMeta: metav1.ObjectMeta{Name: "m", Namespace: "ai"}, Spec: v1alpha1.AIAssetSpec{Kind: "model", Name: "llama", Location: "ai/vllm"}},
		&v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ai"}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://x/*"}}},
		&v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "q", Namespace: "ai"}, Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://x/a", Reason: "leak"}},
		&v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: "ai"}, Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://x/b", Until: "2020-01-01T00:00:00Z"}},
		&v1alpha1.AgentGrant{ObjectMeta: metav1.ObjectMeta{Name: "g", Namespace: "ai"}, Spec: v1alpha1.AgentGrantSpec{Agent: "spiffe://x/a",
			Tools: []v1alpha1.ToolRule{{Server: "billing", Tool: "refund"}}, GrantedBy: "bob", ExpiresAt: soon}},
		pr,
	).Build()
	s := &Source{Cluster: c, PolicyNamespaces: []string{"ai"}}
	snap := s.Snapshot(context.Background(), console.NeedAll)
	if snap.Mode != "cluster" || len(snap.Assets) != 1 || len(snap.AgentPolicies) != 1 {
		t.Fatalf("cluster snapshot: %+v", snap)
	}
	if len(snap.Findings) != 1 || snap.Findings[0].Resource != "Deployment/vllm" || snap.Findings[0].Remediation != "drop it" {
		t.Fatalf("policy report results: %+v (warnings %v)", snap.Findings, snap.Warnings)
	}
	qs, err := s.Quarantines(context.Background())
	if err != nil || len(qs) != 1 || qs[0].Agent != "spiffe://x/a" || qs[0].Source != "crd" {
		t.Fatalf("quarantines (expired ones hidden): %v %+v", err, qs)
	}
	gs, err := s.Grants(context.Background())
	if err != nil || len(gs) != 1 || gs[0].Tools[0] != "billing/refund" || gs[0].GrantedBy != "bob" {
		t.Fatalf("grants: %v %+v", err, gs)
	}
}

// The console reads SecurityProfiles, AgentPolicies, GatewayPolicies
// and AgentQuarantines only from the policy namespaces, as the operator does
// (ADR-0047), so it never shows a policy or quarantine the guard ignores.
// Default: cigua-system.
func TestClusterModeReadsPolicyNamespacesOnly(t *testing.T) {
	m := func(ns string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: "p", Namespace: ns} }
	var objs []client.Object
	for _, ns := range []string{"cigua-system", "policies", "team-a"} {
		objs = append(objs,
			&v1alpha1.SecurityProfile{ObjectMeta: m(ns)},
			&v1alpha1.AgentPolicy{ObjectMeta: m(ns), Spec: v1alpha1.AgentPolicySpec{Agents: []string{"*"}}},
			&v1alpha1.GatewayPolicy{ObjectMeta: m(ns)},
			&v1alpha1.AgentQuarantine{ObjectMeta: m(ns), Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://x/" + ns}})
	}
	c := fake.NewClientBuilder().WithScheme(clusterScheme()).WithObjects(objs...).Build()
	for _, tc := range []struct {
		nss  []string
		want map[string]bool
	}{
		{nil, map[string]bool{"cigua-system": true}},
		{[]string{"cigua-system", "policies"}, map[string]bool{"cigua-system": true, "policies": true}},
	} {
		s := &Source{Cluster: c, PolicyNamespaces: tc.nss, CacheTTL: -1}
		snap := s.Snapshot(context.Background(), console.NeedConfig)
		var got []client.Object
		for _, p := range snap.Profiles {
			got = append(got, p)
		}
		for _, p := range snap.AgentPolicies {
			got = append(got, p)
		}
		for _, p := range snap.Routes {
			got = append(got, p)
		}
		if len(got) != 3*len(tc.want) {
			t.Errorf("namespaces %v: %d objects, want %d", tc.nss, len(got), 3*len(tc.want))
		}
		for _, o := range got {
			if !tc.want[o.GetNamespace()] {
				t.Errorf("namespaces %v: %T from %s shown", tc.nss, o, o.GetNamespace())
			}
		}
		qs, err := s.Quarantines(context.Background())
		if err != nil || len(qs) != len(tc.want) {
			t.Fatalf("namespaces %v: quarantines %v %+v", tc.nss, err, qs)
		}
		for _, q := range qs {
			if !tc.want[strings.TrimPrefix(q.Agent, "spiffe://x/")] {
				t.Errorf("namespaces %v: quarantine %s shown", tc.nss, q.Agent)
			}
		}
	}
}

func TestScanAPIAndStore(t *testing.T) {
	var reason, lastQuery, lastAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/v1/approvals":
			_, _ = w.Write([]byte(`{"approvals":[{"id":"a1","status":"used","decided":"2026-12-02T10:00:00Z"}]}`))
		case "/v1/quarantine":
			_, _ = w.Write([]byte(`{"quarantines":[{"agent":"spiffe://x/a","reason":"leak","by":"alice","source":"api"}]}`))
		case "/v1/export":
			lastQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte("time,severity,detection\n2026-12-02T10:00:00Z,high,CG-PI-001\n2026-12-02T09:00:00Z,low,'=cmd\n"))
		case "/v1/facets":
			_, _ = w.Write([]byte(`{"facets":{"severity":[{"Value":"high","Count":2}]}}`))
		case "/v1/activity":
			_, _ = w.Write([]byte(`{"items":[{"type":"decision","time":"2026-12-02T10:00:00Z","kind":"tool_call","action":"block","untrusted":true,"tainted_args":["to"],"detections":["CG-AG-004"]}]}`))
		default:
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			reason = in["reason"]
			_, _ = w.Write([]byte(`{"id":"a1","status":"denied"}`))
		}
	}))
	defer srv.Close()
	s := &Source{ScanAPI: &scanapi.Client{BaseURL: srv.URL, Token: "approver"}, Store: &scanapi.Client{BaseURL: srv.URL, Token: "query"}}
	ctx := context.Background()
	if _, err := s.Decide(ctx, "a1", false, "alice", "too large"); err != nil || reason != "[console:alice] too large" || lastAuth != "Bearer approver" {
		t.Fatalf("decide: %v %q", err, reason)
	}
	if as, err := s.Approvals(ctx); err != nil || len(as) != 1 || as[0].Decided.IsZero() {
		t.Fatalf("approvals with decided time: %v %+v", err, as)
	}
	if qs, err := s.Quarantines(ctx); err != nil || len(qs) != 1 || qs[0].By != "alice" {
		t.Fatalf("quarantines: %v %+v", err, qs)
	}
	tb, err := s.Search(ctx, console.Search{Collection: "findings", Query: "severity>=high", View: "v", Limit: 50})
	if err != nil || len(tb.Rows) != 2 || tb.Header[0] != "time" || tb.Rows[0][0] != "2026-12-02 10:00:00Z" || tb.Rows[1][2] != "=cmd" || lastAuth != "Bearer query" {
		t.Fatalf("search: %v %+v", err, tb)
	}
	if !strings.Contains(lastQuery, "format=csv") || !strings.Contains(lastQuery, "view=v") || !strings.Contains(lastQuery, "limit=50") {
		t.Fatalf("search query: %s", lastQuery)
	}
	if fs, err := s.Facets(ctx, console.Search{Collection: "findings"}, []string{"severity"}); err != nil || fs["severity"][0].Count != 2 {
		t.Fatalf("facets: %v %+v", err, fs)
	}
	items, err := s.Activity(ctx, "spiffe://x/a", "", "24h")
	if err != nil || len(items) != 1 || items[0].Kind != "tool_call" || items[0].Time.IsZero() || len(items[0].Flags) != 2 || items[0].Detections[0] != "CG-AG-004" {
		t.Fatalf("activity: %v %+v", err, items)
	}
}

func TestCompliance(t *testing.T) {
	dir := t.TempDir()
	doc, err := oscal.Render(domain.ComplianceReport{Framework: domain.Framework{ID: "owasp-llm", Title: "OWASP LLM"}, Generated: time.Now(),
		Disclaimer: domain.ComplianceDisclaimer, Results: []domain.ControlResult{{Control: domain.Control{ID: "c1", Ref: "LLM01", Title: "Prompt injection"},
			Status: domain.StatusGap, Gaps: []string{"no scorecard"}}}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "owasp")
	_ = os.MkdirAll(report, 0o750)
	_ = os.WriteFile(filepath.Join(report, oscal.ReportFile), doc, 0o600)
	_ = os.WriteFile(filepath.Join(report, oscal.SignatureFile), []byte("{}"), 0o600)
	broken := filepath.Join(dir, "broken")
	_ = os.MkdirAll(broken, 0o750)
	_ = os.WriteFile(filepath.Join(broken, oscal.ReportFile), []byte("{"), 0o600)
	for _, d := range []string{dir, report} {
		rs, err := (&Source{ComplianceDir: d}).Compliance(context.Background())
		if err != nil || len(rs) == 0 {
			t.Fatalf("%s: %v", d, err)
		}
		var ok bool
		for _, r := range rs {
			if r.Dir == report {
				ok = r.Signed && r.Summary.Framework == "owasp-llm" && r.Summary.Counts["gap"] == 1
			} else if r.Error == "" {
				t.Fatalf("a broken report must carry its error: %+v", r)
			}
		}
		if !ok {
			t.Fatalf("%s: %+v", d, rs)
		}
	}
}

func TestAuditWithoutKeysVerifiesTheChain(t *testing.T) {
	dir := t.TempDir()
	tr := &app.AuditTrail{Store: &audit.FileStore{Dir: dir}, Clock: clock{time.Now}}
	for _, a := range []string{"grant.create", "approval.approve", "quarantine.create"} {
		if _, err := tr.Append(context.Background(), domain.AuditRecord{Time: time.Now(), Actor: "alice", Action: a, Subject: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	l, err := (&Source{AuditDir: dir}).Audit(context.Background(), 2)
	if err != nil || !l.OK() || l.Total != 3 || len(l.Entries) != 2 || l.Entries[0].Seq != 3 || l.KeysConfigured || l.Unsigned() != 3 {
		t.Fatalf("audit: %v %+v", err, l)
	}
	// Tampering with an entry is reported.
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), "approval.approve") {
			_ = os.WriteFile(f, []byte(strings.Replace(string(b), "approval.approve", "approval.denyyy", 1)), 0o600)
		}
	}
	if l, err := (&Source{AuditDir: dir}).Audit(context.Background(), 10); err != nil || l.OK() {
		t.Fatalf("a modified entry must fail verification: %v %+v", err, l.Problems)
	}
}

// fakeInputs records the bundle it is asked to rate and answers with one
// detector source.
type fakeInputs struct {
	got *v1alpha1.Bundle
	err error
}

func (f *fakeInputs) Inputs(_ context.Context, b *v1alpha1.Bundle) (app.CoverageInput, app.ProtectionConfig, error) {
	f.got = b
	return app.CoverageInput{Sources: []app.CoverageSource{{Name: "ml", IDs: []domain.DetectionID{"CG-PI-001"}}}}, app.ProtectionConfig{}, f.err
}

// The console rates coverage on what the operator rates: in a cluster, only
// the ScanPolicies that are Ready count; in local mode, the files do.
func TestCoverageInputsFollowTheOperator(t *testing.T) {
	ready := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "KyvernoReady", ObservedGeneration: 2}
	notReady := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "KyvernoNotInstalled", ObservedGeneration: 2}
	rendered := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Rendered", ObservedGeneration: 2}
	sp := func(name string, gen int64, conds ...metav1.Condition) *v1alpha1.ScanPolicy {
		return &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: name, Generation: gen}, Status: v1alpha1.ScanPolicyStatus{Conditions: conds}}
	}
	c := fake.NewClientBuilder().WithScheme(clusterScheme()).WithObjects(
		sp("live", 2, ready),
		sp("no-kyverno", 2, notReady),
		sp("fresh", 2),
		sp("edited", 3, ready),          // the status is for the spec before the edit
		sp("old-operator", 2, rendered), // Ready without the Kyverno check
		&v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ai"}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://x/*"}}},
	).Build()
	f := &fakeInputs{}
	snap := (&Source{Cluster: c, PolicyNamespaces: []string{"ai"}, Coverage: f}).Snapshot(context.Background(), console.NeedAll)
	if snap.Coverage == nil || len(snap.Coverage.Sources) != 1 {
		t.Fatalf("coverage input: %+v (warnings %v)", snap.Coverage, snap.Warnings)
	}
	if len(f.got.ScanPolicies) != 1 || f.got.ScanPolicies[0].Name != "live" || len(f.got.AgentPolicies) != 1 {
		t.Fatalf("a ScanPolicy nothing enforces is no control: %+v", f.got.ScanPolicies)
	}

	f = &fakeInputs{}
	local := (&Source{ConfigDir: "../../../examples/guard/config", Coverage: f}).Snapshot(context.Background(), console.NeedConfig)
	if local.Coverage == nil || len(f.got.Profiles) == 0 || len(f.got.Profiles) != len(local.Profiles) {
		t.Fatalf("local profiles reach the rating: %+v", f.got)
	}
	// A page that reads neither configuration nor scorecards does not ask.
	f = &fakeInputs{}
	if got := (&Source{ConfigDir: "../../../examples/guard/config", Coverage: f}).Snapshot(context.Background(), console.NeedMetrics); got.Coverage != nil || f.got != nil {
		t.Fatal("coverage asked for by a page that does not rate")
	}
	// A failure is a warning, and the console rates no id as covered.
	f = &fakeInputs{err: errors.New("plugins file unreadable")}
	bad := (&Source{ConfigDir: "../../../examples/guard/config", Coverage: f}).Snapshot(context.Background(), console.NeedConfig)
	if bad.Coverage != nil || bad.CoverageError != "plugins file unreadable" || !strings.Contains(strings.Join(bad.Warnings, " "), "coverage: plugins file unreadable") {
		t.Fatalf("failure: %q %+v", bad.CoverageError, bad.Warnings)
	}
}

// The snapshot reads the guard's status from the Scan API and its replica
// count from Prometheus; a guard that cannot be read is a warning, and no
// status.
func TestSnapshotReadsTheGuard(t *testing.T) {
	code, calls := http.StatusOK, 0
	guard := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"version":"1","default_profile":"strict","state":"memory","flow_store":"memory"}`))
	}))
	defer guard.Close()
	series := []any{map[string]any{"metric": map[string]string{}, "value": []any{1, "3"}}}
	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result := []any{}
		if r.URL.Query().Get("query") == "count(cigua_policy_bundles_unsigned)" {
			result = series
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": result}})
	}))
	defer prom.Close()
	ctx := context.Background()
	s := &Source{ScanAPI: &scanapi.Client{BaseURL: guard.URL, Token: "approver"}, Prometheus: prom.URL}
	snap := s.Snapshot(ctx, console.NeedAll)
	if snap.Guard == nil || snap.Guard.DefaultProfile != "strict" || snap.GuardError != "" || snap.Metrics == nil || snap.Metrics.GuardReplicas != 3 || len(snap.Warnings) != 0 {
		t.Fatalf("guard %+v %q metrics %+v warnings %v", snap.Guard, snap.GuardError, snap.Metrics, snap.Warnings)
	}
	// Read once for every page within the cache time.
	if s.Snapshot(ctx, console.NeedConfig); calls != 1 {
		t.Errorf("status read %d times", calls)
	}
	if snap := s.Snapshot(ctx, console.NeedInventory); snap.Guard != nil || calls != 1 {
		t.Errorf("a page without configuration reads no status: %+v", snap.Guard)
	}

	code, series = http.StatusNotFound, []any{}
	s = &Source{ScanAPI: s.ScanAPI, Prometheus: prom.URL}
	snap = s.Snapshot(ctx, console.NeedAll)
	if snap.Guard != nil || !strings.Contains(snap.GuardError, "404") || snap.Metrics.GuardReplicas != 0 {
		t.Fatalf("unreadable: %+v %q %+v", snap.Guard, snap.GuardError, snap.Metrics)
	}
	if len(snap.Warnings) != 1 || !strings.HasPrefix(snap.Warnings[0], "guard status: ") {
		t.Errorf("warnings %v", snap.Warnings)
	}
	// Without --scan-api there is nothing to read and nothing to warn about.
	if snap := (&Source{}).Snapshot(ctx, console.NeedAll); snap.Guard != nil || snap.GuardError != "" || len(snap.Warnings) != 0 {
		t.Errorf("no Scan API: %+v %q %v", snap.Guard, snap.GuardError, snap.Warnings)
	}
}
