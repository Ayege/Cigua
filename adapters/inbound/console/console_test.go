package console

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/catalog"
	"github.com/thureon/thureon/core/domain"
)

type fakeData struct {
	snap    Snapshot
	pending []domain.Approval
	decided []string
}

func (f *fakeData) Snapshot(context.Context) Snapshot { return f.snap }
func (f *fakeData) Approvals(context.Context) ([]domain.Approval, bool, error) {
	return f.pending, true, nil
}
func (f *fakeData) Decide(_ context.Context, id string, approve bool, user, reason string) (domain.Approval, error) {
	f.decided = append(f.decided, id+"|"+map[bool]string{true: "approve", false: "deny"}[approve]+"|"+user+"|"+reason)
	return domain.Approval{ID: id}, nil
}

func newFake() *fakeData {
	risk, passed := 64, false
	return &fakeData{
		snap: Snapshot{Mode: "local",
			AgentPolicies: []*v1alpha1.AgentPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "support"}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://x/a"}}}},
			Assets:        []v1alpha1.AIAsset{{Spec: v1alpha1.AIAssetSpec{Kind: "model", Name: "<script>alert(1)</script>", Location: "ns/x"}}},
			Campaigns: []*v1alpha1.RedTeamCampaign{{ObjectMeta: metav1.ObjectMeta{Name: "nightly"},
				Status: v1alpha1.RedTeamCampaignStatus{LastRun: &metav1.Time{Time: time.Now().Add(-time.Hour)}, RiskScore: &risk, Passed: &passed}}},
			Findings: []ReportResult{{Rule: "TH-POS-004", Result: "fail", Severity: "high", Resource: "Deployment/vllm", Message: "privileged"}},
			Scorecards: []domain.Scorecard{{Detector: "ml", Version: "1", Suite: "seed", Detections: []domain.DetectionScore{
				{ID: "TH-PI-001", TP: 95, FN: 5, F1: 0.95, Recall: 0.95, FPR: 0.005},
				{ID: "TH-TOX-001", TP: 60, FN: 40, F1: 0.7, Recall: 0.6, FPR: 0.02}}}},
			Metrics: &Metrics{Window: "24h", Verdicts: map[string]float64{"allow": 90, "block": 10}},
		},
		pending: []domain.Approval{{ID: "ap-1", Agent: "spiffe://x/a", Server: "billing", Tool: "refund",
			Arguments: map[string]any{"amount": 480}, Created: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}},
	}
}

func newServer(t *testing.T, d Data, a Auth) http.Handler {
	t.Helper()
	s, err := New(&Server{Data: d, Catalog: catalog.Default(), Auth: a, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return s.Handler()
}

func do(h http.Handler, method, target string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, target, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestNewRequiresAuth(t *testing.T) {
	if _, err := New(&Server{Data: newFake()}); err == nil {
		t.Fatal("a console without auth must not start")
	}
}

func TestLocalTokenFlowAndPages(t *testing.T) {
	h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	if w := do(h, "GET", "/", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := do(h, "GET", "/?token=wrong", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
	w := do(h, "GET", "/approvals?token=tok", nil, nil)
	if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "tok") || !strings.Contains(w.Header().Get("Set-Cookie"), "HttpOnly") {
		t.Fatalf("token exchange: %d %v", w.Code, w.Header())
	}
	for _, target := range []string{"//evil.example/x?token=tok", "/agents?token=tok&x=1"} {
		if loc := do(h, "GET", target, nil, nil).Header().Get("Location"); !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") {
			t.Fatalf("%s: redirect must stay on site: %q", target, loc)
		}
	}
	cookie := map[string]string{"Cookie": cookieName + "=tok"}
	for _, p := range []string{"/", "/approvals", "/agents", "/inventory", "/redteam", "/detectors"} {
		w := do(h, "GET", p, nil, cookie)
		if w.Code != 200 {
			t.Fatalf("%s: %d", p, w.Code)
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s: security headers missing", p)
		}
	}
	inv := do(h, "GET", "/inventory", nil, cookie).Body.String()
	if strings.Contains(inv, "<script>alert(1)</script>") || !strings.Contains(inv, "&lt;script&gt;") {
		t.Fatal("asset names must be HTML-escaped")
	}
	if b := do(h, "GET", "/", nil, cookie).Body.String(); !strings.Contains(b, "64") || !strings.Contains(b, "TH-POS-004") || !strings.Contains(b, "10%") {
		t.Fatal("overview must show risk score, failing posture and block rate")
	}
	if w := do(h, "GET", "/static/console.css", nil, nil); w.Code != 200 {
		t.Fatalf("static: %d", w.Code)
	}
}

func TestDecideNeedsCSRFOriginAndApprover(t *testing.T) {
	d := newFake()
	s, _ := New(&Server{Data: d, Catalog: catalog.Default(), Auth: Auth{IdentityHeader: "X-User", GroupsHeader: "X-Groups", ApproverGroups: []string{"sec"}}})
	h := s.Handler()
	alice := map[string]string{"X-User": "alice", "X-Groups": "dev, sec"}
	bob := map[string]string{"X-User": "bob", "X-Groups": "dev"}
	if w := do(h, "GET", "/approvals", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no identity header: %d", w.Code)
	}
	if b := do(h, "GET", "/approvals", nil, bob).Body.String(); strings.Contains(b, "Approve once") {
		t.Fatal("non-approvers must not see decision buttons")
	}
	tokA := s.csrf(user{Name: "alice"})
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"reason": {"ok"}}, alice); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {s.csrf(user{Name: "bob"})}}, alice); w.Code != http.StatusForbidden {
		t.Fatalf("another user's CSRF token: %d", w.Code)
	}
	evil := map[string]string{"X-User": "alice", "X-Groups": "sec", "Origin": "https://evil.example"}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {tokA}}, evil); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin: %d", w.Code)
	}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {s.csrf(user{Name: "bob"})}}, bob); w.Code != http.StatusForbidden {
		t.Fatalf("non-approver: %d", w.Code)
	}
	if w := do(h, "POST", "/approvals/ap-1/delete", url.Values{"csrf": {tokA}}, alice); w.Code != http.StatusBadRequest {
		t.Fatalf("bad decision: %d", w.Code)
	}
	w := do(h, "POST", "/approvals/ap-1/deny", url.Values{"csrf": {tokA}, "reason": {"too large"}}, alice)
	if w.Code != http.StatusSeeOther || len(d.decided) != 1 || d.decided[0] != "ap-1|deny|alice|too large" {
		t.Fatalf("decision: %d %v", w.Code, d.decided)
	}
}

func TestBuildCoverage(t *testing.T) {
	c := BuildCoverage(catalog.Default(), newFake().snap)
	status := map[string]string{}
	for _, r := range c.Rows {
		status[r.ID] = r.Status
	}
	if status["TH-PI-001"] != StatusMeets || status["TH-TOX-001"] != StatusBelow || status["TH-SQL-001"] != StatusUnmeasured ||
		status["TH-AG-002"] != StatusDeterministic {
		t.Fatalf("statuses: %v", status)
	}
	if c.Rows[0].Status != StatusBelow {
		t.Fatal("gaps must sort first")
	}
	sum := 0
	for _, n := range c.Counts {
		sum += n
	}
	if sum != len(c.Rows) {
		t.Fatal("counts must add up")
	}
}
