package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

var qat = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func queryServer(t *testing.T) (*httptest.Server, *findingstore.Store) {
	t.Helper()
	st, err := findingstore.OpenStore(t.TempDir(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var fs []domain.Finding
	for i := 0; i < 250; i++ {
		fs = append(fs, domain.Finding{ID: fmt.Sprintf("f%03d", i), DetectionID: []domain.DetectionID{"CG-PI-001", "CG-DLP-001"}[i%2],
			Severity: domain.Severity(1 + i%5), Action: domain.Action(i % 5), Source: "ml", Message: "m", Time: qat.Add(time.Duration(i) * time.Second),
			Attributes: map[string]string{app.AttrAgent: []string{"spiffe://acme/a", "spiffe://acme/b"}[i%2], "request_id": fmt.Sprintf("r%03d", i)}})
	}
	if err := st.Findings.Put(context.Background(), fs...); err != nil {
		t.Fatal(err)
	}
	views := []domain.View{{Name: "crit", Collection: "findings", Query: "severity:critical", Columns: []string{"severity", "agent"}},
		{Name: "dec", Collection: "decisions", Query: "kind:tool_call"}}
	api := &API{Principals: ParsePrincipals("bot=apptok", "alice=atok", "soc=qtok"),
		Query: &QueryAPI{Findings: st.Findings, Decisions: st.Decisions, Views: views, Product: ocsf.Product{Name: "Cigua"}, Now: func() time.Time { return qat.Add(time.Hour) }}}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	return srv, st
}

func get(t *testing.T, srv *httptest.Server, path, tok string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestQueryKeyScopes(t *testing.T) {
	srv, _ := queryServer(t)
	for tok, want := range map[string]int{"": 401, "apptok": 403, "qtok": 200, "atok": 200} {
		if code, _ := get(t, srv, "/v1/findings", tok); code != want {
			t.Errorf("token %q: %d, want %d", tok, code, want)
		}
	}
	// A query key is read-only: no scan routes (worker mode has none at all),
	// and on a guard API every other route refuses it.
	g := &API{Principals: ParsePrincipals("bot=apptok", "", "soc=qtok"), Engine: nil}
	gs := httptest.NewServer((&API{Principals: g.Principals, Engine: g.Engine}).Handler())
	defer gs.Close()
	if code, _ := get(t, gs, "/v1/approvals", "qtok"); code != http.StatusNotFound {
		t.Fatalf("worker mode serves only search routes: %d", code)
	}
}

func TestQueryPagesFacetsAndErrors(t *testing.T) {
	srv, _ := queryServer(t)
	seen := map[string]bool{}
	path := "/v1/findings?" + url.Values{"q": {"agent:spiffe://acme/a"}, "limit": {"40"}}.Encode()
	for i := 0; i < 10 && path != ""; i++ {
		code, b := get(t, srv, path, "qtok")
		if code != 200 {
			t.Fatalf("%d %s", code, b)
		}
		var page struct {
			Items []map[string]any `json:"items"`
			Next  string           `json:"next"`
		}
		_ = json.Unmarshal(b, &page)
		for _, it := range page.Items {
			id := it["finding_info"].(map[string]any)["uid"].(string)
			if seen[id] {
				t.Fatalf("%s twice", id)
			}
			seen[id] = true
		}
		path = ""
		if page.Next != "" {
			path = "/v1/findings?" + url.Values{"q": {"agent:spiffe://acme/a"}, "limit": {"40"}, "cursor": {page.Next}}.Encode()
		}
	}
	if len(seen) != 125 {
		t.Fatalf("paged %d findings, want 125", len(seen))
	}
	code, b := get(t, srv, "/v1/facets?collection=findings&fields=severity,detection&q="+url.QueryEscape("agent:spiffe://acme/b"), "qtok")
	// Keys are lower-case on the wire (B131); a map shows the exact names.
	var f struct {
		Facets map[string][]map[string]any `json:"facets"`
	}
	_ = json.Unmarshal(b, &f)
	total := 0
	for _, c := range f.Facets["detection"] {
		n, _ := c["count"].(float64)
		total += int(n)
		if _, ok := c["value"].(string); !ok {
			t.Fatalf("facet without a lower-case value key: %s", b)
		}
	}
	if code != 200 || total != 125 || len(f.Facets["severity"]) == 0 {
		t.Fatalf("facets: %d %s", code, b)
	}
	for _, bad := range []string{"/v1/findings?q=bogus:x", "/v1/findings?limit=0", "/v1/findings?view=nope", "/v1/findings?view=dec",
		"/v1/facets?collection=other", "/v1/export?format=xml", "/v1/findings?cursor=%25%25"} {
		if code, _ := get(t, srv, bad, "qtok"); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	if code, b := get(t, srv, "/v1/fields", "qtok"); code != 200 || !strings.Contains(string(b), `"indexed":true`) {
		t.Fatalf("fields: %d", code)
	}
	if code, b := get(t, srv, "/v1/views", "qtok"); code != 200 || !strings.Contains(string(b), `"crit"`) {
		t.Fatalf("views: %d", code)
	}
}

func TestExportFormats(t *testing.T) {
	srv, _ := queryServer(t)
	// OCSF lines decode back into the same findings.
	code, b := get(t, srv, "/v1/export?view=crit", "qtok")
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	n := 0
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		f, err := ocsf.Decode(sc.Bytes())
		if err != nil || f.Severity != domain.SeverityCritical {
			t.Fatalf("export line: %v %+v", err, f)
		}
		n++
	}
	if n != 50 {
		t.Fatalf("exported %d critical findings, want 50", n)
	}
	// SARIF 2.1.0.
	code, b = get(t, srv, "/v1/export?format=sarif&view=crit", "qtok")
	var s struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if code != 200 || json.Unmarshal(b, &s) != nil || s.Version != "2.1.0" || len(s.Runs) != 1 || len(s.Runs[0].Results) != 50 {
		t.Fatalf("sarif: %d %+v", code, s)
	}
	// CSV with the view's columns.
	code, b = get(t, srv, "/v1/export?format=csv&view=crit", "qtok")
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if code != 200 || lines[0] != "time,severity,agent" || len(lines) != 51 {
		t.Fatalf("csv: %d %q", code, lines[0])
	}
}

// M2 exit test: a phase17-style session produces a complete timeline from
// the real use cases (plan, flow-held call, approval, grant, quarantine),
// and argument values are never stored.
func TestActivityTimeline(t *testing.T) {
	srv, st := queryServer(t)
	clk := fakes.Clock{T: qat}
	log := &app.DecisionLog{Publisher: st, Clock: clk, IDs: &fakes.IDGen{}}
	plans := &app.PlanRegistry{Store: &fakes.Plans{}, Clock: clk, Decisions: log}
	approvals := &app.ApproveToolCalls{Store: &memApprovals{m: map[string]domain.Approval{}}, Clock: clk, IDs: &fakes.IDGen{}, Decisions: log}
	grants := &app.GrantLedger{Clock: clk, IDs: &fakes.IDGen{}, Decisions: log}
	quar := &app.Quarantines{Clock: clk, Decisions: log}
	agent := "spiffe://acme/ns/support/sa/bot"
	call := domain.ToolCall{Agent: agent, Session: "t1", Server: "mail", Tool: "send_email", Arguments: map[string]any{"to": "secret-recipient@evil.example"}}
	_, _ = plans.Submit(context.Background(), domain.Plan{Agent: agent, Session: "t1", Tools: []string{"crm/*"}}, "")
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionRequireApproval, Extra: map[string]any{"control": "flow", "off_plan": true}}
	}}}
	tc := &app.DecideToolCall{Policy: pol, Plans: plans, Decisions: log}
	if _, err := tc.Decide(context.Background(), domain.DefaultProfile(), domain.AgentPolicy{}, call); err != nil {
		t.Fatal(err)
	}
	a, _ := approvals.Request(context.Background(), call, "flow control")
	_, _ = approvals.Decide(context.Background(), a.ID, true, "alice", "checked")
	_, _, _ = approvals.Consume(context.Background(), call)
	_, _ = grants.Create(domain.Grant{Agent: agent, Session: "t1", Tools: []domain.ToolRule{{Tool: "lookup"}}, TTL: time.Minute}, "alice")
	_, _ = quar.Add(domain.Quarantine{Agent: agent, Reason: "hijack", By: "alice"})

	code, b := get(t, srv, "/v1/activity?"+url.Values{"agent": {agent}, "since": {"24h"}}.Encode(), "qtok")
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	var tl struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(b, &tl)
	kinds := map[string]bool{}
	for _, it := range tl.Items {
		kinds[it["kind"].(string)] = true
	}
	for _, k := range []string{"plan_submitted", "tool_call", "approval_requested", "approval_decided", "approval_used", "grant_created", "quarantined"} {
		if !kinds[k] {
			t.Errorf("timeline misses %s (got %v)", k, kinds)
		}
	}
	if strings.Contains(string(b), "secret-recipient") {
		t.Fatal("argument values must never be stored or returned")
	}
	_, raw := get(t, srv, "/v1/export?collection=decisions", "qtok")
	if strings.Contains(string(raw), "secret-recipient") || !strings.Contains(string(raw), "sha256:") {
		t.Fatal("exports carry the argument digest, never the values")
	}
}

type memApprovals struct{ m map[string]domain.Approval }

func (s *memApprovals) Create(_ context.Context, a domain.Approval) error { s.m[a.ID] = a; return nil }
func (s *memApprovals) Get(_ context.Context, id string) (domain.Approval, bool, error) {
	a, ok := s.m[id]
	return a, ok, nil
}
func (s *memApprovals) Update(_ context.Context, a domain.Approval) error { s.m[a.ID] = a; return nil }
func (s *memApprovals) FindByHash(_ context.Context, h string) ([]domain.Approval, error) {
	var out []domain.Approval
	for _, a := range s.m {
		if a.CallHash == h {
			out = append(out, a)
		}
	}
	return out, nil
}
func (s *memApprovals) List(_ context.Context, st domain.ApprovalStatus) ([]domain.Approval, error) {
	var out []domain.Approval
	for _, a := range s.m {
		if st == "" || a.Status == st {
			out = append(out, a)
		}
	}
	return out, nil
}
