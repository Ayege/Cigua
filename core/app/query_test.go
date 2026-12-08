package app

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

var qnow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func sampleFinding() domain.Finding {
	return domain.Finding{ID: "f1", DetectionID: "CG-PI-001", Category: domain.CategoryPromptInjection, Severity: domain.SeverityHigh,
		Action: domain.ActionBlock, Source: "ml-detectors", Title: "Prompt injection", Message: "instruction override in tool result",
		Time: qnow.Add(-time.Hour), Score: 0.93,
		Attributes: map[string]string{AttrAgent: "spiffe://acme/ns/support/sa/bot", "route": "chat", "tool": "send_email", "control": "detector", "coverage_status": "below-target"}}
}

func TestParseAndMatch(t *testing.T) {
	fs := FindingFields(nil)
	f := sampleFinding()
	cases := []struct {
		q    string
		want bool
	}{
		{"", true},
		{"severity>=high", true},
		{"severity>high", false},
		{"severity:>=medium", true},
		{"severity<=medium", false},
		{"action:block", true},
		{"action>=redact", true},
		{"-action:allow", true},
		{"action!=block", false},
		{"agent:spiffe://acme/*", true},
		{"agent:spiffe://other/*", false},
		{"tool:lookup,send_email", true},
		{"detection:cg-pi-001", true},
		{"source~ml", true},
		{"score>=0.9", true},
		{"score<0.5", false},
		{"since:2h", true},
		{"since:30m", false},
		{"until:2026-12-02", false},
		{`"instruction override"`, true},
		{`override missing-word`, false},
		{`message~"in tool"`, false}, // message is not a field: an error case below
		{"control:flow", false},
		{"coverage:below-target severity>=high", true},
	}
	for _, c := range cases {
		q, err := fs.Parse(c.q, qnow)
		if strings.HasPrefix(c.q, "message") {
			if !errors.Is(err, ErrQuery) {
				t.Fatalf("%q: unknown field must be an error, got %v", c.q, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", c.q, err)
		}
		if got := fs.Match(q, f); got != c.want {
			t.Errorf("%q matched %v, want %v (%+v)", c.q, got, c.want, q)
		}
	}
}

// The catalog's OWASP LLM editions are separate fields: `owasp` keeps the
// 2025 ids, so saved queries, alerts and facets do not change, and
// `owasp_2026` holds the 2026 ids.
func TestFindingFieldsOWASPEditions(t *testing.T) {
	cat, err := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-AG-002", Title: "tool call", Category: domain.CategoryAgent,
		DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004, OWASPLLM: []string{"LLM06:2025"}, OWASPLLM2026: []string{"LLM03:2026"},
		ATLAS: []string{"AML.T0053"}}})
	if err != nil {
		t.Fatal(err)
	}
	fs := FindingFields(cat)
	f := sampleFinding()
	f.DetectionID = "CG-AG-002"
	for q, want := range map[string]bool{
		"owasp:LLM06:2025":      true,
		"owasp:LLM03:2026":      false,
		"owasp_2026:LLM03:2026": true,
		"owasp_2026:LLM06:2025": false,
		"atlas:AML.T0053":       true,
	} {
		p, err := fs.Parse(q, qnow)
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		if got := fs.Match(p, f); got != want {
			t.Errorf("%q matched %v, want %v", q, got, want)
		}
	}
}

func TestParseErrorsAndOptions(t *testing.T) {
	fs := DecisionFields()
	for _, bad := range []string{"bogus:x", "kind:", `"unterminated`, "severity:high", "action>=nonsense", "limit:0", "limit:99999", "sort:size", "since:yesterday",
		"-\"free text\"", strings.Repeat("a ", MaxQueryTerms+1), strings.Repeat("x", MaxQueryLength+1)} {
		if _, err := fs.Parse(bad, qnow); !errors.Is(err, ErrQuery) {
			t.Errorf("%q: want ErrQuery, got %v", bad, err)
		}
	}
	q, err := fs.Parse(`kind:tool_call limit:50 sort:time since:7d untrusted:true`, qnow)
	if err != nil || q.Limit != 50 || !q.Asc || !q.Since.Equal(qnow.Add(-7*24*time.Hour)) || len(q.Filters) != 2 {
		t.Fatalf("options: %+v %v", q, err)
	}
	if fs.Validate(domain.Query{Filters: []domain.Filter{{Field: "nope"}}}) == nil {
		t.Fatal("Validate must reject unknown fields")
	}
	if len(fs.Indexed()) == 0 || len(fs.Fields()) <= len(fs.Indexed()) {
		t.Fatal("registry must have indexed and non-indexed fields")
	}
}

func TestDecisionFieldsMultiValue(t *testing.T) {
	fs := DecisionFields()
	d := domain.DecisionEvent{ID: "d1", Time: qnow, Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: "flow",
		Detections: []domain.DetectionID{"CG-AG-001", "CG-PI-003"}, TaintedArgs: []string{"to"}, Untrusted: true}
	for q, want := range map[string]bool{"detection:CG-PI-003": true, "-detection:CG-PI-003": false, "detection!=CG-XX-000": true,
		"tainted_arg:to untrusted:true control:flow": true, "off_plan:true": false} {
		pq, err := fs.Parse(q, qnow)
		if err != nil || fs.Match(pq, d) != want {
			t.Errorf("%q: want %v (err %v)", q, want, err)
		}
	}
}

func TestSortFacets(t *testing.T) {
	got := SortFacets(map[string]int{"a": 1, "b": 3, "c": 3}, 2)
	if len(got) != 2 || got[0].Value != "b" || got[1].Value != "c" {
		t.Fatalf("%+v", got)
	}
}

func FuzzQuery(f *testing.F) {
	for _, s := range []string{"severity>=high agent:spiffe://a/* -action:allow since:24h \"x y\"", `tool:"a b",c`, "score>0.5 limit:10 sort:time", "-x:y", `"`} {
		f.Add(s)
	}
	fs := FindingFields(nil)
	rec := sampleFinding()
	f.Fuzz(func(t *testing.T, s string) {
		q, err := fs.Parse(s, qnow)
		if err != nil {
			if !errors.Is(err, ErrQuery) {
				t.Fatalf("parse errors must wrap ErrQuery: %v", err)
			}
			return
		}
		if len(q.Filters) > MaxQueryTerms {
			t.Fatal("term bound not enforced")
		}
		_ = fs.Match(q, rec) // must not panic
	})
}

func TestSplitQueryRoundTrips(t *testing.T) {
	q := `severity>=high -action:allow,flag tool:"send mail" since:7d "free text" plain`
	ts, err := SplitQuery(q)
	if err != nil || len(ts) != 6 {
		t.Fatalf("split: %v %+v", err, ts)
	}
	if ts[1].Field != "action" || !ts[1].Neg || ts[1].Value != "allow,flag" || ts[2].Value != "send mail" || ts[4].Field != "" || ts[4].Value != "free text" {
		t.Fatalf("terms: %+v", ts)
	}
	if got := JoinQuery(ts); got != `severity>=high -action:allow,flag tool:"send mail" since:7d "free text" plain` {
		t.Fatalf("join: %q", got)
	}
	// Dropping a term leaves a query Parse accepts.
	if _, err := FindingFields(nil).Parse(JoinQuery(append(ts[:2:2], ts[3:]...)), time.Now()); err != nil {
		t.Fatalf("parse after removal: %v", err)
	}
	if _, err := SplitQuery(`"open`); err == nil {
		t.Fatal("an unterminated quote is an error")
	}
	if OpText(domain.OpGe) != ">=" {
		t.Fatal("op text")
	}
}
