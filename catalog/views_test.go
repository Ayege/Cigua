package catalog

import (
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Every shipped view parses against its registry and names real columns.
func TestViewsAreValid(t *testing.T) {
	for _, v := range Views() {
		if err := CheckView(v, Default()); err != nil {
			t.Error(err)
		}
	}
	if _, ok := View("pending-approvals"); !ok {
		t.Fatal("lookup by name")
	}
	if _, err := ParseViews([]byte("views:\n  - {name: a, collection: other, query: x}\n")); err == nil {
		t.Fatal("a bad collection is refused")
	}
}

// The a2a-delegated view finds the delegated uses of the last week and no
// other decision.
func TestA2ADelegatedView(t *testing.T) {
	v, ok := View("a2a-delegated")
	if !ok || v.Collection != "decisions" {
		t.Fatalf("view %+v, %v", v, ok)
	}
	now := time.Now()
	q, err := app.DecisionFields().Parse(v.Query, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kind domain.DecisionKind
		age  time.Duration
		want bool
	}{
		{domain.KindA2ADelegated, time.Hour, true},
		{domain.KindA2ADelegated, 8 * 24 * time.Hour, false},
		{domain.KindToolCall, time.Hour, false},
	} {
		e := domain.DecisionEvent{Kind: tc.kind, Time: now.Add(-tc.age), A2ADelegatedBy: "supervisors"}
		if got := app.DecisionFields().Match(q, e); got != tc.want {
			t.Errorf("%s, %s old: %v, want %v", tc.kind, tc.age, got, tc.want)
		}
	}
}

// User views follow the shipped ones; a bad file fails with a reason.
func TestMergeViews(t *testing.T) {
	good := "views:\n  - {name: team-billing, collection: decisions, query: \"tool:refund since:7d\", columns: [agent, tool, action, control]}\n"
	vs, err := MergeViews([]byte(good), Default())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(Views()); len(vs) != n+1 || vs[n].Name != "team-billing" || vs[0].Name != Views()[0].Name {
		t.Fatalf("merged %d views, last %+v", len(vs), vs[len(vs)-1])
	}
	for name, tc := range map[string]struct{ file, want string }{
		"shipped name":   {"views:\n  - {name: high-severity-24h, collection: findings, query: \"since:1h\"}\n", "shipped view"},
		"bad query":      {"views:\n  - {name: x, collection: findings, query: \"nosuchfield:1\"}\n", "view x"},
		"unknown column": {"views:\n  - {name: x, collection: findings, query: \"since:1h\", columns: [nope]}\n", `unknown column "nope"`},
		"unknown key":    {"views:\n  - {name: x, collection: findings, query: \"since:1h\", colums: [a]}\n", "views:"},
		"duplicate":      {"views:\n  - {name: x, collection: findings, query: \"\"}\n  - {name: x, collection: findings, query: \"\"}\n", "duplicate"},
	} {
		if _, err := MergeViews([]byte(tc.file), Default()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
}
