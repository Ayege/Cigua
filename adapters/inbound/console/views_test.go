package console

import (
	"strings"
	"testing"

	"github.com/ayege/cigua/catalog"
)

// A saved view the console knows, shipped or from --views-file (B253), is
// expanded before the query reaches the store, as the store would expand it,
// so a user view works against a store that does not have the file.
func TestUserViewExpandedForTheStore(t *testing.T) {
	d := newFake()
	s, h := newServer(t, d, Auth{LocalToken: "tok"})
	views, err := catalog.MergeViews([]byte("views:\n  - {name: team-refunds, collection: findings, query: \"tool:refund\", columns: [agent, tool, action]}\n"), catalog.Default())
	if err != nil {
		t.Fatal(err)
	}
	s.Views = views
	b := do(h, "GET", "/findings?view=team-refunds&q=since%3A1h", nil, cookie).Body.String()
	last := d.searches[len(d.searches)-1]
	if last.View != "" || last.Query != "tool:refund since:1h" {
		t.Fatalf("store got view %q query %q", last.View, last.Query)
	}
	if strings.Join(last.Columns, ",") != "agent,tool,action,uid" {
		t.Fatalf("columns %v", last.Columns)
	}
	if !strings.Contains(b, "team-refunds") {
		t.Fatal("the user view must be listed with the shipped views")
	}
	do(h, "GET", "/findings/export?collection=findings&format=csv&view=team-refunds", nil, cookie)
	if last = d.searches[len(d.searches)-1]; last.View != "" || last.Query != "tool:refund" {
		t.Fatalf("export got view %q query %q", last.View, last.Query)
	}
	do(h, "GET", "/findings?view=no-such-view", nil, cookie)
	if last = d.searches[len(d.searches)-1]; last.View != "no-such-view" {
		t.Fatalf("an unknown view goes to the store as is, got %q", last.View)
	}
	do(h, "GET", "/findings?view=pending-approvals", nil, cookie)
	if last = d.searches[len(d.searches)-1]; last.View != "pending-approvals" {
		t.Fatal("a view of the other collection is not expanded here")
	}
}
