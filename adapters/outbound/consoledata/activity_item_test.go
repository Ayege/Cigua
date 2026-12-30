package consoledata

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
)

// A decision a person made through a key names the person in the console's
// feeds, with the key beside it.
func TestActivityItemNamesThePerson(t *testing.T) {
	for _, tc := range []struct {
		actor, person, want string
	}{
		{"console", "alice", "alice via console"},
		{"console", "", "console"},
		{"alice", "alice", "alice"},
		{"", "alice", "alice"},
	} {
		m := map[string]any{"type": "decision", "kind": "approval_decided", "actor": tc.actor, "decided_by": tc.person}
		if got := activityItem(m).Actor; got != tc.want {
			t.Errorf("actor %q, decided_by %q: %q, want %q", tc.actor, tc.person, got, tc.want)
		}
	}
}

// A store older than the column refuses it by name: the console asks again
// without it instead of losing the page.
func TestSearchWithoutTheColumnAnOlderStoreLacks(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cols := r.URL.Query().Get("columns")
		asked = append(asked, cols)
		if strings.Contains(cols, "decided_by") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid query: unknown column \"decided_by\" for decisions"}`))
			return
		}
		w.Header().Set("Content-Type", "text/csv")
		_, _ = w.Write([]byte("time,actor\n2026-12-02T10:00:00Z,console\n"))
	}))
	defer srv.Close()
	s := &Source{Store: &scanapi.Client{BaseURL: srv.URL, Token: "query"}}
	q := console.Search{Collection: "decisions", Columns: []string{"actor", "decided_by"}}
	tb, err := s.Search(context.Background(), q)
	if err != nil || len(tb.Rows) != 1 || !slices.Equal(asked, []string{"actor,decided_by", "actor"}) {
		t.Fatalf("search: %+v %v, asked %q", tb, err, asked)
	}
	if !slices.Equal(q.Columns, []string{"actor", "decided_by"}) {
		t.Fatalf("the caller's columns changed: %v", q.Columns)
	}
}
