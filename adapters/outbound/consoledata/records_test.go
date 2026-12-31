package consoledata

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/core/domain"
)

// The store and the guard answer with the made-up records of
// examples/incident-graph, as their exports and GET /v1/approvals would.
func TestRecordsReadsTheStoreAndTheGuard(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "incident-graph", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var queries []string
	failApprovals, failFindings := false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/v1/approvals" && failApprovals:
			w.WriteHeader(http.StatusForbidden)
		case r.URL.Path == "/v1/approvals":
			_, _ = w.Write(read("approvals.json"))
		case r.URL.Path == "/v1/export" && q.Get("collection") == "findings":
			queries = append(queries, q.Get("format")+" "+q.Get("q"))
			if failFindings {
				_, _ = w.Write([]byte("{not json\n"))
				return
			}
			_, _ = w.Write(read("findings.ocsf.jsonl"))
		case r.URL.Path == "/v1/export":
			queries = append(queries, q.Get("format")+" "+q.Get("q"))
			var out []string
			for _, line := range strings.Split(string(read("decisions.jsonl")), "\n") {
				if strings.Contains(q.Get("q"), "kind:tool_call") == strings.Contains(line, `"kind":"tool_call"`) && strings.Contains(line, `"kind":"`) &&
					(strings.Contains(line, `"kind":"tool_call"`) || strings.Contains(line, `"kind":"inspection"`)) {
					out = append(out, line)
				}
			}
			_, _ = w.Write([]byte(strings.Join(out, "\n") + "\n"))
		}
	}))
	defer srv.Close()
	client := &scanapi.Client{BaseURL: srv.URL, Token: "k"}
	s := &Source{Store: client, ScanAPI: client, CacheTTL: -1}
	rec, err := s.Records(context.Background(), "7d")
	if err != nil || len(rec.Warnings) != 0 {
		t.Fatalf("records: %v, warnings %v", err, rec.Warnings)
	}
	if len(rec.Findings) != 4 || len(rec.Decisions) != 5 || len(rec.Approvals) != 1 {
		t.Fatalf("%d findings, %d decisions, %d approvals", len(rec.Findings), len(rec.Decisions), len(rec.Approvals))
	}
	if got := strings.Join(queries, " | "); got != "ocsf since:7d | json kind:tool_call since:7d | json kind:inspection since:7d" {
		t.Errorf("queries = %s", got)
	}
	// What the graph joins on survives the round trip.
	if f := rec.Findings[0]; f.Attributes["spiffe_id"] == "" || f.Attributes["session"] != "s-4f2" || f.Attributes["request_id"] != "r-101" {
		t.Errorf("finding attributes = %v", f.Attributes)
	}
	if a := rec.Approvals[0]; a.Session != "s-4f2" || a.Held == nil || a.Held.Arguments[0].Sources[0].RequestID != "r-101" {
		t.Errorf("approval = %+v", a)
	}
	var held domain.DecisionEvent
	for _, d := range rec.Decisions {
		if d.ApprovalID == "ap-7c1" {
			held = d
		}
	}
	if held.Control != domain.ControlFlow || !held.Untrusted || !held.SessionSource.Verified() {
		t.Errorf("held decision = %+v", held)
	}

	// A source that fails is named, and the rest is still read.
	failApprovals, failFindings = true, true
	rec, err = s.Records(context.Background(), "24h")
	if err != nil || len(rec.Warnings) != 2 || len(rec.Decisions) != 5 || len(rec.Findings) != 0 {
		t.Fatalf("with failures: %v, %d decisions, warnings %v", err, len(rec.Decisions), rec.Warnings)
	}
	if !strings.Contains(rec.Warnings[0], "findings (since:24h): line 1") || !strings.Contains(rec.Warnings[1], "approvals:") {
		t.Errorf("warnings = %v", rec.Warnings)
	}
	// Without the guard there are no approvals, and that is no failure.
	failFindings = false
	rec, _ = (&Source{Store: client, CacheTTL: -1}).Records(context.Background(), "24h")
	if len(rec.Warnings) != 0 || rec.Approvals != nil {
		t.Errorf("without a guard: %+v", rec.Warnings)
	}
	if _, err := (&Source{}).Records(context.Background(), "24h"); !errors.Is(err, console.ErrNotConfigured) {
		t.Errorf("without a store: %v", err)
	}
}

func TestLocalInventoryKeepsTheAssetID(t *testing.T) {
	d := toInventory(nil, []domain.Finding{{DetectionID: "CG-POS-010", Attributes: map[string]string{"asset_id": "agent-abc"}}})
	if d.findings[0].AssetID != "agent-abc" {
		t.Errorf("AssetID = %q", d.findings[0].AssetID)
	}
}
