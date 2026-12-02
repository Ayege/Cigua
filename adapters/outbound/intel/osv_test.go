package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thureon/thureon/adapters/outbound/store"
	"github.com/thureon/thureon/core/domain"
)

// fakeOSV serves querybatch (with one paginated result) and vulns records.
func fakeOSV(t *testing.T, fetches *atomic.Int32) *httptest.Server {
	t.Helper()
	records := map[string]string{
		"GHSA-aaaa": `{"id":"GHSA-aaaa","summary":"RCE in loader","aliases":["CVE-2026-1"],"modified":"2026-11-01T00:00:00.000001234Z",
			"database_specific":{"severity":"CRITICAL"},
			"affected":[{"package":{"ecosystem":"PyPI","name":"langchain-community"},
				"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123"}]},
				          {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.2.9"},{"introduced":"0.3.0"},{"last_affected":"0.3.2"}]}]}]}`,
		"PYSEC-bbbb": `{"id":"PYSEC-bbbb","details":"first line\nmore","modified":"2026-11-02T00:00:00Z",
			"affected":[{"package":{"ecosystem":"PyPI","name":"langchain-community"},"versions":["0.1.0"]}]}`,
		"MAL-2026-7": `{"id":"MAL-2026-7","summary":"Malicious code in mcp-server-evil (npm)","modified":"2026-11-03T00:00:00Z",
			"affected":[{"package":{"ecosystem":"npm","name":"mcp-server-evil"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		type vuln struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		}
		type result struct {
			Vulns []vuln `json:"vulns,omitempty"`
			Next  string `json:"next_page_token,omitempty"`
		}
		var res []result
		for _, q := range req.Queries {
			switch {
			case q.Package.Name == "langchain-community" && q.PageToken == "":
				res = append(res, result{Vulns: []vuln{{"GHSA-aaaa", "2026-11-01T00:00:00.000001Z"}}, Next: "p2"})
			case q.Package.Name == "langchain-community" && q.PageToken == "p2":
				res = append(res, result{Vulns: []vuln{{"PYSEC-bbbb", "2026-11-02T00:00:00Z"}}})
			case q.Package.Name == "mcp-server-evil":
				res = append(res, result{Vulns: []vuln{{"MAL-2026-7", "2026-11-03T00:00:00Z"}}})
			default:
				res = append(res, result{})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		rec, ok := records[r.PathValue("id")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(rec))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestOSVQuery(t *testing.T) {
	var fetches atomic.Int32
	srv := fakeOSV(t, &fetches)
	cache := &store.Advisories{Dir: t.TempDir()}
	o := &OSV{BaseURL: srv.URL, Cache: cache}
	pkgs := []domain.PackageRef{{Ecosystem: "PyPI", Name: "langchain-community"}, {Ecosystem: "npm", Name: "mcp-server-evil"}, {Ecosystem: "npm", Name: "clean"}}
	advs, err := o.Query(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]domain.Advisory{}
	for _, a := range advs {
		byID[a.ID] = a
	}
	if len(byID) != 3 {
		t.Fatalf("advisories = %v", byID)
	}
	g := byID["GHSA-aaaa"]
	if g.Severity != domain.SeverityCritical || len(g.Affected[0].Ranges) != 2 || g.Affected[0].Ranges[0].Fixed != "0.2.9" || g.Affected[0].Ranges[1].LastAffected != "0.3.2" {
		t.Fatalf("GHSA = %+v", g)
	}
	if p := byID["PYSEC-bbbb"]; p.Summary != "first line" || p.Severity != domain.SeverityMedium {
		t.Fatalf("PYSEC = %+v", p)
	}
	m := byID["MAL-2026-7"]
	if !m.Malicious || m.Severity != domain.SeverityCritical {
		t.Fatalf("MAL = %+v", m)
	}
	if hit, _ := m.Affects(domain.PackageRef{Ecosystem: "npm", Name: "mcp-server-evil", Version: "9.9.9"}); !hit {
		t.Fatal("open-ended malicious range must match every version")
	}
	if fetches.Load() != 3 {
		t.Fatalf("fetches = %d", fetches.Load())
	}

	// Second sync: unchanged records come from the cache.
	if err := cache.Put(context.Background(), advs...); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Query(context.Background(), pkgs); err != nil {
		t.Fatal(err)
	}
	if fetches.Load() != 3 {
		t.Fatalf("unchanged advisories re-downloaded: %d fetches", fetches.Load())
	}
	if cache.Updated().Before(time.Now().Add(-time.Minute)) {
		t.Fatal("cache timestamp not set")
	}
	got, _ := cache.List(context.Background())
	if len(got) != 3 || got[0].ID != "GHSA-aaaa" || got[0].Affected[0].Ranges[0].Fixed != "0.2.9" {
		t.Fatalf("round trip = %+v", got)
	}
}

func TestOSVErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	_, err := (&OSV{BaseURL: srv.URL}).Query(context.Background(), []domain.PackageRef{{Ecosystem: "npm", Name: "x"}})
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("err = %v", err)
	}
	if (&OSV{}).Name() != "osv" {
		t.Fatal("name")
	}
}
