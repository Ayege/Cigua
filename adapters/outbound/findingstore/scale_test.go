package findingstore

import (
	"context"
	"math/rand"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// TestScaleOneMillion is the M1.2 exit test: 1M findings, p95 query under
// 300 ms on indexed fields. It takes about a minute, so it runs only with
// CIGUA_SCALE_TEST=1.
func TestScaleOneMillion(t *testing.T) {
	if os.Getenv("CIGUA_SCALE_TEST") == "" {
		t.Skip("set CIGUA_SCALE_TEST=1")
	}
	const n = 1_000_000
	dir := t.TempDir()
	c := openFindings(t, dir, testCatalog())
	r := rand.New(rand.NewSource(11))
	start := time.Now()
	batch := make([]domain.Finding, 0, 1000)
	for i := 0; i < n; i++ {
		f := genFinding(r, i)
		f.Time = base.Add(time.Duration(i) * 80 * time.Millisecond) // ~22 hours
		batch = append(batch, f)
		if len(batch) == cap(batch) {
			if err := c.Put(context.Background(), batch...); err != nil {
				t.Fatal(err)
			}
			batch = batch[:0]
		}
	}
	t.Logf("ingest: %d findings in %s (%.0f/s)", n, time.Since(start).Round(time.Millisecond), n/time.Since(start).Seconds())
	_ = c.Close()
	start = time.Now()
	c = openFindings(t, dir, testCatalog())
	t.Logf("reopen and index: %s", time.Since(start).Round(time.Millisecond))

	fs := app.FindingFields(testCatalog())
	qs := []string{"severity>=high", "agent:spiffe://acme/ns/a/sa/bot tool:send_email", "detection:CG-PI-001 action:block",
		"-agent:spiffe://acme/* severity:critical", "owasp:LLM01:2025 since:2026-12-02T10:00:00Z", "tool:refund action>=require_approval source:cigua-flow"}
	var lat []time.Duration
	for round := 0; round < 10; round++ {
		for _, s := range qs {
			q, err := fs.Parse(s, base.Add(24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			q.Limit = 100
			t0 := time.Now()
			if _, err := c.Query(context.Background(), q); err != nil {
				t.Fatal(err)
			}
			lat = append(lat, time.Since(t0))
		}
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p50, p95 := lat[len(lat)/2], lat[len(lat)*95/100]
	t0 := time.Now()
	if _, err := c.Facets(context.Background(), domain.Query{}, []string{"severity", "agent", "tool", "detection"}, 10); err != nil {
		t.Fatal(err)
	}
	t.Logf("query p50 %s p95 %s; facets over all 1M: %s", p50, p95, time.Since(t0).Round(time.Millisecond))
	if p95 > 300*time.Millisecond {
		t.Fatalf("p95 %s exceeds 300 ms", p95)
	}
}
