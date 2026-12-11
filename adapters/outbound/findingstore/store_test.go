package findingstore

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/atomicfile"
)

var base = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

var (
	agents  = []string{"spiffe://acme/ns/a/sa/bot", "spiffe://acme/ns/b/sa/bot", "spiffe://other/x", ""}
	tools   = []string{"send_email", "lookup", "refund", ""}
	detects = []domain.DetectionID{"CG-PI-001", "CG-PI-003", "CG-DLP-001", "CG-AG-002", "CG-EXF-001"}
)

func genFinding(r *rand.Rand, i int) domain.Finding {
	return domain.Finding{
		ID: fmt.Sprintf("f-%06d", i), DetectionID: detects[r.Intn(len(detects))], Category: domain.CategoryPromptInjection,
		Severity: domain.Severity(1 + r.Intn(5)), Action: domain.Action(r.Intn(5)), Source: []string{"ml", "coraza", "cigua-flow"}[r.Intn(3)],
		Title: "t", Message: []string{"override in tool result", "email address", "denied call"}[r.Intn(3)], Score: r.Float64(),
		Time:     base.Add(time.Duration(i) * 7 * time.Second), // unique, increasing; spans several hours
		Resource: domain.Resource{Kind: "content", Name: []string{"PROMPT", "TOOL_RESULT"}[r.Intn(2)]},
		Attributes: map[string]string{app.AttrAgent: agents[r.Intn(len(agents))], "tool": tools[r.Intn(len(tools))],
			"route": []string{"chat", "mcp"}[r.Intn(2)], "model": []string{"gpt", "claude"}[r.Intn(2)]},
	}
}

var queries = []string{
	"", "severity>=high", "-severity:critical", "agent:spiffe://acme/*", "agent:spiffe://acme/* -tool:refund",
	"tool:send_email,refund action>=require_approval", "detection:CG-PI-001 severity<medium", "source~co",
	"model:gpt", "model:claude severity:low,critical", `"tool result"`, "score>=0.5 route:mcp", "resource:tool_result",
	"-agent:spiffe://acme/* -detection:CG-AG-002", "since:2026-12-02T01:00:00Z until:2026-12-02T02:00:00Z", "sort:time action:block",
	"owasp:LLM01:2025", "tool!=lookup model~gp",
}

func openFindings(t testing.TB, dir string, cat *domain.Catalog) *Collection[domain.Finding] {
	t.Helper()
	c, err := Open(dir, app.FindingFields(cat), Options{Now: func() time.Time { return base.Add(24 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testCatalog() *domain.Catalog {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004, OWASPLLM: []string{"LLM01:2025"}},
		{ID: "CG-PI-003", Title: "ipi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004, OWASPLLM: []string{"LLM01:2025"}},
	})
	return cat
}

func all(t *testing.T, c *Collection[domain.Finding], q domain.Query, page int) []domain.Finding {
	t.Helper()
	q.Limit = page
	var out []domain.Finding
	for i := 0; i < 1000; i++ {
		p, err := c.Query(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p.Items...)
		if p.Next == "" {
			return out
		}
		q.Cursor = p.Next
	}
	t.Fatal("pagination did not end")
	return nil
}

// Property: the indexed store returns exactly what brute-force filtering
// returns, in the same order, across pages.
func TestQueryEqualsBruteForce(t *testing.T) {
	cat := testCatalog()
	c := openFindings(t, t.TempDir(), cat)
	r := rand.New(rand.NewSource(7))
	var recs []domain.Finding
	for i := 0; i < 3000; i++ {
		recs = append(recs, genFinding(r, i))
	}
	if err := c.Put(context.Background(), recs...); err != nil {
		t.Fatal(err)
	}
	fs := app.FindingFields(cat)
	now := base.Add(24 * time.Hour)
	for _, qs := range queries {
		q, err := fs.Parse(qs, now)
		if err != nil {
			t.Fatalf("%q: %v", qs, err)
		}
		var want []domain.Finding
		for _, rec := range recs {
			if fs.Match(q, rec) {
				want = append(want, rec)
			}
		}
		sort.SliceStable(want, func(i, j int) bool { return want[i].Time.After(want[j].Time) == !q.Asc })
		got := all(t, c, q, 37)
		if len(got) != len(want) {
			t.Fatalf("%q: %d results, brute force %d", qs, len(got), len(want))
		}
		for i := range got {
			if got[i].ID != want[i].ID {
				t.Fatalf("%q: result %d is %s, want %s", qs, i, got[i].ID, want[i].ID)
			}
		}
		// Facets on indexed fields equal brute-force counts.
		facets, err := c.Facets(context.Background(), q, []string{"severity", "tool", "model"}, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"severity", "tool", "model"} {
			f, _ := fs.Lookup(field)
			exp := map[string]int{}
			for _, rec := range want {
				for _, v := range f.Get(rec) {
					exp[strings.ToLower(v)]++
				}
			}
			for _, fc := range facets[field] {
				if exp[fc.Value] != fc.Count {
					t.Fatalf("%q facet %s=%s: %d, want %d", qs, field, fc.Value, fc.Count, exp[fc.Value])
				}
				delete(exp, fc.Value)
			}
			if len(exp) != 0 {
				t.Fatalf("%q facet %s missing values %v", qs, field, exp)
			}
		}
	}
}

func TestReopenGetDeleteRetention(t *testing.T) {
	dir := t.TempDir()
	c := openFindings(t, dir, nil)
	r := rand.New(rand.NewSource(1))
	var recs []domain.Finding
	for i := 0; i < 500; i++ {
		recs = append(recs, genFinding(r, i))
	}
	_ = c.Put(context.Background(), recs...)
	_ = c.Close()
	c = openFindings(t, dir, nil)
	if got, ok, err := c.Get(context.Background(), "f-000123"); err != nil || !ok || got.ID != "f-000123" {
		t.Fatalf("Get after reopen: %v %v %v", got.ID, ok, err)
	}
	if _, ok, _ := c.Get(context.Background(), "nope"); ok {
		t.Fatal("Get of a missing id")
	}
	fs := app.FindingFields(nil)
	q, _ := fs.Parse("model:gpt", base)
	before := len(all(t, c, q, 100))
	n, err := c.Delete(context.Background(), q)
	if err != nil || n != before || before == 0 {
		t.Fatalf("delete %d of %d: %v", n, before, err)
	}
	if len(all(t, c, q, 100)) != 0 || len(all(t, c, domain.Query{}, 100)) != 500-n {
		t.Fatal("deleted records still visible, or others lost")
	}
	_ = c.Close()
	c = openFindings(t, dir, nil)
	if len(all(t, c, domain.Query{}, 100)) != 500-n {
		t.Fatal("delete did not persist")
	}
	// Retention: a clock 40 days later drops every segment.
	late, err := Open(dir, fs, Options{Now: func() time.Time { return base.Add(40 * 24 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	if len(all(t, late, domain.Query{}, 100)) != 0 {
		t.Fatal("retention must drop old segments")
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl")); len(files) != 0 {
		t.Fatalf("retention must remove files: %v", files)
	}
}

// Crash safety: a torn last write is truncated, a corrupt middle line is
// skipped, and the store keeps working.
func TestCrashSafety(t *testing.T) {
	dir := t.TempDir()
	c := openFindings(t, dir, nil)
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 10; i++ {
		_ = c.Put(context.Background(), genFinding(r, i))
	}
	_ = c.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("want one segment, got %v", files)
	}
	b, _ := os.ReadFile(files[0])
	lines := strings.SplitAfter(string(b), "\n")
	corrupt := strings.Join(lines[:3], "") + "{not json\n" + strings.Join(lines[3:], "") + `{"ID":"torn","Time":"2026-12-0`
	if err := os.WriteFile(files[0], []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	c = openFindings(t, dir, nil)
	if c.Skipped != 1 {
		t.Fatalf("skipped %d corrupt lines, want 1", c.Skipped)
	}
	if got := len(all(t, c, domain.Query{}, 100)); got != 10 {
		t.Fatalf("records after recovery: %d, want 10", got)
	}
	if err := c.Put(context.Background(), genFinding(r, 10)); err != nil {
		t.Fatal(err)
	}
	if got := len(all(t, c, domain.Query{}, 100)); got != 11 {
		t.Fatalf("append after recovery: %d", got)
	}
	after, _ := os.ReadFile(files[0])
	if strings.Contains(string(after), `"torn"`) {
		t.Fatal("the torn line must be truncated before appending")
	}
}

// B398: a reader (cigua findings --store) opens a store a running guard
// writes without changing it: a last line still being written is skipped,
// not truncated; segments past the retention stay; writes are refused; a
// missing directory is an error, not a new empty store.
func TestReadOnlyOpenLeavesTheStoreAlone(t *testing.T) {
	dir := t.TempDir()
	c := openFindings(t, dir, nil)
	r := rand.New(rand.NewSource(3))
	for i := 0; i < 10; i++ {
		_ = c.Put(context.Background(), genFinding(r, i))
	}
	_ = c.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("want one segment, got %v", files)
	}
	f, _ := os.OpenFile(files[0], os.O_WRONLY|os.O_APPEND, 0o600)
	_, _ = f.WriteString(`{"ID":"in-flight","Time":"2026-12-0`)
	_ = f.Close()
	before, _ := os.ReadFile(files[0])
	// A clock 40 days later: the writer would expire the segment.
	ro, err := Open(dir, app.FindingFields(nil), Options{ReadOnly: true, Now: func() time.Time { return base.Add(40 * 24 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(all(t, ro, domain.Query{}, 100)); got != 10 {
		t.Fatalf("records read: %d, want 10", got)
	}
	if err := ro.Put(context.Background(), genFinding(r, 10)); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Put on a read-only store: %v, want ErrReadOnly", err)
	}
	if _, err := ro.Delete(context.Background(), domain.Query{}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Delete on a read-only store: %v, want ErrReadOnly", err)
	}
	_ = ro.Close()
	if after, _ := os.ReadFile(files[0]); string(after) != string(before) {
		t.Fatalf("a read-only open changed the segment:\nbefore %q\nafter  %q", before, after)
	}
	missing := filepath.Join(dir, "missing")
	if _, err := Open(missing, app.FindingFields(nil), Options{ReadOnly: true}); err == nil {
		t.Fatal("a read-only open of a missing directory must fail")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("a read-only open created %s", missing)
	}
}

// Cursor stability: records written between pages neither repeat nor shift
// the remaining pages of a newest-first query.
func TestCursorStableUnderWrites(t *testing.T) {
	c := openFindings(t, t.TempDir(), nil)
	r := rand.New(rand.NewSource(3))
	for i := 0; i < 100; i++ {
		_ = c.Put(context.Background(), genFinding(r, i))
	}
	p1, _ := c.Query(context.Background(), domain.Query{Limit: 30})
	for i := 100; i < 150; i++ { // newer records arrive
		_ = c.Put(context.Background(), genFinding(r, i))
	}
	seen := map[string]bool{}
	for _, f := range p1.Items {
		seen[f.ID] = true
	}
	q := domain.Query{Limit: 30, Cursor: p1.Next}
	n := len(p1.Items)
	for q.Cursor != "" {
		p, err := c.Query(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range p.Items {
			if seen[f.ID] {
				t.Fatalf("%s returned twice", f.ID)
			}
			seen[f.ID] = true
		}
		n += len(p.Items)
		q.Cursor = p.Next
	}
	if n != 100 {
		t.Fatalf("pages returned %d of the original 100", n)
	}
	if _, err := c.Query(context.Background(), domain.Query{Cursor: "%%%"}); err == nil {
		t.Fatal("a bad cursor must be an error")
	}
	if _, err := c.Query(context.Background(), domain.Query{Filters: []domain.Filter{{Field: "nope", Values: []string{"x"}}}}); err == nil {
		t.Fatal("unknown fields must be an error")
	}
}

func TestStorePublishersAndTee(t *testing.T) {
	st, err := OpenStore(t.TempDir(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	f := domain.Finding{ID: "x", Time: base, DetectionID: "CG-PI-001"}
	d := domain.DecisionEvent{ID: "d", Time: base, Kind: domain.KindToolCall}
	if err := (TeeFindings{st, nil}).Publish(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if err := (TeeDecisions{st}).PublishDecisions(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Findings.Get(context.Background(), "x"); !ok {
		t.Fatal("finding not stored")
	}
	if _, ok, _ := st.Decisions.Get(context.Background(), "d"); !ok {
		t.Fatal("decision not stored")
	}
	if err := st.Findings.Put(context.Background(), domain.Finding{ID: "no-time"}); err == nil {
		t.Fatal("records without a time are refused")
	}
}

// A segment whose rewritten copy cannot be renamed over it is loaded back
// from the old file (B479): a delete that fails there keeps what it had
// already deleted, loses no other record, leaves no temporary file, and the
// store keeps working. The rename fails through the replace hook (B526),
// since a real rename cannot be made to fail in a unit test.
func TestFailedReplaceReloadsTheSegment(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	c := openFindings(t, dir, nil)
	r := rand.New(rand.NewSource(3))
	var recs []domain.Finding
	for i := 0; i < 1200; i++ { // three hourly segments
		recs = append(recs, genFinding(r, i))
	}
	if err := c.Put(ctx, recs...); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("rename refused")
	calls := 0
	c.replace = func(p *atomicfile.Pending) error {
		if calls++; calls == 1 {
			return p.Replace()
		}
		_ = p.Close() // as Replace leaves it when only the rename fails
		return refused
	}
	q, _ := app.FindingFields(nil).Parse("model:gpt", base)
	matches := len(all(t, c, q, 100))
	n, err := c.Delete(ctx, q)
	if !errors.Is(err, refused) || n == 0 || n >= matches {
		t.Fatalf("delete: %d of %d, %v; want the first segment's matches and the rename error", n, matches, err)
	}
	if got := len(all(t, c, q, 100)); got != matches-n {
		t.Errorf("%d matches left, want %d: the failed segment was not loaded back", got, matches-n)
	}
	if got := len(all(t, c, domain.Query{}, 100)); got != len(recs)-n {
		t.Errorf("%d records, want %d", got, len(recs)-n)
	}
	for _, f := range recs[len(recs)-3:] {
		if got, ok, err := c.Get(ctx, f.ID); err != nil || !ok || got.ID != f.ID {
			t.Errorf("Get %s after the failed replace: %v %v", f.ID, ok, err)
		}
	}
	if tmp, _ := filepath.Glob(filepath.Join(dir, ".*")); len(tmp) != 0 {
		t.Errorf("temporary files left: %v", tmp)
	}
	if err := c.Put(ctx, genFinding(r, len(recs))); err != nil {
		t.Fatal(err)
	}
	c.replace = (*atomicfile.Pending).Replace
	if m, err := c.Delete(ctx, q); err != nil || m != matches-n {
		t.Fatalf("delete after the failure: %d, %v; want %d", m, err, matches-n)
	}
	_ = c.Close()
	if got := len(all(t, openFindings(t, dir, nil), domain.Query{}, 100)); got != len(recs)+1-matches {
		t.Errorf("after reopen: %d records, want %d", got, len(recs)+1-matches)
	}
}
