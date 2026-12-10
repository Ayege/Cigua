package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// M1.5 exit test: the CLI on a local store and the Scan API on the same
// store return identical output for the same query and format.
func TestFindingsCLIEqualsAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := findingstore.OpenStore(dir, catalog.Default(), 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	var fs []domain.Finding
	var ds []domain.DecisionEvent
	for i := 0; i < 60; i++ {
		fs = append(fs, domain.Finding{ID: fmt.Sprintf("f%02d", i), DetectionID: []domain.DetectionID{"CG-PI-001", "CG-DLP-001", "CG-AG-002"}[i%3],
			Severity: domain.Severity(1 + i%5), Action: domain.Action(i % 5), Source: "ml", Message: "m", Time: now.Add(-time.Duration(i) * time.Minute),
			Attributes: map[string]string{app.AttrAgent: "spiffe://acme/a", "tool": []string{"send_email", "lookup"}[i%2]}})
		ds = append(ds, domain.DecisionEvent{ID: fmt.Sprintf("d%02d", i), Time: now.Add(-time.Duration(i) * time.Minute), Kind: domain.KindToolCall,
			Action: domain.Action(i % 5), Control: []string{"flow", "policy"}[i%2], Agent: "spiffe://acme/a", Tool: "send_email", ArgsDigest: "sha256:ab"})
	}
	_ = st.Findings.Put(context.Background(), fs...)
	_ = st.Decisions.Put(context.Background(), ds...)
	api := &httpapi.API{Query: &httpapi.QueryAPI{Findings: st.Findings, Decisions: st.Decisions, Catalog: catalog.Default(), Views: catalog.Views(),
		Product: ocsf.Product{Name: "Cigua", Vendor: "Cigua", Version: "test"}}} // runCLI uses version "test"
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	_ = st.Close()

	for _, c := range []struct {
		collection, query, format, view string
	}{
		{"findings", "severity>=high tool:send_email", "json", ""},
		{"findings", "", "csv", "high-severity-24h"},
		{"findings", "detection:CG-PI-001", "sarif", ""},
		{"findings", "action>=require_approval", "table", ""},
		{"decisions", "control:flow", "json", ""},
		{"decisions", "", "csv", "blocked-tool-calls"},
		{"decisions", "control:flow action:block", "explain", ""},
	} {
		args := []string{c.collection, "--store", dir, "--format", c.format, "--limit", "100"}
		if c.view != "" {
			args = append(args, "--view", c.view)
		}
		if c.query != "" {
			args = append(args, c.query)
		}
		code, local := runCLI(t, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, local)
		}
		v := url.Values{"collection": {c.collection}, "q": {c.query}, "view": {c.view}, "format": {c.format}, "limit": {"100"}}
		resp, err := http.Get(srv.URL + "/v1/export?" + v.Encode())
		if err != nil {
			t.Fatal(err)
		}
		remote, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if local != string(remote) {
			t.Fatalf("%s %q %s: CLI and API differ:\nCLI:\n%s\nAPI:\n%s", c.collection, c.query, c.format, local, remote)
		}
		if strings.TrimSpace(local) == "" {
			t.Fatalf("%v: empty output", args)
		}
	}
	if code, out := runCLI(t, "findings", "--fields"); code != 0 || !strings.Contains(out, "severity") {
		t.Fatalf("--fields: %d %s", code, out)
	}
	if code, _ := runCLI(t, "findings", "--store", dir, "bogus:x"); code == 0 {
		t.Fatal("an unknown field must fail")
	}
	// B397: local facets render through the /v1/facets presenter, with the
	// same default of 10 values per field (uid has 60).
	for _, c := range []struct{ collection, fields, query string }{
		{"findings", "severity,detection,uid", "tool:send_email"},
		{"decisions", "control", "since:24h"},
	} {
		code, local := runCLI(t, c.collection, "--store", dir, "--facets", c.fields, c.query)
		if code != 0 || !strings.Contains(local, `"facets"`) {
			t.Fatalf("%s facets: %d %s", c.collection, code, local)
		}
		if code, remote := runCLI(t, c.collection, "--api", srv.URL, "--facets", c.fields, c.query); code != 0 || local != remote {
			t.Fatalf("%s facets: CLI and API differ (exit %d):\nCLI:\n%s\nAPI:\n%s", c.collection, code, local, remote)
		}
	}
}

// B398: cigua findings --store reads a store a running guard writes without
// changing it: a record still being written is not cut.
func TestFindingsStoreIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	st, err := findingstore.OpenStore(dir, catalog.Default(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Findings.Put(context.Background(), domain.Finding{ID: "f1", DetectionID: "CG-PI-001", Severity: domain.SeverityHigh, Time: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	segs, _ := filepath.Glob(filepath.Join(dir, "findings", "*.jsonl"))
	if len(segs) != 1 {
		t.Fatalf("want one segment, got %v", segs)
	}
	f, _ := os.OpenFile(segs[0], os.O_WRONLY|os.O_APPEND, 0o600)
	_, _ = f.WriteString(`{"ID":"in-flight","Time":"2026-12-0`)
	_ = f.Close()
	before, _ := os.ReadFile(segs[0])
	if code, out := runCLI(t, "findings", "--store", dir, "--format", "csv", "--columns", "uid"); code != 0 || !strings.Contains(out, "f1") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if after, _ := os.ReadFile(segs[0]); string(after) != string(before) {
		t.Fatalf("cigua findings changed the segment:\nbefore %q\nafter  %q", before, after)
	}
	if code, _ := runCLI(t, "findings", "--store", filepath.Join(dir, "typo")); code == 0 {
		t.Fatal("a store directory that does not exist must be an error")
	}
}
