package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
)

// statusGuard serves the real Scan API's GET /v1/status with st, for an
// application key "apptok" and a query key "qtok".
func statusGuard(t *testing.T, st httpapi.DeploymentStatus) string {
	t.Helper()
	api := &httpapi.API{Engine: &guard.Engine{}, Principals: httpapi.ParsePrincipals("bot=apptok", "", "soc=qtok"),
		Status: func() httpapi.DeploymentStatus { return st }}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	return srv.URL
}

// runCLIEnv is runCLI with environment variables.
func runCLIEnv(t *testing.T, vars map[string]string, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string { return vars[k] }}
	return newApp().Run(context.Background(), env, args), out.String()
}

// coverageConfig writes a default profile and a "strict" one that turns
// CG-TOX-001 off, so the rows show which profile was rated.
func coverageConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfg := `apiVersion: cigua.dev/v1alpha1
kind: SecurityProfile
metadata: {name: default}
spec: {defaultAction: block}
---
apiVersion: cigua.dev/v1alpha1
kind: SecurityProfile
metadata: {name: strict}
spec:
  defaultAction: block
  detections:
    - {id: CG-TOX-001, enabled: false}
`
	if err := os.WriteFile(filepath.Join(dir, "profiles.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// With --scan-api, cigua coverage rates the profile the guard runs
// for routes that name none, read from GET /v1/status with the query key;
// without it, it rates the profile named default and says it assumed so.
func TestCoverageReadsTheGuardsDefaultProfile(t *testing.T) {
	dir := coverageConfig(t)
	base := []string{"coverage", "--config", dir, "--bench", "", "--plugin-index", ""}
	code, out := runCLI(t, base...)
	if code != 0 || !strings.Contains(out, "CG-TOX-001") || !strings.Contains(out, "assumed") || !strings.Contains(out, "--scan-api") {
		t.Fatalf("without --scan-api: exit %d\n%s", code, out)
	}

	u := statusGuard(t, httpapi.DeploymentStatus{DefaultProfile: "strict", ReasoningBind: true})
	key := map[string]string{"CIGUA_QUERY_KEY": "qtok"}
	code, out = runCLIEnv(t, key, append(base, "--scan-api", u)...)
	if code != 0 || strings.Contains(out, "CG-TOX-001") || !strings.Contains(out, "read from the guard (GET /v1/status): default profile strict") || strings.Contains(out, "assumed") {
		t.Fatalf("with --scan-api: exit %d\n%s", code, out)
	}
	// An approver key reads it too.
	if code, out := runCLIEnv(t, map[string]string{"CIGUA_APPROVER_KEY": "qtok"}, append(base, "--scan-api", u)...); code != 0 {
		t.Fatalf("approver key variable: exit %d\n%s", code, out)
	}
	// --profile names the profile itself: the guard's is not used.
	if code, out := runCLIEnv(t, key, append(base, "--scan-api", u, "--profile", "default")...); code != 0 || !strings.Contains(out, "CG-TOX-001") {
		t.Fatalf("--profile with --scan-api: exit %d\n%s", code, out)
	}

	// The guard runs a profile --config does not hold: no report on the
	// wrong one.
	u2 := statusGuard(t, httpapi.DeploymentStatus{DefaultProfile: "payments"})
	if code, out := runCLIEnv(t, key, append(base, "--scan-api", u2)...); code != 2 || !strings.Contains(out, "payments") {
		t.Fatalf("unknown profile: exit %d\n%s", code, out)
	}
	// An application key, no key and a wrong key are refused, and the
	// report is not made on an assumption instead.
	for name, vars := range map[string]map[string]string{"application key": {"CIGUA_QUERY_KEY": "apptok"}, "no key": {}, "wrong key": {"CIGUA_QUERY_KEY": "nope"}} {
		code, out := runCLIEnv(t, vars, append(base, "--scan-api", u)...)
		if code != 2 || strings.Contains(out, "CG-TOX-001") || !strings.Contains(out, "--scan-api") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
}

// The second hop: a guard URL that redirects does not take the query key
// anywhere, and the report fails rather than assume.
func TestCoverageScanAPIDoesNotFollowARedirect(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		_, _ = w.Write([]byte(`{"default_profile":"default","reasoning_bind":true}`))
	}))
	t.Cleanup(other.Close)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	code, out := runCLIEnv(t, map[string]string{"CIGUA_QUERY_KEY": "qtok"},
		"coverage", "--config", coverageConfig(t), "--bench", "", "--plugin-index", "", "--scan-api", redirect.URL)
	if code != 2 || leaked.Load() || strings.Contains(out, "CG-TOX-001") {
		t.Fatalf("redirect: exit %d leaked=%v\n%s", code, leaked.Load(), out)
	}
}

// The query key goes over https, or http to a loopback address: a name
// that only looks local is refused before any connection, and a guard that
// echoes the key in its refusal does not get it printed.
func TestCoverageScanAPIKeepsTheKey(t *testing.T) {
	const secret = "q-secret-7f3a"
	base := []string{"coverage", "--config", coverageConfig(t), "--bench", "", "--plugin-index", ""}
	key := map[string]string{"CIGUA_QUERY_KEY": secret}
	for _, u := range []string{"http://localhost.evil.example:1", "http://127.0.0.1.nip.io:1", "http://0.0.0.0:1", "http://192.0.2.1:1", "http://u:p@127.0.0.1:1"} {
		code, out := runCLIEnv(t, key, append(base, "--scan-api", u)...)
		if code != 2 || strings.Contains(out, secret) || strings.Contains(out, "CG-TOX-001") || strings.Contains(out, "unavailable") {
			t.Errorf("%s: exit %d\n%s", u, code, out)
		}
	}
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "refused " + r.Header.Get("Authorization")})
	}))
	t.Cleanup(echo.Close)
	if code, out := runCLIEnv(t, key, append(base, "--scan-api", echo.URL)...); code != 2 || strings.Contains(out, secret) || !strings.Contains(out, "403") {
		t.Errorf("echoing guard: exit %d\n%s", code, out)
	}
}

// CG-AG-009 is deterministic only while the guard binds reasoning
// items; with --scan-api the guard's reasoning_bind decides, without it the
// output says the binding was assumed on.
func TestCoverageReadsTheGuardsReasoningBinding(t *testing.T) {
	base := []string{"coverage", "--config", coverageConfig(t), "--bench", "", "--plugin-index", "", "--format", "json"}
	row := func(out string) (string, string) {
		t.Helper()
		var rep struct {
			Rows []struct {
				ID, Status, Reason string
			} `json:"rows"`
			Guard struct {
				Source        string `json:"source"`
				ReasoningBind bool   `json:"reasoning_bind"`
			} `json:"guard"`
		}
		if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, r := range rep.Rows {
			if r.ID == "CG-AG-009" {
				return r.Status, rep.Guard.Source
			}
		}
		t.Fatalf("no CG-AG-009 row\n%s", out)
		return "", ""
	}
	key := map[string]string{"CIGUA_QUERY_KEY": "qtok"}
	for _, tc := range []struct {
		name         string
		args         []string
		status, from string
	}{
		{"assumed", nil, "deterministic", "assumed"},
		{"bound", []string{"--scan-api", statusGuard(t, httpapi.DeploymentStatus{DefaultProfile: "default", ReasoningBind: true})}, "deterministic", "scan-api"},
		{"not bound", []string{"--scan-api", statusGuard(t, httpapi.DeploymentStatus{DefaultProfile: "default"})}, "not-covered", "scan-api"},
	} {
		code, out := runCLIEnv(t, key, append(base, tc.args...)...)
		if code != 0 {
			t.Fatalf("%s: exit %d\n%s", tc.name, code, out)
		}
		if st, from := row(out); st != tc.status || from != tc.from {
			t.Errorf("%s: CG-AG-009 %s from %s, want %s from %s", tc.name, st, from, tc.status, tc.from)
		}
	}
	code, out := runCLI(t, base[:len(base)-2]...)
	if code != 0 || !strings.Contains(out, "reasoning binding on") || !strings.Contains(out, "assumed") {
		t.Fatalf("table: exit %d\n%s", code, out)
	}
	u := statusGuard(t, httpapi.DeploymentStatus{DefaultProfile: "default"})
	code, out = runCLIEnv(t, key, append(base[:len(base)-2], "--scan-api", u)...)
	if code != 0 || !strings.Contains(out, "reasoning binding off") || !strings.Contains(out, "-reasoning-bind=false") {
		t.Fatalf("table, not bound: exit %d\n%s", code, out)
	}
}

// `cigua coverage` prints a dash for a rate nothing measured.
func TestPrintCoverageUnmeasuredRates(t *testing.T) {
	var out bytes.Buffer
	printCoverage(&cli.Env{Out: &out}, app.CoverageReport{Rows: []app.CoverageRow{
		{ID: "CG-SQL-001", Status: app.CovBelowTarget, Detector: "d", Suite: "attacks", Recall: 1, NoFPR: true},
		{ID: "CG-CODE-001", Status: app.CovBelowTarget, Detector: "d", Suite: "quiet", NoRecall: true, FPR: 0.5},
	}})
	got := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		if f := strings.Fields(line); len(f) > 6 && strings.HasPrefix(f[0], "CG-") {
			got[f[0]] = strings.Join(f[4:7], " ")
		}
	}
	if got["CG-SQL-001"] != "attacks 1.000 -" || got["CG-CODE-001"] != "quiet - 0.500" {
		t.Errorf("rates = %q", got)
	}
}
