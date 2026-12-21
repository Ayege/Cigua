package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/consoledata"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/wiring"
)

// The console, wired as `cigua ui` wires it, rates each id as `cigua
// coverage` does for the same configuration, plugins file, scorecards and
// plugin index: with no plugins file, with the example's plugins file
// (detectors configured, not asked), and with a default profile that
// disables an id and lets the guard pick the detector of another.
func TestConsoleCoverageAgreesWithCoverageCommand(t *testing.T) {
	const bench, index = "../../bench/scorecards", "../../plugins/index.yaml"
	picked := t.TempDir()
	profile := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: default}\nspec:\n  detectorTimeoutMs: 20\n  detections:\n" +
		"    - {id: CG-TOX-001, enabled: false}\n    - {id: CG-PI-001, detector: auto}\n    - {id: CG-PI-002, detector: auto}\n"
	if err := os.WriteFile(filepath.Join(picked, "profiles.yaml"), []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, config, plugins string }{
		{"no plugins file", "../../examples/guard/config", ""},
		{"example plugins", "../../examples/guard/config", "../../examples/guard/plugins.yaml"},
		{"profile with picks", picked, "../../examples/guard/plugins.yaml"},
	} {
		args := []string{"coverage", "--config", tc.config, "--bench", bench, "--plugin-index", index, "--format", "json"}
		if tc.plugins != "" {
			args = append(args, "--plugins", tc.plugins)
		}
		code, out := runCLI(t, args...)
		if code != 0 {
			t.Fatalf("%s: coverage: %d %s", tc.name, code, out)
		}
		var rep struct {
			Rows []struct {
				ID, Status, Suite string
			}
		}
		if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); err != nil || len(rep.Rows) == 0 {
			t.Fatalf("%s: coverage json: %v %s", tc.name, err, out)
		}
		src := &consoledata.Source{ConfigDir: tc.config, Scorecards: store.Scorecards{Dir: bench},
			Coverage: wiring.CoverageFiles{Plugins: tc.plugins, Index: index}}
		snap := src.Snapshot(context.Background(), console.NeedAll)
		if snap.Coverage == nil || len(snap.Scorecards) == 0 {
			t.Fatalf("%s: snapshot: %v", tc.name, snap.Warnings)
		}
		got := map[string]string{}
		for _, r := range console.BuildCoverage(catalog.Default(), snap).Rows {
			got[r.ID] = r.Status
		}
		for _, r := range rep.Rows {
			want := console.StatusUnmeasured // configured only, not covered, or below target with no scorecard
			switch {
			case r.Status == app.CovCovered:
				want = console.StatusMeets
			case r.Status == app.CovDeterministic:
				want = console.StatusDeterministic
			case r.Status == app.CovBelowTarget && r.Suite != "":
				want = console.StatusBelow
			}
			if got[r.ID] != want {
				t.Errorf("%s: %s: coverage says %q, console %q, want %q", tc.name, r.ID, r.Status, got[r.ID], want)
			}
		}
	}
}

// With --scan-api the console reads whether the guard binds reasoning
// items, as `cigua coverage --scan-api` does: CG-AG-009 is deterministic
// only while the guard says it binds them, and has no control when the
// status cannot be read.
func TestConsoleCoverageReadsTheGuardsReasoningBinding(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		code       int
		control    bool
		why        string
	}{
		{"binds", `{"reasoning_bind":true,"default_profile":"default"}`, 200, true, ""},
		{"does not bind", `{"reasoning_bind":false,"default_profile":"default"}`, 200, false, "-reasoning-bind=false"},
		{"no key", `{"error":"the deployment status needs a query key"}`, 401, false, "could not be read"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/status" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte(tc.body))
		}))
		g := guardCoverage{files: wiring.CoverageFiles{Index: "../../plugins/index.yaml"}, guard: &scanapi.Client{BaseURL: srv.URL}}
		in, _, err := g.Inputs(context.Background(), &v1alpha1.Bundle{})
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		id := domain.DetectionID("CG-AG-009")
		if got := in.Deterministic[id] != ""; got != tc.control || !strings.Contains(in.Unresolved[id], tc.why) {
			t.Errorf("%s: control %v (%q), unresolved %q", tc.name, got, in.Deterministic[id], in.Unresolved[id])
		}
	}
	// Without --scan-api the guard's default is assumed, as `cigua coverage` assumes it.
	in, _, err := guardCoverage{files: wiring.CoverageFiles{Index: "../../plugins/index.yaml"}}.Inputs(context.Background(), &v1alpha1.Bundle{})
	if err != nil || in.Deterministic["CG-AG-009"] == "" {
		t.Errorf("assumed binding: %v %v", err, in.Deterministic)
	}
}
