package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

// coverageRow is a row of `cigua coverage --format json`.
type coverageRow struct {
	ID, Status, Suite, Control, Detector, Version, BringYourOwn, Reason string
	Refused                                                             bool
}

// coverageJSON runs `cigua coverage --format json` with args.
func coverageJSON(t *testing.T, args ...string) map[string]coverageRow {
	t.Helper()
	code, out := runCLI(t, append([]string{"coverage", "--format", "json"}, args...)...)
	if code != 0 {
		t.Fatalf("coverage %v: %d %s", args, code, out)
	}
	var rep struct{ Rows []coverageRow }
	if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); err != nil || len(rep.Rows) == 0 {
		t.Fatalf("coverage json: %v %s", err, out)
	}
	rows := map[string]coverageRow{}
	for _, r := range rep.Rows {
		rows[r.ID] = r
	}
	return rows
}

// consoleAgrees fails for each id the console rates otherwise than `cigua
// coverage`: its status, the detector named, its bring-your-own label and,
// for a refused detector, the reason.
func consoleAgrees(t *testing.T, what string, cli map[string]coverageRow, ui map[string]console.CoverageRow) {
	t.Helper()
	for id, r := range cli {
		want := console.StatusUnmeasured // configured only, not covered, or below target with no scorecard
		switch {
		case r.Status == app.CovCovered:
			want = console.StatusMeets
		case r.Status == app.CovDeterministic:
			want = console.StatusDeterministic
		case r.Status == app.CovBelowTarget && r.Suite != "":
			want = console.StatusBelow
		}
		got, ok := ui[id]
		if !ok {
			t.Errorf("%s: %s is rated by cigua coverage and missing from the console", what, id)
			continue
		}
		if got.Status != want {
			t.Errorf("%s: %s: coverage says %q, console %q, want %q", what, id, r.Status, got.Status, want)
		}
		detector := r.Detector
		if r.Version != "" {
			detector += "@" + r.Version
		}
		if r.Control == "" && got.Detector != detector || got.BringYourOwn != r.BringYourOwn || got.Refused != r.Refused || r.Refused && got.Reason != r.Reason {
			t.Errorf("%s: %s: coverage says %q byo=%q refused=%v (%s), console %q byo=%q refused=%v (%s)", what, id,
				detector, r.BringYourOwn, r.Refused, r.Reason, got.Detector, got.BringYourOwn, got.Refused, got.Reason)
		}
	}
}

// The console, wired as `cigua ui` wires it, rates each id as `cigua
// coverage` does for the same configuration, plugins file, scorecards and
// plugin index: with no plugins file, with the example's plugins file
// (detectors configured, not asked), with a default profile that disables
// an id and lets the guard pick the detector of another, with
// bring-your-own detectors and scanners, and with a default profile that
// lets only admitted detectors decide (neither asks a plugin, so neither
// knows a plugin's build; neither refuses a scanner).
func TestConsoleCoverageAgreesWithCoverageCommand(t *testing.T) {
	const bench, index = "../../bench/scorecards", "../../plugins/index.yaml"
	config := func(profile string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "profiles.yaml"), []byte(profile), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	picked := config("apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: default}\nspec:\n  detectorTimeoutMs: 20\n  detections:\n" +
		"    - {id: CG-TOX-001, enabled: false}\n    - {id: CG-PI-001, detector: auto}\n    - {id: CG-PI-002, detector: auto}\n")
	admitted := config("apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: default}\nspec:\n  detectors: {source: admitted}\n")
	byo := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(byo, []byte(`plugins:
  - {name: ml-detectors, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: mine, kind: Detector, endpoint: "127.0.0.1:2"}
  - {name: llama-guard, kind: Detector, endpoint: "127.0.0.1:3"}
  - {name: modelscan, kind: Scanner, command: [modelscan]}
  - {name: fickling, kind: Scanner, command: [fickling]}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, config, plugins string }{
		{"no plugins file", "../../examples/guard/config", ""},
		{"example plugins", "../../examples/guard/config", "../../examples/guard/plugins.yaml"},
		{"profile with picks", picked, "../../examples/guard/plugins.yaml"},
		{"bring your own", "../../examples/guard/config", byo},
		{"admitted only", admitted, byo},
		{"admitted only, example plugins", admitted, "../../examples/guard/plugins.yaml"},
	} {
		args := []string{"--config", tc.config, "--bench", bench, "--plugin-index", index}
		if tc.plugins != "" {
			args = append(args, "--plugins", tc.plugins)
		}
		cli := coverageJSON(t, args...)
		src := &consoledata.Source{ConfigDir: tc.config, Scorecards: store.Scorecards{Dir: bench},
			Coverage: wiring.CoverageFiles{Plugins: tc.plugins, Index: index}}
		snap := src.Snapshot(context.Background(), console.NeedAll)
		if snap.Coverage == nil || len(snap.Scorecards) == 0 {
			t.Fatalf("%s: snapshot: %v", tc.name, snap.Warnings)
		}
		got := map[string]console.CoverageRow{}
		for _, r := range console.BuildCoverage(catalog.Default(), snap).Rows {
			got[r.ID] = r
		}
		consoleAgrees(t, tc.name, cli, got)
		if r := got["CG-GND-001"]; tc.name == "admitted only" && (!r.Refused || r.Status != console.StatusUnmeasured) { // only ml-detectors checks it
			t.Errorf("%s: CG-GND-001 is rated on a detector the guard refuses: %+v", tc.name, r)
		}
		// Only fickling, a candidate Scanner plugin, checks CG-SC-002: the
		// switch covers detectors, so it is labelled and never refused.
		if r := cli["CG-SC-002"]; tc.name == "admitted only" && (r.Refused || r.Detector != "fickling" || !strings.Contains(r.BringYourOwn, "candidate")) {
			t.Errorf("%s: cigua coverage refuses the bring-your-own scanner or drops its label: %+v", tc.name, r)
		}
	}
}

// Each route of the console is rated as `cigua coverage --profile` rates
// the route's profile: here an admitted-only profile beside a default that
// lets every detector decide.
func TestConsoleRouteCoverageAgreesWithCoverageCommand(t *testing.T) {
	const bench, index = "../../bench/scorecards", "../../plugins/index.yaml"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(`apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata: {name: default}
spec: {}
---
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata: {name: strict}
spec:
  detectors: {source: admitted}
  detections:
    - {id: CG-TOX-001, enabled: false}
---
apiVersion: cigua.dev/v1beta1
kind: GatewayPolicy
metadata: {name: open}
spec: {targetRef: open, profile: default, requestsPerMinute: 10}
---
apiVersion: cigua.dev/v1beta1
kind: GatewayPolicy
metadata: {name: locked}
spec: {targetRef: locked, profile: strict, requestsPerMinute: 10}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(`plugins:
  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: llama-guard, kind: Detector, endpoint: "127.0.0.1:2"}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	src := &consoledata.Source{ConfigDir: dir, Scorecards: store.Scorecards{Dir: bench}, Coverage: wiring.CoverageFiles{Plugins: plugins, Index: index}}
	snap := src.Snapshot(context.Background(), console.NeedAll)
	for route, profile := range map[string]string{"open": "default", "locked": "strict"} {
		cli := coverageJSON(t, "--config", dir, "--profile", profile, "--plugins", plugins, "--bench", bench, "--plugin-index", index)
		d, ok := console.BuildRoute(catalog.Default(), snap, route)
		if !ok {
			t.Fatalf("no route %s: %v", route, snap.Warnings)
		}
		// A route lists the runtime ids its protocols carry, disabled ones
		// too; cigua coverage rates the ids the profile enables.
		got, rated := map[string]console.CoverageRow{}, map[string]coverageRow{}
		for _, r := range d.Rows {
			if c, ok := cli[r.ID]; ok && r.Enabled {
				got[r.ID], rated[r.ID] = r.CoverageRow, c
			}
		}
		if len(rated) < 10 {
			t.Fatalf("%s: %d rows to compare", route, len(rated))
		}
		consoleAgrees(t, "route "+route, rated, got)
		if r := got["CG-SQL-001"]; route == "locked" && !r.Refused {
			t.Errorf("locked: coraza-crs is not asked, so the admitted-only profile refuses it: %+v", r)
		}
	}
}

// With --scan-api the console's Detectors page rates CG-AG-009 from the
// guard's reasoning_bind as `cigua coverage --scan-api` rates it, from one
// reading of the status: deterministic only while the guard says it binds,
// and no control when the status cannot be read. The same status is read
// once for the page, not once more for the rating.
func TestConsoleCoverageReadsTheGuardsReasoningBinding(t *testing.T) {
	const status = `{"version":"1","state":"memory","flow_store":"memory","default_profile":"default","reasoning_bind":%s}`
	dir := coverageConfig(t)
	id := domain.DetectionID("CG-AG-009")
	for _, tc := range []struct {
		name, body string
		code       int
		want, why  string
	}{
		{"binds", fmt.Sprintf(status, "true"), 200, console.StatusDeterministic, ""},
		{"does not bind", fmt.Sprintf(status, "false"), 200, console.StatusUnmeasured, "-reasoning-bind=false"},
		{"silent about it", strings.Replace(fmt.Sprintf(status, "true"), `,"reasoning_bind":true`, "", 1), 200, console.StatusUnmeasured, "-reasoning-bind=false"},
		{"no key", `{"error":"the deployment status needs a query key"}`, 401, console.StatusUnmeasured, "could not be read"},
		{"not a status", `{"reasoning_bind":true}`, 200, console.StatusUnmeasured, "could not be read"},
	} {
		var reads atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/status" {
				http.NotFound(w, r)
				return
			}
			reads.Add(1)
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte(tc.body))
		}))
		src := &consoledata.Source{ConfigDir: dir, ScanAPI: &scanapi.Client{BaseURL: srv.URL, Token: "k"}}
		src.Coverage = guardCoverage{files: wiring.CoverageFiles{Index: "../../plugins/index.yaml"}, status: src.GuardStatus}
		snap := src.Snapshot(context.Background(), console.NeedConfig|console.NeedScorecards)
		var row console.CoverageRow
		for _, r := range console.BuildCoverage(catalog.Default(), snap).Rows {
			if r.ID == string(id) {
				row = r
			}
		}
		if row.Status != tc.want || !strings.Contains(row.Reason, tc.why) {
			t.Errorf("%s: console rates %s %q (%q), want %q (%q)", tc.name, id, row.Status, row.Reason, tc.want, tc.why)
		}
		if n := reads.Load(); n != 1 {
			t.Errorf("%s: the status was read %d times", tc.name, n)
		}
		// cigua coverage against the same answer gives the same rating, or
		// no report when it cannot read one.
		if strings.Contains(tc.body, `"state"`) {
			code, out := runCLIEnv(t, map[string]string{"CIGUA_QUERY_KEY": "k"}, "coverage", "--format", "json", "--config", dir, "--bench", "", "--scan-api", srv.URL)
			if code != 0 {
				t.Fatalf("%s: cigua coverage: %d %s", tc.name, code, out)
			}
			var rep struct{ Rows []coverageRow }
			if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); err != nil {
				t.Fatal(err)
			}
			for _, r := range rep.Rows {
				if r.ID == string(id) && (r.Status == app.CovDeterministic) != (tc.want == console.StatusDeterministic) {
					t.Errorf("%s: cigua coverage says %s, the console %s", tc.name, r.Status, row.Status)
				}
			}
		}
		srv.Close()
	}
	// Without --scan-api the guard's default is assumed, as `cigua coverage` assumes it.
	for name, g := range map[string]guardCoverage{"no getter": {}, "no Scan API": {status: (&consoledata.Source{}).GuardStatus}} {
		g.files.Index = "../../plugins/index.yaml"
		in, _, err := g.Inputs(context.Background(), &v1alpha1.Bundle{})
		if err != nil || in.Deterministic[id] == "" {
			t.Errorf("%s: assumed binding: %v %v", name, err, in.Deterministic)
		}
	}
}
