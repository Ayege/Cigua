package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/internal/wiring"
)

// cigua coverage prints the CG-POS-028 findings, most severe first, with the
// setting and its fix (sessionSource client is one of them).
func TestCoveragePrintsWeakSettings(t *testing.T) {
	dir := t.TempDir()
	cfg := `apiVersion: cigua.dev/v1alpha1
kind: AgentPolicy
metadata: {name: payments}
spec:
  agents: ["spiffe://acme/pay"]
  sessionSource: client
  flow: {mode: monitor}
---
apiVersion: cigua.dev/v1alpha1
kind: GatewayPolicy
metadata: {name: chat}
spec: {targetRef: chat, failureMode: open, requestsPerMinute: 60}
`
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runCLI(t, "coverage", "--config", dir, "--bench", "", "--plugin-index", "")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	i := strings.Index(out, "Settings that weaken protection (CG-POS-028)")
	if i < 0 {
		t.Fatalf("no CG-POS-028 section:\n%s", out)
	}
	table := out[i:]
	for _, want := range []string{"AgentPolicy/payments", "spec.sessionSource", "sessionSource: client", "spec.flow.mode",
		"GatewayPolicy/chat", "spec.failureMode", "SecurityProfile/default", "spec.session.enabled"} {
		if !strings.Contains(table, want) {
			t.Errorf("table lacks %q:\n%s", want, table)
		}
	}
	// Most severe first: every high row comes before every medium and low row.
	lines := strings.Split(strings.TrimSpace(table), "\n")[2:]
	seenLower := false
	for _, l := range lines {
		high := strings.HasPrefix(l, "high")
		if high && seenLower {
			t.Fatalf("not sorted by severity:\n%s", table)
		}
		seenLower = seenLower || !high
	}
	// The JSON form carries them as findings.
	code, out = runCLI(t, "coverage", "--config", dir, "--bench", "", "--plugin-index", "", "--format", "json")
	if code != 0 {
		t.Fatalf("json exit %d:\n%s", code, out)
	}
	var rep struct {
		Findings []struct {
			DetectionID string `json:"DetectionID"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	n := 0
	for _, f := range rep.Findings {
		if f.DetectionID == "CG-POS-028" {
			n++
		}
	}
	if n < 5 {
		t.Fatalf("%d CG-POS-028 findings in JSON:\n%s", n, out)
	}
}

// At b467416 the coraza-crs index entry named no version, and with the
// scorecards of 0.1.0, 0.2.0 and 0.3.0 in bench/scorecards `cigua coverage`
// rated CG-SQL-001 from the 0.1.0 one (FPR 0.333). The newest release
// decides when the running version is unknown.
func TestCoverageUnversionedPluginUsesNewestScorecard(t *testing.T) {
	dir := t.TempDir()
	bench := filepath.Join(dir, "bench")
	if err := os.Mkdir(bench, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"0.1.0", "0.2.0", "0.3.0"} {
		name := "coraza-crs@" + v + ".seed.yaml"
		b, err := os.ReadFile(filepath.Join("..", "..", "bench", "scorecards", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bench, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"index.yaml": `plugins:
  - name: coraza-crs
    kind: Detector
    detections: [CG-SQL-001, CG-CODE-001]
    bench: bench/scorecards/coraza-crs@0.3.0.seed.yaml
    status: reference
`,
		"plugins.yaml": "plugins:\n  - {name: coraza-crs, kind: Detector, endpoint: \"127.0.0.1:50061\"}\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out := runCLI(t, "coverage", "--bench", bench, "--plugin-index", filepath.Join(dir, "index.yaml"),
		"--plugins", filepath.Join(dir, "plugins.yaml"), "--format", "json")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var rep struct {
		Rows []struct {
			ID, Status, Detector string
			FPR                  float64
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	for _, r := range rep.Rows {
		if r.ID == "CG-SQL-001" {
			// Nothing asks the plugin, or reaches it at this endpoint: its
			// numbers are those of the 0.3.0 scorecard, rated as configured
			// only.
			if r.Status != "configured" || r.Detector != "coraza-crs" || r.FPR != 0 {
				t.Fatalf("CG-SQL-001 is rated from the 0.3.0 scorecard, as configured only: %+v", r)
			}
			// --probe asks the plugin: nothing listens, so it stays so.
			code, probed := runCLI(t, "coverage", "--bench", bench, "--plugin-index", filepath.Join(dir, "index.yaml"),
				"--plugins", filepath.Join(dir, "plugins.yaml"), "--probe", "--format", "json")
			var again struct {
				Rows []struct{ ID, Status string } `json:"rows"`
			}
			if code != 0 || json.Unmarshal([]byte(probed[strings.Index(probed, "{"):]), &again) != nil {
				t.Fatalf("--probe (exit %d):\n%s", code, probed)
			}
			for _, p := range again.Rows {
				if p.ID == "CG-SQL-001" && p.Status != "configured" {
					t.Fatalf("a plugin nothing answers for is %s with --probe", p.Status)
				}
			}
			return
		}
	}
	t.Fatalf("no CG-SQL-001 row:\n%s", out)
}

// The help of the commands that look for the plugin index and the
// Bench scorecards states the lookup as their default, whatever the working
// directory holds, so the CLI reference does not depend on where it is
// generated. cigua ui finds its scorecards the same way.
func TestLookupDefaultsDoNotDependOnTheWorkingDirectory(t *testing.T) {
	clone := t.TempDir()
	for _, d := range []string{"plugins", filepath.Join("bench", "scorecards")} {
		if err := os.MkdirAll(filepath.Join(clone, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(clone, "plugins", "index.yaml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CIGUA_SCORECARDS", "")
	both := []string{wiring.PluginIndexDefault, wiring.ScorecardDirDefault}
	for _, c := range []struct {
		cmd     []string
		lookups []string
	}{
		{[]string{"coverage"}, both},
		{[]string{"ci"}, both},
		{[]string{"compliance", "report"}, []string{wiring.PluginIndexDefault}},
		{[]string{"ui"}, []string{wiring.ScorecardDirDefault}},
	} {
		help := func(dir string) string {
			t.Chdir(dir)
			_, out := runCLI(t, append(c.cmd, "-h")...)
			return out
		}
		inClone, elsewhere := help(clone), help(t.TempDir())
		if inClone != elsewhere {
			t.Errorf("cigua %s -h differs in a clone:\n%s\nelsewhere:\n%s", strings.Join(c.cmd, " "), inClone, elsewhere)
		}
		for _, l := range c.lookups {
			if !strings.Contains(elsewhere, "(default "+l+")") {
				t.Errorf("cigua %s -h does not state the lookup %q:\n%s", strings.Join(c.cmd, " "), l, elsewhere)
			}
		}
	}
}

// cigua coverage labels bring-your-own detectors in the table and the JSON
// and lists them with the index's reason (ADR-0079); an admitted-only
// profile refuses them.
func TestCoverageLabelsBringYourOwn(t *testing.T) {
	dir := t.TempDir()
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(`plugins:
  - {name: my-guard, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: llamafirewall, kind: Detector, endpoint: "127.0.0.1:2", bringYourOwn: "accepted by legal"}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join("..", "..", "plugins", "index.yaml")
	code, out := runCLI(t, "coverage", "--plugins", plugins, "--plugin-index", index, "--bench", "")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{"llamafirewall (bring your own)", "Bring-your-own detectors (CG-POS-030)",
		"low my-guard: not in the plugin index; not acknowledged", "info llamafirewall: rejected by the plugin index: Below the 7.0 bar",
		"acknowledged: accepted by legal"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	code, out = runCLI(t, "coverage", "--plugins", plugins, "--plugin-index", index, "--bench", "", "--format", "json")
	if code != 0 {
		t.Fatal(out)
	}
	var rep struct {
		Rows []struct {
			ID, Detector, BringYourOwn string
		}
		Findings []struct{ DetectionID string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	labelled, byo := false, 0
	for _, r := range rep.Rows {
		labelled = labelled || r.Detector == "llamafirewall" && strings.HasPrefix(r.BringYourOwn, "rejected by the plugin index")
	}
	for _, f := range rep.Findings {
		if f.DetectionID == "CG-POS-030" {
			byo++
		}
	}
	if !labelled || byo != 2 {
		t.Fatalf("JSON: labelled %v, %d CG-POS-030 findings:\n%s", labelled, byo, out)
	}
	strict := filepath.Join(dir, "strict.yaml")
	if err := os.WriteFile(strict, []byte("apiVersion: cigua.dev/v1alpha1\nkind: SecurityProfile\nmetadata: {name: strict}\nspec:\n  detectors: {source: admitted}\n  detections:\n  - {id: CG-CODE-001}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = runCLI(t, "coverage", "--plugins", plugins, "--plugin-index", index, "--bench", "", "--profile", strict)
	if code != 0 || !strings.Contains(out, "refused: not admitted (") {
		t.Fatalf("admitted-only profile: exit %d:\n%s", code, out)
	}
}
