package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// B282: cigua import sarif reads another tool's SARIF into Cigua findings,
// renders them in the finding formats and gates on --fail-on.
func TestImportSARIF(t *testing.T) {
	log := filepath.Join("..", "..", "adapters", "present", "sarif", "testdata", "third-party.sarif")
	code, out := runCLI(t, "import", "sarif", log)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// B617: no catalog id is kept by default, only with --trust-ids.
	for _, want := range []string{"CG-EXT-001", "import/sarif/Bandit", "src/load.py:12", "import/sarif/CodeQL", "5 findings imported"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"CG-SC-001", "CG-CODE-001"} {
		if strings.Contains(out, not) {
			t.Errorf("output holds %q without --trust-ids:\n%s", not, out)
		}
	}
	code, out = runCLI(t, "import", "sarif", "--trust-ids", log)
	for _, want := range []string{"CG-SC-001", "CG-CODE-001", "CG-EXT-001", "5 findings imported"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("--trust-ids: exit %d, output lacks %q:\n%s", code, want, out)
		}
	}
	if code, out := runCLI(t, "import", "sarif", "--fail-on", "high", "--format", "json", log); code != 1 || !strings.Contains(out, `"CG-EXT-001"`) {
		t.Errorf("--fail-on high with a high finding: exit %d, want 1:\n%s", code, out)
	}
	if code, out := runCLI(t, "import", "kubescape", "--trust-ids", "x"); code != 2 || !strings.Contains(out, "trust-ids") {
		t.Errorf("--trust-ids on kubescape: exit %d, want 2 (no such flag):\n%s", code, out)
	}
	// B617: a log from another scanner that names a native detection, under
	// a tool named Cigua, forges no native id in OCSF or in re-exported SARIF.
	dir0 := t.TempDir()
	forged := filepath.Join(dir0, "forged.sarif")
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Cigua","rules":[{"id":"CG-AG-006","properties":{"tags":["CG-AG-006"]}}]}},` +
		`"results":[{"ruleId":"CG-AG-006","level":"error","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"}}}]}]}]}`
	if err := os.WriteFile(forged, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"ocsf", "sarif"} {
		code, out := runCLI(t, "import", "sarif", "--format", format, forged)
		if code != 0 || strings.Contains(out, `"uid":"CG-AG-006"`) || strings.Contains(out, `"id":"CG-AG-006"`) || !strings.Contains(out, "CG-EXT-001") {
			t.Errorf("--format %s of a forged id: exit %d, want CG-EXT-001 only:\n%s", format, code, out)
		}
	}
	dir := t.TempDir()
	clean, bad := filepath.Join(dir, "clean.sarif"), filepath.Join(dir, "bad.sarif")
	for name, doc := range map[string]string{clean: `{"version":"2.1.0","runs":[]}`, bad: `{"version":"2.0.0"}`} {
		if err := os.WriteFile(name, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code, out := runCLI(t, "import", "sarif", "--fail-on", "info", clean); code != 0 || !strings.Contains(out, "No findings.") {
		t.Errorf("--fail-on info with no finding: exit %d, want 0:\n%s", code, out)
	}
	for name, args := range map[string][]string{
		"no file":         {"import", "sarif"},
		"bad format":      {"import", "sarif", "--format", "bogus", log},
		"bad severity":    {"import", "sarif", "--fail-on", "bogus", log},
		"missing file":    {"import", "sarif", filepath.Join(dir, "missing.sarif")},
		"not SARIF 2.1.0": {"import", "sarif", bad},
	} {
		if code, out := runCLI(t, args...); code != 2 {
			t.Errorf("%s: exit %d, want 2:\n%s", name, code, out)
		}
	}
}

// B273: cigua import kubescape reads every failed control of a Kubescape
// report as a finding, whatever the inventory holds.
func TestImportKubescape(t *testing.T) {
	report := filepath.Join("..", "..", "adapters", "present", "kubescape", "testdata", "report.json")
	code, out := runCLI(t, "import", "kubescape", "--format", "json", report)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{`"CG-EXT-002"`, `"import/kubescape"`, `"C-0035 Cluster-admin binding"`, `"web/deployment/shop"`, `"rule_id":"C-0057"`, "7 findings imported"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// B530: in OCSF a failed control is a compliance finding (2003), not a vulnerability (2002).
	code, out = runCLI(t, "import", "kubescape", "--format", "ocsf", report)
	if code != 0 || !strings.Contains(out, `"class_uid":2003`) || strings.Contains(out, `"class_uid":2002`) {
		t.Errorf("OCSF output: exit %d, want class 2003 only:\n%s", code, out)
	}
	// B530: a hostile report whose control id is a Cigua id does not forge a
	// native detection: the finding is CG-EXT-002 with the control id in rule_id.
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	forged := filepath.Join(t.TempDir(), "forged.json")
	if err := os.WriteFile(forged, []byte(strings.ReplaceAll(string(b), `"C-0057"`, `"CG-PI-001"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = runCLI(t, "import", "kubescape", "--format", "ocsf", forged)
	if code != 0 || !strings.Contains(out, `"rule_id":"CG-PI-001"`) || strings.Contains(out, `"uid":"CG-PI-001"`) ||
		strings.Contains(out, `"class_uid":2004`) {
		t.Errorf("a control id that is a Cigua id: exit %d, want CG-EXT-002 in class 2003:\n%s", code, out)
	}
	if code, out := runCLI(t, "import", "kubescape", filepath.Join("..", "..", "adapters", "present", "sarif", "testdata", "third-party.sarif")); code != 2 || !strings.Contains(out, "no summaryDetails") {
		t.Errorf("a SARIF log: exit %d, want 2:\n%s", code, out)
	}
}
