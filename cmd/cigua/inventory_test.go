package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each inventory command names its own flags in its help, so the
// CLI reference does not list bom's flags as inventory's.
func TestInventoryCommandsNameTheirFlagSet(t *testing.T) {
	for _, name := range []string{"inventory", "bom", "posture"} {
		_, out := runCLI(t, name, "-h")
		if !strings.Contains(out, "Usage of cigua "+name+":") {
			t.Errorf("cigua %s -h:\n%s", name, out)
		}
	}
}

// The output and gate flags are registered on the FlagSet, so -h and
// the CLI reference list them and they work in any position and form.
func TestInventoryAndPostureFlagsAreRegistered(t *testing.T) {
	for cmd, flags := range map[string][]string{
		"inventory": {"-format FORMAT"},
		"posture":   {"-format FORMAT", "-fail-on SEVERITY", "-policyreport FILE"},
	} {
		_, out := runCLI(t, cmd, "-h")
		for _, f := range flags {
			if !strings.Contains(out, f) {
				t.Errorf("cigua %s -h does not list %s:\n%s", cmd, f, out)
			}
		}
	}
	dir := t.TempDir()
	if code, out := runCLI(t, "inventory", "--path", dir, "--format", "json"); code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "[") && strings.TrimSpace(out) != "null" {
		t.Errorf("inventory --format json after another flag: exit %d:\n%s", code, out)
	}
	report := filepath.Join(dir, "reports.yaml")
	if code, out := runCLI(t, "posture", "--path", dir, "-format=json", "-policyreport="+report, "-fail-on=critical"); code != 0 || strings.Contains(out, "flag provided but not defined") {
		t.Errorf("posture with single-dash and = forms: exit %d:\n%s", code, out)
	}
	// An unknown format or severity is refused before discovery, which
	// would warn about the missing path.
	missing := filepath.Join(dir, "missing")
	for _, args := range [][]string{
		{"posture", "--fail-on", "bogus"},
		{"posture", "--format", "bogus"},
		{"inventory", "--format", "sarif"},
	} {
		if code, out := runCLI(t, append(args, "--path", missing)...); code != 2 || strings.Contains(out, "no such file") || strings.Contains(out, "assets") {
			t.Errorf("%s: exit %d, want 2 before discovery:\n%s", strings.Join(args, " "), code, out)
		}
	}
}

// Posture's summary line goes to stderr, so its json, ocsf and sarif
// output is pure JSON.
func TestPostureOutputIsPure(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{"x":{"url":"http://mcp.example.com/sse"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "ocsf", "sarif"} {
		code, stdout, stderr := runCLISplit(t, "posture", "--path", dir, "--format", format)
		if code != 0 || !strings.Contains(stderr, "posture findings") {
			t.Fatalf("%s: exit %d, stderr %q", format, code, stderr)
		}
		dec := json.NewDecoder(strings.NewReader(stdout))
		for {
			var v any
			if err := dec.Decode(&v); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s: stdout is not JSON (%v):\n%s", format, err, stdout)
			}
		}
	}
}

// Scan refuses an unknown format before it scans, as posture and
// inventory do.
func TestScanRefusesAnUnknownFormatFirst(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	code, out := runCLI(t, "scan", "--format", "bogus", missing)
	if code != 2 || !strings.Contains(out, `unknown format "bogus"`) || strings.Contains(out, "no such file") {
		t.Fatalf("exit %d, want 2 before the scan:\n%s", code, out)
	}
}

// --hf-model lists a Hub model with its provenance, and posture flags
// an ungated pickle model unless its author is on --hf-trusted-author.
func TestPostureReadsHuggingFaceProvenance(t *testing.T) {
	t.Setenv(envHFEndpoint, fakeHub(t, "abc").URL)
	code, out := runCLI(t, "inventory", "--hf-model", "hf://acme/model", "--format", "json")
	if code != 0 || !strings.Contains(out, `"author": "acme"`) || !strings.Contains(out, `"pickle_files": "1"`) {
		t.Fatalf("inventory --hf-model: exit %d:\n%s", code, out)
	}
	if strings.Contains(out, `"source": "filesystem"`) {
		t.Errorf("--hf-model alone also inventoried the working directory:\n%s", out)
	}
	if code, out := runCLI(t, "posture", "--hf-model", "hf://acme/model", "--format", "json"); code != 0 || !strings.Contains(out, "CG-POS-029") {
		t.Errorf("posture without a trusted author: exit %d, want CG-POS-029:\n%s", code, out)
	}
	if code, out := runCLI(t, "posture", "--hf-model", "hf://acme/model", "--hf-trusted-author", "acme", "--format", "json"); code != 0 || strings.Contains(out, "CG-POS-029") {
		t.Errorf("posture with acme trusted: exit %d, want no CG-POS-029:\n%s", code, out)
	}
	if code, out := runCLI(t, "inventory", "--hf-model", "hf://acme/gone"); code != 0 || !strings.Contains(out, "warning: source huggingface") || !strings.Contains(out, "404") {
		t.Errorf("a model the Hub does not know: exit %d, want a source warning:\n%s", code, out)
	}
}

// --aibom reads Cisco AI BOM and k8s-aibom output, and posture rates
// it: the secret the tool reported and the untrusted skill are findings.
func TestPostureReadsAIBOMs(t *testing.T) {
	code, out := runCLI(t, "posture", "--aibom", filepath.Join("..", "..", "adapters", "outbound", "inventory", "testdata", "aibom"))
	if code != 0 || !strings.Contains(out, "CG-POS-003  .mcp.json#github") || !strings.Contains(out, "CG-POS-007  skills/pdf-tools") ||
		!strings.Contains(out, "8 assets") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

// Posture --kubescape adds a Kubescape report's failed controls on
// the objects the inventory holds (here the workload a k8s-aibom BOM names)
// to the posture findings, PolicyReports and gate, and says how many it
// left out.
func TestPostureReadsKubescape(t *testing.T) {
	aibom := filepath.Join("..", "..", "adapters", "outbound", "inventory", "testdata", "aibom", "k8s-aibom-chat.cdx.json")
	report := filepath.Join("..", "..", "adapters", "present", "kubescape", "testdata", "report.json")
	reports := filepath.Join(t.TempDir(), "reports.yaml")
	code, stdout, stderr := runCLISplit(t, "posture", "--aibom", aibom, "--kubescape", report, "--policyreport", reports, "--fail-on", "high")
	if code != 1 {
		t.Fatalf("exit %d, want 1 (C-0009 is high):\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{"control C-0009 failed on apps/v1/team-a/Deployment/chat", "control C-0013", "control C-0017", "CG-POS-005"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	for _, unwanted := range []string{"C-0057", "C-0035", "web/deployment/shop"} {
		if strings.Contains(stdout, unwanted) {
			t.Errorf("output has %q, on an object the inventory does not hold:\n%s", unwanted, stdout)
		}
	}
	if !strings.Contains(stderr, "4 Kubescape findings are on objects the inventory does not hold") {
		t.Errorf("stderr: %s", stderr)
	}
	b, err := os.ReadFile(reports)
	if err != nil || !strings.Contains(string(b), "namespace: team-a") || !strings.Contains(string(b), "rule: C-0009 Resource limits") {
		t.Errorf("PolicyReports: %v\n%s", err, b)
	}
	if code, out := runCLI(t, "posture", "--kubescape", filepath.Join(t.TempDir(), "missing.json")); code != 2 {
		t.Errorf("a missing report: exit %d, want 2:\n%s", code, out)
	}
}

// A source tree is given as in cigua scan, before or after the flags. It is
// not left out of the answer: "0 assets" would read as a clean result.
func TestInventoryReadsAPositionalPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("# a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"inventory", dir}, {"inventory", dir, "--format", "json"}, {"bom", dir}} {
		if code, out := runCLI(t, args...); code != 0 || !strings.Contains(out, "AGENTS.md") {
			t.Errorf("cigua %s: exit %d:\n%s", strings.Join(args, " "), code, out)
		}
	}
	for _, cmd := range []string{"inventory", "bom", "posture"} {
		if code, out := runCLI(t, cmd, filepath.Join(dir, "missing")); code != 2 {
			t.Errorf("cigua %s of a path that does not exist: exit %d:\n%s", cmd, code, out)
		}
	}
	if code, out := runCLI(t, "posture", dir); code != 0 || !strings.Contains(out, "1 assets") {
		t.Errorf("cigua posture DIR: exit %d:\n%s", code, out)
	}
}

// A command that takes flags only refuses anything else.
func TestCommandsRefuseAnArgumentTheyWouldIgnore(t *testing.T) {
	for _, args := range [][]string{{"doctor", "x"}, {"skill", "list", "x"}, {"compliance", "frameworks", "x"}, {"intel", "list", "x"}} {
		if code, out := runCLI(t, args...); code != 2 || !strings.Contains(out, `unexpected argument "x"`) {
			t.Errorf("cigua %s: exit %d:\n%s", strings.Join(args, " "), code, out)
		}
	}
}
