package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// B402: each inventory command names its own flags in its help, so the
// CLI reference does not list bom's flags as inventory's.
func TestInventoryCommandsNameTheirFlagSet(t *testing.T) {
	for _, name := range []string{"inventory", "bom", "posture"} {
		_, out := runCLI(t, name, "-h")
		if !strings.Contains(out, "Usage of cigua "+name+":") {
			t.Errorf("cigua %s -h:\n%s", name, out)
		}
	}
}

// B409: the output and gate flags are registered on the FlagSet, so -h and
// the CLI reference list them and they work in any position and form.
func TestInventoryAndPostureFlagsAreRegistered(t *testing.T) {
	for cmd, flags := range map[string][]string{
		"inventory": {"-format string"},
		"posture":   {"-format string", "-fail-on SEVERITY", "-policyreport FILE"},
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

// B461: posture's summary line goes to stderr, so its json, ocsf and sarif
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

// B462: scan refuses an unknown format before it scans, as posture and
// inventory do.
func TestScanRefusesAnUnknownFormatFirst(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	code, out := runCLI(t, "scan", "--format", "bogus", missing)
	if code != 2 || !strings.Contains(out, `unknown format "bogus"`) || strings.Contains(out, "no such file") {
		t.Fatalf("exit %d, want 2 before the scan:\n%s", code, out)
	}
}
