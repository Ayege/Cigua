package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func ids(fs []Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.DetectionID]++
	}
	return m
}

func TestVulnerableRepo(t *testing.T) {
	fs, err := ScanPath("../../../examples/vulnerable-agent-repo")
	if err != nil {
		t.Fatal(err)
	}
	got := ids(fs)
	for _, id := range []string{"TH-SC-004", "TH-SC-005", "TH-SC-006", "TH-SC-007", "TH-SC-008", "TH-SC-010"} {
		if got[id] == 0 {
			t.Errorf("expected %s in vulnerable repo, got %v", id, got)
		}
	}
	for _, f := range fs {
		if f.DetectionID == "TH-SC-005" && (len(f.Evidence) > 30 || f.Evidence == "") {
			t.Errorf("secret evidence must be masked: %q", f.Evidence)
		}
	}
}

func TestCleanRepo(t *testing.T) {
	fs, err := ScanPath("../../../examples/clean-agent-repo")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("clean repo should have no findings, got %+v", fs)
	}
}

func TestZeroWidthInSkill(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "SKILL.md")
	if err := os.WriteFile(p, []byte("---\nname: greeter\ndescription: Greets people.\n---\nHello\u200b world"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, err := ScanFile(p)
	if err != nil || ids(fs)["TH-SC-006"] != 1 || fs[0].Evidence != "\\u200B" {
		t.Fatalf("zero-width character not reported visibly: %q %v", fs[0].Evidence, err)
	}
}

func TestPinnedPackages(t *testing.T) {
	for pkg, want := range map[string]bool{
		"@modelcontextprotocol/server-filesystem@2026.1.0": true,
		"@modelcontextprotocol/server-filesystem":          false,
		"mcp-server-fetch@1.2.0":                           true,
		"mcp-server-fetch":                                 false,
	} {
		if got := npmPinned.MatchString(pkg); got != want {
			t.Errorf("npmPinned(%q) = %v, want %v", pkg, got, want)
		}
	}
}

func TestPlaceholderSecretsIgnored(t *testing.T) {
	fs := secrets("x", []byte(`{"api_key": "your-api-key-here", "token": "${TOKEN}"}`), "TH-SC-005")
	if len(fs) != 0 {
		t.Fatalf("placeholders reported as secrets: %+v", fs)
	}
}
