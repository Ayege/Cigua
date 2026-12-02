package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thureon/thureon/adapters/inbound/cli"
	"github.com/thureon/thureon/catalog"
)

// TestPhase2ExitCriterion: a repo with a malicious pickle and a poisoned MCP
// config fails `thureon ci`; a clean repo passes.
func TestPhase2ExitCriterion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds plugin binaries")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available for the pickle scanner")
	}
	dir := t.TempDir()
	scanner := filepath.Join(dir, "agent-config-scanner")
	build := exec.Command("go", "build", "-o", scanner, "../../plugins/agent-config-scanner")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build scanner: %v\n%s", err, out)
	}
	pickle, _ := filepath.Abs("../../plugins/pickle-scanner/scanner.py")
	plugins := filepath.Join(dir, "plugins.yaml")
	cfg := "plugins:\n  - {name: agent-config, kind: Scanner, command: [\"" + scanner + "\"]}\n" +
		"  - {name: pickle, kind: Scanner, command: [\"" + python + "\", \"" + pickle + "\"], kinds: [model]}\n"
	if err := os.WriteFile(plugins, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(repo string) (int, string, []byte) {
		var out bytes.Buffer
		sarif := filepath.Join(dir, filepath.Base(repo)+".sarif")
		env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
		code := newApp().Run(context.Background(), env, []string{"ci", repo, "--plugins", plugins, "--sarif", sarif})
		b, _ := os.ReadFile(sarif)
		return code, out.String(), b
	}

	code, out, sarif := run("../../examples/vulnerable-agent-repo")
	if code != 1 {
		t.Fatalf("vulnerable repo: exit %d, want 1\n%s", code, out)
	}
	for _, want := range []string{"TH-SC-001", "TH-SC-004", "TH-SC-008", "RESULT: FAIL"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %s", want)
		}
	}
	var log struct {
		Runs []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif, &log); err != nil || len(log.Runs[0].Results) < 10 {
		t.Errorf("SARIF missing results: %v", err)
	}

	if code, out, _ := run("../../examples/clean-agent-repo"); code != 0 {
		t.Fatalf("clean repo: exit %d, want 0\n%s", code, out)
	}
}
