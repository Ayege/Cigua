package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// unreadTree is a repository with every kind of file the scan has no reader
// for, the files it reads, and the files that are no model.
func unreadTree(t *testing.T) string {
	t.Helper()
	return writeTree(t, map[string]string{
		"AGENTS.md":                          "# Agents\n",
		"README.md":                          "Convert the model to model.tflite.\n",
		"main.go":                            "package main\n",
		"models/face.mlmodel":                "coreml",
		"models/Seg.mlpackage/Manifest.json": "{}",
		"models/Seg.mlpackage/Data/com.apple.CoreML/weights/weight.bin": "\x00\x01\x02 raw",
		"mobile/m.tflite": "TFL3",
		"weights/raw.bin": "\x00\x01\x02 raw tensors",
		"weights/ok.bin":  "\x80\x02}q\x00.",
		"clf.pkl":         "\x80\x04N.",
	})
}

// unreadPlugins runs the reference pickle scanner under its own name, so that
// the claims it ships apply, as they do for the binary beside cigua.
func unreadPlugins(t *testing.T) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 for the model-file scanner")
	}
	scanner, err := filepath.Abs("../../plugins/pickle-scanner/scanner.py")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "cigua-pickle-scanner")
	if err := os.WriteFile(bin, []byte(fmt.Sprintf("#!/bin/sh\nexec %q %q \"$@\"\n", python, scanner)), 0o700); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	p := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(p, []byte(fmt.Sprintf("plugins:\n  - {name: pickle, kind: Scanner, command: [%q], kinds: [model]}\n", bin)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanNamesTheFilesNoScannerRead(t *testing.T) {
	tree, plugins := unreadTree(t), unreadPlugins(t)
	code, stdout, stderr := runCLISplit(t, "scan", tree, "--plugins", plugins)
	if code != 0 {
		t.Fatalf("the default gate fails on a low finding: exit %d\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"CG-SC-011", "face.mlmodel", "Seg.mlpackage ", "m.tflite", "weights/raw.bin",
		"Core ML file not read: no scanner of this scan reads this format",
		"TensorFlow Lite file not read",
		"PyTorch file not read: its content is not pickle, archive or numpy",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the table does not say %q:\n%s", want, stdout)
		}
	}
	// What is read, and what is no model, is not listed: not one of each of
	// the files in the package, either.
	for _, not := range []string{"ok.bin", "clf.pkl", "README.md", "main.go", "weight.bin", "Manifest.json", "AGENTS.md"} {
		if strings.Contains(stdout, not) {
			t.Errorf("the table lists %s:\n%s", not, stdout)
		}
	}
	if n := strings.Count(stdout, "CG-SC-011"); n != 4 {
		t.Errorf("%d findings, want 4:\n%s", n, stdout)
	}
}

// The same finding in every output, and a low one passes `cigua ci`.
func TestUnreadFilesInEveryOutput(t *testing.T) {
	tree, plugins := unreadTree(t), unreadPlugins(t)
	if code, out := runCLI(t, "ci", tree, "--plugins", plugins, "--sarif", ""); code != 0 || !strings.Contains(out, "RESULT: PASS") || !strings.Contains(out, "CG-SC-011") {
		t.Errorf("ci: exit %d\n%s", code, out)
	}
	_, sarifOut, _ := runCLISplit(t, "scan", tree, "--plugins", plugins, "--format", "sarif")
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarifOut), &log); err != nil {
		t.Fatalf("%v\n%s", err, sarifOut)
	}
	n := 0
	for _, r := range log.Runs[0].Results {
		if r.RuleID == "CG-SC-011" {
			n++
		}
	}
	if n != 4 {
		t.Errorf("SARIF has %d results of CG-SC-011, want 4\n%s", n, sarifOut)
	}
	_, ocsf, _ := runCLISplit(t, "scan", tree, "--plugins", plugins, "--format", "ocsf")
	if n := strings.Count(ocsf, "CG-SC-011"); n < 4 {
		t.Errorf("OCSF names CG-SC-011 %d times\n%s", n, ocsf)
	}
}

// The strict example profile raises the finding and fails the scan, and says
// why; the default profile does not.
func TestStrictProfileFailsOnUnreadFiles(t *testing.T) {
	tree, plugins := unreadTree(t), unreadPlugins(t)
	strict := filepath.Join("..", "..", "examples", "profiles", "strict.yaml")
	code, stdout, stderr := runCLISplit(t, "scan", tree, "--plugins", plugins, "--profile", strict)
	if code != 1 || !strings.Contains(stderr, "Gate FAILED") || !strings.Contains(stderr, "medium CG-SC-011 at ") {
		t.Errorf("strict: exit %d\n%s%s", code, stdout, stderr)
	}
	if code, out := runCLI(t, "scan", tree, "--plugins", plugins, "--profile", filepath.Join("..", "..", "examples", "profiles", "default.yaml")); code != 0 {
		t.Errorf("default profile: exit %d\n%s", code, out)
	}
	// What the profile accepts, it can take out: the finding stays in the output.
	dir := t.TempDir()
	accept := filepath.Join(dir, "p.yaml")
	if err := os.WriteFile(accept, []byte("apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: accept}\nspec:\n  failOn: medium\n  detections: [{id: CG-SC-011, severity: high, action: flag}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, "scan", tree, "--plugins", plugins, "--profile", accept); code != 0 || !strings.Contains(out, "CG-SC-011") || !strings.Contains(out, "rule flag") {
		t.Errorf("flag: exit %d\n%s", code, out)
	}
}

// A scan that read everything says nothing more, and a folder that is a
// scan of something other than files is not asked.
func TestNothingUnreadNothingSaid(t *testing.T) {
	tree := writeTree(t, map[string]string{"AGENTS.md": "# Agents\n", "clf.pkl": "\x80\x04N.", "notes.txt": "x"})
	if code, out := runCLI(t, "scan", tree, "--plugins", unreadPlugins(t)); code != 0 || !strings.Contains(out, "No findings.") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// A scanner that states nothing reads nothing: the pickle files are listed
// with it, since no scanner of the scan reads them.
func TestAScannerThatClaimsNothingReadsNothing(t *testing.T) {
	tree := writeTree(t, map[string]string{"clf.pkl": "\x80\x04N."})
	dir := t.TempDir()
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: mine, kind: Scanner, command: [\"true\"]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runCLI(t, "scan", tree, "--plugins", plugins)
	if code != 0 || !strings.Contains(out, "Python pickle file not read") {
		t.Errorf("exit %d\n%s", code, out)
	}
	// It states what it reads in the plugins file.
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: mine, kind: Scanner, command: [\"true\"], reads: [{extensions: [.pkl]}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, "scan", tree, "--plugins", plugins); code != 0 || !strings.Contains(out, "No findings.") {
		t.Errorf("with reads: exit %d\n%s", code, out)
	}
}
