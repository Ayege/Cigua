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
		".bin (PyTorch or raw weights) file not read: its content is not a pickle, an archive or a",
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

// The pickle of baseline_test.go as the zstd and compress tools write it
// (pandas.read_pickle opens the first by its .zst), as bytes that are never
// loaded.
const (
	zstdFrame  = "\x28\xb5\x2f\xfd\x24\x08\x41\x00\x00" + evilPickle
	compressed = "\x1f\x9d\x90" + evilPickle
)

// A pickle in a compression that no scanner opens is neither read nor
// clean: the scan lists it as not read, the scanner reports it, and the strict
// profile fails on the listing alone.
func TestCompressedPicklesNoScannerOpens(t *testing.T) {
	plugins := unreadPlugins(t)
	for name, body := range map[string]string{"evil.pkl.zst": zstdFrame, "evil.bin.zst": zstdFrame, "evil.pkl.Z": compressed} {
		tree := writeTree(t, map[string]string{name: body})
		code, stdout, stderr := runCLISplit(t, "scan", tree, "--plugins", plugins)
		if !strings.Contains(stdout, "CG-SC-011") || !strings.Contains(stdout, "which no scanner opens") || code != 1 {
			t.Errorf("%s: exit %d\n%s%s", name, code, stdout, stderr)
		}
		if !strings.Contains(stdout, "archive format is not read") {
			t.Errorf("%s: the scanner does not report it:\n%s", name, stdout)
		}
		// With the scanner's own report taken out, the listing fails the strict profile.
		strict := filepath.Join(t.TempDir(), "p.yaml")
		spec := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: s}\nspec:\n  failOn: medium\n  detections: [{id: CG-SC-001, action: flag}, {id: CG-SC-011, severity: medium}]\n"
		if err := os.WriteFile(strict, []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out := runCLI(t, "scan", tree, "--plugins", plugins, "--profile", strict); code != 1 || !strings.Contains(out, "medium CG-SC-011") {
			t.Errorf("%s under the strict rule: exit %d\n%s", name, code, out)
		}
	}
}

// A model that the scanner does not open stays listed when it is a core
// extension or sits behind a link, and a file the scanner opens under another
// name is not.
func TestUnreadFilesBehindNamesAndLinks(t *testing.T) {
	plugins := unreadPlugins(t)
	outside := writeTree(t, map[string]string{"models/evil.pkl": evilPickle, "m.tflite": "TFL3"})
	tree := writeTree(t, map[string]string{
		"tf1.ckpt":       "\x00\x01 a raw TensorFlow 1 checkpoint",
		"renamed.tflite": "\x80\x04N.",
		"zip.tflite":     "PK\x05\x06" + strings.Repeat("\x00", 18), // an empty zip
	})
	for target, name := range map[string]string{filepath.Join(outside, "models"): "models", filepath.Join(outside, "m.tflite"): "weights"} {
		if err := os.Symlink(target, filepath.Join(tree, name)); err != nil {
			t.Skip(err)
		}
	}
	strict := filepath.Join("..", "..", "examples", "profiles", "strict.yaml")
	code, stdout, stderr := runCLISplit(t, "scan", tree, "--plugins", plugins, "--profile", strict)
	if code != 1 {
		t.Errorf("exit %d\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{"tf1.ckpt", "its content is not a pickle", "models ", "symbolic link to a folder", "weights ", "it is a symbolic link"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the table does not say %q:\n%s", want, stdout)
		}
	}
	for _, not := range []string{"renamed.tflite", "zip.tflite"} {
		if strings.Contains(stdout, not) {
			t.Errorf("the table lists %s:\n%s", not, stdout)
		}
	}
	// A plain TensorFlow 1 checkpoint is no longer "No findings".
	solo := writeTree(t, map[string]string{"tf1.ckpt": "\x00\x01 a raw TensorFlow 1 checkpoint"})
	if _, out := runCLI(t, "scan", solo, "--plugins", plugins, "--profile", strict); strings.Contains(out, "No findings.") {
		t.Errorf("tf1.ckpt: %s", out)
	}
}

// A python3 older than 3.10 is refused before the pickle scanner starts, with
// a plain message, and the model files it would have read are listed as
// unread, as for a machine without python3; the gate fails closed.
func TestAnOldPythonListsTheModelFilesLeftUnchecked(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("shell scripts")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte("#!/bin/sh\necho 'Python 3.9.6'\nexit 0\n"), 0o700); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/usr/bin"+string(os.PathListSeparator)+"/bin")
	dir := t.TempDir()
	pickle := filepath.Join(dir, "cigua-pickle-scanner")
	if err := os.WriteFile(pickle, []byte("#!/usr/bin/env python3\n"), 0o700); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(fmt.Sprintf("plugins:\n  - {name: pickle, kind: Scanner, command: [%q]}\n", pickle)), 0o600); err != nil {
		t.Fatal(err)
	}
	tree := writeTree(t, map[string]string{"clf.pkl": "\x80\x04N.", "AGENTS.md": "# Agents\n"})
	code, out := runCLI(t, "scan", tree, "--plugins", plugins)
	for _, want := range []string{"python3 is Python 3.9.6", "needs Python 3.10 or later", "Fix: install Python 3.10 or later",
		"clf.pkl", "a scanner that reads it failed (pickle)"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if code != 1 || strings.Contains(out, "SyntaxError") || strings.Contains(out, "exit status") {
		t.Errorf("exit %d\n%s", code, out)
	}
}
