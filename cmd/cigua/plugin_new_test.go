package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPluginNewScaffoldsAWorkingLayout(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	sdk := filepath.Join("..", "..", "sdk", "python")
	code, out := runCLI(t, "plugin", "new", "acme-token-detector", "--detection", "CG-DLP-002", "--dir", dir, "--sdk", sdk)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	want := map[string][]string{
		"pyproject.toml":         {`name = "acme-token-detector"`, `cigua-sdk = { path = "`, `editable = true }`, `pythonpath = ["."]`},
		"detector.py":            {"class AcmeTokenDetector(Detector):", `detection_ids = ["CG-DLP-002"]`, "Secret or credential detected"},
		"tests/test_detector.py": {"from detector import AcmeTokenDetector", `== ["CG-DLP-002"]`},
		"README.md":              {"# acme-token-detector", "cigua plugin verify --endpoint 127.0.0.1:50061"},
	}
	for f, needles := range want {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatalf("%s not written: %v", f, err)
		}
		for _, n := range needles {
			if !strings.Contains(string(b), n) {
				t.Errorf("%s lacks %q", f, n)
			}
		}
		if strings.Contains(string(b), "{{") || strings.Contains(string(b), "<no value>") {
			t.Errorf("%s has an unfilled template field", f)
		}
	}
}

func TestPluginNewRefusesBadInput(t *testing.T) {
	base := t.TempDir()
	cases := map[string][]string{
		"not in the catalog":      {"plugin", "new", "acme", "--detection", "CG-NOPE-1", "--dir", filepath.Join(base, "a")},
		"use lowercase letters":   {"plugin", "new", "Bad_Name", "--detection", "CG-DLP-002", "--dir", filepath.Join(base, "b")},
		"usage: cigua plugin new": {"plugin", "new", "acme"},
	}
	for want, args := range cases {
		if code, out := runCLI(t, args...); code != 2 || !strings.Contains(out, want) {
			t.Errorf("%v: exit %d, output %q; want exit 2 and %q", args, code, out, want)
		}
	}
	full := filepath.Join(base, "full")
	_ = os.MkdirAll(full, 0o755)
	_ = os.WriteFile(filepath.Join(full, "keep.txt"), []byte("x"), 0o644)
	if code, out := runCLI(t, "plugin", "new", "acme", "--detection", "CG-DLP-002", "--dir", full); code != 2 || !strings.Contains(out, "not empty") {
		t.Errorf("non-empty dir: exit %d, %q", code, out)
	}
}

func TestClassName(t *testing.T) {
	for in, want := range map[string]string{"acme-token-detector": "AcmeTokenDetector", "pii": "Pii", "x2-scan": "X2Scan"} {
		if got := className(in); got != want {
			t.Errorf("className(%q) = %q, want %q", in, got, want)
		}
	}
}
