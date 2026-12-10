package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestAttestThenAdmit is the CI pre-check of ADR-0005 end to end: attest a
// file with `cigua attest scan`, then `cigua admit` it. Before B395 every
// artifact got a DENY with no reason, even with every attestation verified.
func TestAttestThenAdmit(t *testing.T) {
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true(1) to stand in for a scanner")
	}
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A scanner that reports nothing: the scan passes.
	plugins := file("plugins.yaml", "plugins:\n  - {name: clean, kind: Scanner, command: [\""+truePath+"\"]}\n")
	model, swapped := file("model.bin", "weights"), file("other.bin", "other weights")
	key, stranger := filepath.Join(dir, "signer"), filepath.Join(dir, "stranger")
	for _, k := range []string{key, stranger} {
		if code, out := runCLI(t, "keygen", "--out", k); code != 0 {
			t.Fatal(out)
		}
	}
	att := filepath.Join(dir, "scan.json")
	if code, out := runCLI(t, "attest", "scan", model, "--plugins", plugins, "--key", key+".key", "-o", att); code != 0 {
		t.Fatalf("attest: exit %d\n%s", code, out)
	}
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"attested and required", []string{"--file", model, "--key", key + ".pub", "--require", "scan"}, 0, "ALLOW sha256:"},
		{"a required attestation is missing", []string{"--file", model, "--key", key + ".pub", "--require", "scan", "--require", "oms"}, 1,
			"missing required attestation https://model_signing/signature/v1.0"},
		{"nothing required", []string{"--file", model, "--key", key + ".pub"}, 1, "no attestation is required"},
		{"another file", []string{"--file", swapped, "--key", key + ".pub", "--require", "scan"}, 1, "subject does not match"},
		{"an untrusted key", []string{"--file", model, "--key", stranger + ".pub", "--require", "scan"}, 1, "attestation 0: signature:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out := runCLI(t, append([]string{"admit", "--attestation", att}, c.args...)...)
			if code != c.code || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want %d with %q\n%s", code, c.code, c.want, out)
			}
		})
	}
}
