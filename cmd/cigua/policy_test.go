package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// customGate is a custom CI rule: every finding fails the gate.
const customGate = `package cigua.custom

import rego.v1

violations contains {"message": "house rule"} if {
	some f in input.findings
	f.detection_id != ""
}
`

// TestPolicySignAndVerify (ADR-0045): `cigua policy sign` writes
// bundle.dsse; `cigua policy verify` passes on the signed directory and
// fails, naming the file, after one byte changes or a file is added.
func TestPolicySignAndVerify(t *testing.T) {
	tmp := t.TempDir()
	key := filepath.Join(tmp, "policy")
	if code, out := runCLI(t, "keygen", "--out", key); code != 0 {
		t.Fatal(out)
	}
	dir := filepath.Join(tmp, "custom")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rule := filepath.Join(dir, "gate.rego")
	if err := os.WriteFile(rule, []byte(customGate), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, "policy", "sign", dir, "--key", key+".key"); code != 0 || !strings.Contains(out, "signed "+dir+" (1 files") {
		t.Fatalf("sign: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "bundle.dsse")); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, "policy", "verify", dir, "--key", key+".pub"); code != 0 || !strings.HasPrefix(out, "OK "+dir) {
		t.Fatalf("verify: %d %s", code, out)
	}
	// Re-signing replaces the envelope; the envelope never lists itself.
	if code, out := runCLI(t, "policy", "sign", dir, "--key", key+".key"); code != 0 || !strings.Contains(out, "(1 files") {
		t.Fatalf("re-sign: %d %s", code, out)
	}
	// A scan with the signed directory and its key loads it, without a warning.
	if code, out := runCLI(t, "scan", "--no-fail", "--policy-dir", dir, "--policy-key", key+".pub", tmp); code != 0 || strings.Contains(out, "CG-POS-027") {
		t.Fatalf("scan with a signed dir: %d %s", code, out)
	}
	if err := os.WriteFile(rule, []byte(strings.Replace(customGate, "house", "House", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, "policy", "verify", dir, "--key", key+".pub"); code != 1 || !strings.Contains(out, "changed: gate.rego") {
		t.Fatalf("verify after a change: %d %s", code, out)
	}
	if code, out := runCLI(t, "scan", "--no-fail", "--policy-dir", dir, "--policy-key", key+".pub", tmp); code != 2 || !strings.Contains(out, "changed: gate.rego") {
		t.Fatalf("scan with a changed dir: %d %s", code, out)
	}
}

// TestPolicyDirNeedsSignatureOrFlag: an unsigned --policy-dir stops a scan
// unless --allow-unsigned-policy, which prints the coverage gap.
func TestPolicyDirNeedsSignatureOrFlag(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "custom")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gate.rego"), []byte(customGate), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, "scan", "--no-fail", "--policy-dir", dir, tmp); code != 2 || !strings.Contains(out, "--allow-unsigned-policy") {
		t.Fatalf("unsigned dir without the flag: %d %s", code, out)
	}
	code, out := runCLI(t, "scan", "--no-fail", "--allow-unsigned-policy", "--policy-dir", dir, tmp)
	if code != 0 || !strings.Contains(out, "WARNING: policy directory "+dir+" runs without a verified signature (no bundle.dsse; --allow-unsigned-policy) (CG-POS-027)") {
		t.Fatalf("unsigned dir with the flag: %d %s", code, out)
	}
	if code, out := runCLI(t, "policy", "verify", dir, "--key", filepath.Join(tmp, "none.pub")); code != 2 {
		t.Fatalf("verify with a missing key file: %d %s", code, out)
	}
}
