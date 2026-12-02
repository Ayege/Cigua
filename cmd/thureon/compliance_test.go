package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/thureon/thureon/adapters/inbound/cli"
	"github.com/thureon/thureon/adapters/present/oscal"
	"github.com/thureon/thureon/catalog"
)

func runCLI(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	return newApp().Run(context.Background(), env, args), out.String()
}

// Phase 20 exit criterion, in process: a signed, schema-valid OSCAL bundle;
// every control has evidence or a named gap; a tampered report fails.
func TestComplianceReportSignedAndVerified(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if code, out := runCLI(t, "keygen", "--out", key); code != 0 {
		t.Fatal(out)
	}
	audit := filepath.Join(dir, "audit")
	for _, a := range []string{"approve", "deny"} {
		if code, out := runCLI(t, "audit", "append", "--log", audit, "--actor", "alice", "--action", a, "--subject", "refund"); code != 0 {
			t.Fatal(out)
		}
	}
	if code, out := runCLI(t, "audit", "checkpoint", "--log", audit, "--key", key+".key"); code != 0 {
		t.Fatal(out)
	}
	rep := filepath.Join(dir, "report")
	code, out := runCLI(t, "compliance", "report", "--framework", "eu-ai-act",
		"--register", "../../examples/compliance/register.yaml", "--config", "../../examples/guard/config",
		"--plugins", "../../examples/guard/plugins.yaml", "--plugin-index", "../../plugins/index.yaml",
		"--bench", "../../bench/scorecards", "--audit", audit, "--audit-key", key+".pub",
		"--key", key+".key", "-o", rep)
	if code != 0 {
		t.Fatalf("report: exit %d\n%s", code, out)
	}
	doc, err := os.ReadFile(filepath.Join(rep, reportFile))
	if err != nil {
		t.Fatal(err)
	}
	if errs, err := oscal.Validate(doc); err != nil || len(errs) > 0 {
		t.Fatalf("OSCAL invalid: %v %v", err, errs)
	}
	md, _ := os.ReadFile(filepath.Join(rep, reportMDFile))
	for _, want := range []string{"accuracy_robustness", "not-applicable", "Art. 12"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("report.md missing %q", want)
		}
	}
	// Art. 12 (record-keeping) has evidence from the verified audit log.
	if !regexp.MustCompile(`eu-ai-act-art-12 \| Art\. 12 [^|]*\| evidence`).Match(md) {
		t.Errorf("Art. 12 should have audit evidence:\n%s", md)
	}
	if regexp.MustCompile(`(?i)compliant`).Match(append(doc, md...)) {
		t.Fatal("no output may claim conformity")
	}
	if code, out := runCLI(t, "compliance", "verify", rep, "--key", key+".pub"); code != 0 {
		t.Fatalf("verify: %s", out)
	}
	if err := os.WriteFile(filepath.Join(rep, reportFile), bytes.Replace(doc, []byte(`"gap"`), []byte(`"evidence"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI(t, "compliance", "verify", rep, "--key", key+".pub"); code != 1 || !strings.Contains(out, "modified") {
		t.Fatalf("tampered report must fail verification: %d %s", code, out)
	}
	if code, _ := runCLI(t, "compliance", "report", "--framework", "nope"); code != 2 {
		t.Fatal("unknown framework must be a usage error")
	}
}

func TestAuditCLIDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	runCLI(t, "keygen", "--out", key)
	log := filepath.Join(dir, "log")
	for _, a := range []string{"approve", "deny", "approve"} {
		runCLI(t, "audit", "append", "--log", log, "--actor", "alice", "--action", a, "--detail", "amount=5")
	}
	runCLI(t, "audit", "checkpoint", "--log", log, "--key", key+".key")
	if code, out := runCLI(t, "audit", "verify", "--log", log, "--key", key+".pub"); code != 0 || !strings.Contains(out, "OK") {
		t.Fatalf("clean log: %d %s", code, out)
	}
	p := filepath.Join(log, "entries.jsonl")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, bytes.Replace(b, []byte(`"amount":"5"`), []byte(`"amount":"5000"`), 1), 0o600)
	if code, out := runCLI(t, "audit", "verify", "--log", log, "--key", key+".pub"); code != 1 || !strings.Contains(out, "modified") {
		t.Fatalf("tampered log must fail: %d %s", code, out)
	}
}

func TestComplianceCards(t *testing.T) {
	out := filepath.Join(t.TempDir(), "cards")
	code, o := runCLI(t, "compliance", "cards", "--register", "../../examples/compliance/register.yaml",
		"--bench", "../../bench/scorecards", "--plugin-index", "../../plugins/index.yaml", "-o", out)
	if code != 0 {
		t.Fatal(o)
	}
	md, err := os.ReadFile(filepath.Join(out, "support-bot.md"))
	if err != nil || !strings.Contains(string(md), "customer-support-ml") || !strings.Contains(string(md), "TH-POS-017") {
		t.Fatalf("card: %v\n%s", err, md)
	}
	if _, err := os.Stat(filepath.Join(out, "code-review-agent.json")); err != nil {
		t.Fatal(err)
	}
	if code, _ := runCLI(t, "compliance", "frameworks", "--controls"); code != 0 {
		t.Fatal("frameworks")
	}
}
