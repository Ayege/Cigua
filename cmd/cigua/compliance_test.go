package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/present/oscal"
	"github.com/ayege/cigua/catalog"
)

// runCLI runs cigua with args and returns its exit code and its stdout and
// stderr together.
func runCLI(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	return runCLITo(&out, &out, args...), out.String()
}

// runCLISplit is runCLI with stdout and stderr apart.
func runCLISplit(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = runCLITo(&out, &errb, args...)
	return code, out.String(), errb.String()
}

func runCLITo(out, errw io.Writer, args ...string) int {
	env := &cli.Env{Out: out, Err: errw, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	return newApp().Run(context.Background(), env, args)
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

// A detector Cigua does not admit is no detection evidence (ADR-0079): a
// control whose ids only a rejected plugin checks is a gap, and the
// evidence names the plugin and why it is not counted, so an assessor sees
// that the deployment runs it.
func TestComplianceDoesNotCreditBringYourOwnDetectors(t *testing.T) {
	dir := t.TempDir()
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(`plugins:
  - {name: llamafirewall, kind: Detector, endpoint: "127.0.0.1:1", bringYourOwn: "accepted by legal"}
  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:2"}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "k")
	if code, out := runCLI(t, "keygen", "--out", key); code != 0 {
		t.Fatal(out)
	}
	rep := filepath.Join(dir, "report")
	if code, out := runCLI(t, "compliance", "report", "--framework", "owasp-llm-2025", "--plugins", plugins,
		"--plugin-index", "../../plugins/index.yaml", "--no-builtin-scanners", "--key", key+".key", "-o", rep); code != 0 {
		t.Fatalf("report: exit %d\n%s", code, out)
	}
	md, err := os.ReadFile(filepath.Join(rep, reportMDFile))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`owasp-llm-01 \| LLM01:2025 Prompt injection \| gap \| no detection evidence for [^|;]*CG-PI-001`).Match(md) {
		t.Errorf("CG-PI-001, which only the rejected llamafirewall checks, is credited:\n%s", md)
	}
	doc, err := os.ReadFile(filepath.Join(rep, reportFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(doc, []byte("not counted as Cigua's evidence (ADR-0079): llamafirewall (bring your own: rejected by the plugin index: Below the 7.0 bar")) {
		t.Errorf("the evidence does not name the plugin it leaves out:\n%s", doc)
	}
	if errs, err := oscal.Validate(doc); err != nil || len(errs) > 0 {
		t.Fatalf("OSCAL invalid: %v %v", err, errs)
	}
}

// The catalog and the compliance commands show the OWASP Top 10 for
// LLM Applications 2026 next to 2025, and ATLAS ids as of ATLAS 2026.11.
func TestCatalogShowsOWASP2026(t *testing.T) {
	code, out := runCLI(t, "catalog", "--json")
	if code != 0 {
		t.Fatal(out)
	}
	var entries []struct {
		ID       string   `json:"id"`
		OWASP    []string `json:"owasp_llm"`
		OWASP26  []string `json:"owasp_llm_2026"`
		ATLASIDs []string `json:"atlas"`
		ATLASVer string   `json:"atlas_version"`
	}
	if err := json.Unmarshal([]byte(out), &entries); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.ID == "CG-SPL-001" {
			found = true
			if !slices.Equal(e.OWASP, []string{"LLM07:2025"}) || !slices.Equal(e.OWASP26, []string{"LLM08:2026"}) || !slices.Equal(e.ATLASIDs, []string{"AML.T0085.003", "AML.T0056"}) || e.ATLASVer != "2026.11" {
				t.Errorf("CG-SPL-001 = %+v", e)
			}
		}
	}
	if !found {
		t.Fatal("CG-SPL-001 not listed")
	}
	if code, out := runCLI(t, "catalog"); code != 0 || !regexp.MustCompile(`CG-AG-002 .*\[LLM06:2025 LLM03:2026 ASI02 AML\.T0053\]`).MatchString(out) {
		t.Fatalf("catalog text output lacks the 2026 id: %s", out)
	}
	if code, out := runCLI(t, "compliance", "frameworks", "--controls"); code != 0 ||
		!regexp.MustCompile(`owasp-llm-2026 +OWASP Top 10 for LLM Applications +2026 +10 controls`).MatchString(out) ||
		!strings.Contains(out, "LLM08:2026 Hidden context exposure") || !strings.Contains(out, "AML.T0110.000 AI agent tool poisoning: definition and instructions") {
		t.Fatalf("frameworks: %s", out)
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if code, out := runCLI(t, "keygen", "--out", key); code != 0 {
		t.Fatal(out)
	}
	rep := filepath.Join(dir, "owasp-2026")
	if code, out := runCLI(t, "compliance", "report", "--framework", "owasp-llm-2026", "--config", "../../examples/guard/config",
		"--plugins", "../../examples/guard/plugins.yaml", "--plugin-index", "../../plugins/index.yaml",
		"--bench", "../../bench/scorecards", "--key", key+".key", "-o", rep); code != 0 {
		t.Fatalf("report: exit %d\n%s", code, out)
	}
	doc, err := os.ReadFile(filepath.Join(rep, reportFile))
	if err != nil {
		t.Fatal(err)
	}
	if errs, err := oscal.Validate(doc); err != nil || len(errs) > 0 {
		t.Fatalf("OSCAL invalid: %v %v", err, errs)
	}
	if !bytes.Contains(doc, []byte("owasp-llm-2026-08")) {
		t.Fatal("OSCAL report lacks the 2026 controls")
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
	if err != nil || !strings.Contains(string(md), "customer-support-ml") || !strings.Contains(string(md), "CG-POS-017") {
		t.Fatalf("card: %v\n%s", err, md)
	}
	if _, err := os.Stat(filepath.Join(out, "code-review-agent.json")); err != nil {
		t.Fatal(err)
	}
	if code, _ := runCLI(t, "compliance", "frameworks", "--controls"); code != 0 {
		t.Fatal("frameworks")
	}
}
