package ocsf

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

var updateSIEMEvents = flag.Bool("update", false, "rewrite golden files")

// siemEventsFile holds CloudEvents as the sink publisher posts them.
// hack/e2e/siem.sh sends them through the SIEM collector and checks what the
// Security Lake pipeline writes against OCSF 1.3.
const siemEventsFile = "../../../deploy/otel/siem/testdata/finding-events.jsonl"

func siemEvents(t *testing.T) []byte {
	t.Helper()
	entry := func(id domain.DetectionID, class int) domain.CatalogEntry {
		return domain.CatalogEntry{
			ID: id, Title: "Example detection", Category: "prompt_injection",
			DefaultSeverity: domain.SeverityHigh, OCSFClass: class,
			OWASPLLM: []string{"LLM01:2025"}, OWASPLLM2026: []string{"LLM01:2026"},
			OWASPAgentic: []string{"ASI01"}, ATLAS: []string{"AML.T0051"}, ATLASVersion: "2026.11",
		}
	}
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		entry("EX-DET-001", ClassDetectionFinding),
		entry("EX-VULN-001", ClassVulnerabilityFinding),
		entry("EX-COMP-001", ClassComplianceFinding),
	})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC)
	full := func(id string, det domain.DetectionID, sev domain.Severity, a domain.Action) domain.Finding {
		return domain.Finding{
			ID: id, DetectionID: det, Title: "Example detection", Category: "prompt_injection",
			Severity: sev, Score: 0.87, Source: "builtin/example", Action: a, Time: at,
			Message: "example message", Evidence: "example excerpt", Remediation: "example remediation",
			Resource:   domain.Resource{Kind: "file", Name: "SKILL.md", Location: "skills/a/SKILL.md", Line: 3, Digest: "sha256:00"},
			Attributes: map[string]string{"tool": "shell", "tenant": "example", "empty": ""},
		}
	}
	findings := []domain.Finding{
		full("allow", "EX-DET-001", domain.SeverityInfo, domain.ActionAllow),
		full("flag", "EX-DET-001", domain.SeverityLow, domain.ActionFlag),
		full("redact", "EX-DET-001", domain.SeverityMedium, domain.ActionRedact),
		full("approval", "EX-DET-001", domain.SeverityHigh, domain.ActionRequireApproval),
		full("block", "EX-DET-001", domain.SeverityCritical, domain.ActionBlock),
		{ID: "minimal", DetectionID: "EX-NONE-001", Time: at},
		// Not Detection Findings: the pipeline must drop them.
		full("vulnerability", "EX-VULN-001", domain.SeverityHigh, domain.ActionFlag),
		full("compliance", "EX-COMP-001", domain.SeverityHigh, domain.ActionFlag),
	}
	events := make([]map[string]any, 0, len(findings)+1)
	for _, f := range findings {
		events = append(events, FindingEvent(f, cat, Product{Name: "Cigua", Vendor: "Cigua", Version: "1.0.0"}, "cigua/guard"))
	}
	// A decision, even one that claims the class, is not a finding.
	events = append(events, CloudEvent("decision", "cigua/guard", TypeDecision, at,
		map[string]any{"class_name": ClassName(ClassDetectionFinding)}))
	var out bytes.Buffer
	for _, e := range events {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(append(b, '\n'))
	}
	return out.Bytes()
}

// A change to what the presenter emits must reach the file the collector is
// checked with: run `go test ./adapters/present/ocsf -update`, then
// hack/e2e/siem.sh.
func TestSIEMEventsFileIsWhatThePresenterEmits(t *testing.T) {
	got := siemEvents(t)
	if *updateSIEMEvents {
		if err := os.WriteFile(siemEventsFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(siemEventsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is stale: run `go test ./adapters/present/ocsf -update`, then hack/e2e/siem.sh", siemEventsFile)
	}
}
