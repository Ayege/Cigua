package oscal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	schema "github.com/ayege/cigua/contracts/oscal"
	"github.com/ayege/cigua/core/domain"
)

func sampleReport() domain.ComplianceReport {
	ev := []domain.Evidence{
		{Kind: domain.EvidenceDetection, Source: "plugins.yaml", Digest: "sha256:" + strings.Repeat("ab", 32), Covers: []domain.DetectionID{"CG-PI-001"}, Passed: true, Detail: "2 detectors cover 1 id"},
		{Kind: domain.EvidenceRedTeam, Source: "redteam-report.json", Passed: false, Detail: "risk 64 above the gate"},
		{Kind: domain.EvidenceAudit, Passed: true},
	}
	return domain.ComplianceReport{
		Framework: domain.Framework{ID: "eu-ai-act", Title: "EU Artificial Intelligence Act", Version: "Regulation (EU) 2024/1689", URL: "https://eur-lex.europa.eu/eli/reg/2024/1689/oj"},
		Generated: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), Scope: []string{"support-bot"}, Evidence: ev, Disclaimer: domain.ComplianceDisclaimer,
		Results: []domain.ControlResult{
			{Control: domain.Control{ID: "eu-ai-act-art-15", Ref: "Art. 15", Title: "Accuracy, robustness and cybersecurity"}, Status: domain.StatusGap, Evidence: ev[:2], Gaps: []string{"redteam: risk 64 above the gate"}},
			{Control: domain.Control{ID: "eu-ai-act-art-12", Ref: "Art. 12", Title: "Record-keeping"}, Status: domain.StatusEvidence, Evidence: ev[2:]},
			{Control: domain.Control{ID: "eu-ai-act-art-53", Ref: "Art. 53", Title: "GPAI providers"}, Status: domain.StatusNotApplicable, Reason: "no registered AI system is in risk tier gpai"},
		},
	}
}

func TestRenderValidatesAgainstTheVendoredSchema(t *testing.T) {
	b, err := Render(sampleReport(), "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	errs, err := Validate(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) > 0 {
		t.Fatalf("OSCAL output is invalid:\n%s", strings.Join(errs, "\n"))
	}
	if dir := os.Getenv("CIGUA_OSCAL_SAMPLE_DIR"); dir != "" { // for the Python cross-check in CI
		_ = os.WriteFile(filepath.Join(dir, "sample-assessment-results.json"), b, 0o600)
	}
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	res := doc["assessment-results"].(map[string]any)["results"].([]any)[0].(map[string]any)
	findings := res["findings"].([]any)
	if len(findings) != 2 {
		t.Fatalf("want 2 findings (not-applicable controls are excluded), got %d", len(findings))
	}
	sel := res["reviewed-controls"].(map[string]any)["control-selections"].([]any)[0].(map[string]any)
	if len(sel["exclude-controls"].([]any)) != 1 {
		t.Fatal("not-applicable control must be in exclude-controls")
	}
	if !strings.Contains(string(b), "SHA-256") || !strings.Contains(string(b), domain.ComplianceDisclaimer) {
		t.Fatal("evidence digests and the disclaimer must be in the document")
	}
}

// T121: no output says a system is compliant.
func TestNoConformityClaim(t *testing.T) {
	b, _ := Render(sampleReport(), "1.2.3")
	if regexp.MustCompile(`(?i)compliant|compliance achieved|certified`).Match(b) {
		t.Fatal("OSCAL output must never claim conformity")
	}
}

func TestValidateCatchesInvalidDocuments(t *testing.T) {
	b, _ := Render(sampleReport(), "1.2.3")
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	ar := doc["assessment-results"].(map[string]any)
	ar["uuid"] = "not-a-uuid"
	delete(ar["metadata"].(map[string]any), "oscal-version")
	ar["extra"] = true
	res := ar["results"].([]any)[0].(map[string]any)
	res["findings"].([]any)[0].(map[string]any)["target"].(map[string]any)["status"].(map[string]any)["state"] = "compliant"
	bad, _ := json.Marshal(doc)
	errs, err := Validate(bad)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"uuid", "oscal-version", `"extra"`, "state"} {
		if !strings.Contains(joined, want) {
			t.Errorf("validator missed %s:\n%s", want, joined)
		}
	}
}

func TestVendoredSchemaIsPinned(t *testing.T) {
	if !schema.Intact() {
		t.Fatal("contracts/oscal schema does not match the pinned SHA-256")
	}
	v, err := os.ReadFile("../../../contracts/VERSIONS")
	if err != nil || !strings.Contains(string(v), "OSCAL="+Version) {
		t.Fatalf("contracts/VERSIONS must pin OSCAL=%s", Version)
	}
}

// OSCAL 1.1.3 accepts version 4 and 5 UUIDs only, and FIPS 140-only mode
// refuses the SHA-1 of version 5 (B37). UUIDs are version 4 in layout, with
// bits from SHA-256, so a report stays reproducible.
func TestUUIDIsDeterministicV4FromSHA256(t *testing.T) {
	u := UUID("x")
	if u != UUID("x") || u == UUID("y") {
		t.Fatal("UUIDs must be deterministic and distinct")
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(u) {
		t.Fatalf("not a version 4 UUID: %s", u)
	}
	// Computed outside Go: SHA-256 of the namespace bytes and "x", first 16
	// bytes, version and variant bits set.
	if want := "ec2a5ced-8883-4f85-a1bb-afd6699f905d"; u != want {
		t.Fatalf("UUID(%q) = %s, want %s", "x", u, want)
	}
}
