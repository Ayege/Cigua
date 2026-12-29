package ocsf

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestDecodeRoundTrip(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004, OWASPLLM: []string{"LLM01:2025"}, OWASPLLM2026: []string{"LLM01:2026"}, ATLAS: []string{"AML.T0051.000"}},
		{ID: "CG-SC-001", Title: "Pickle", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2002},
		{ID: "CG-POS-001", Title: "Posture", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2003},
	})
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	for _, f := range []domain.Finding{
		{ID: "a", DetectionID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, Severity: domain.SeverityHigh, Score: 0.93,
			Source: "ml", Message: "override", Evidence: "ignore prev…", Action: domain.ActionBlock, Time: at,
			Resource:   domain.Resource{Kind: "content", Name: "PROMPT", Location: "chat"},
			Attributes: map[string]string{"spiffe_id": "spiffe://a/b", "tool": "x", "control": "detector"}},
		{ID: "b", DetectionID: "CG-SC-001", Title: "Pickle", Category: domain.CategorySupplyChain, Severity: domain.SeverityCritical,
			Source: "pickle", Message: "os.system", Remediation: "remove it", Evidence: "os.system", Action: domain.ActionBlock, Time: at,
			Resource: domain.Resource{Kind: "file", Name: "m.pkl", Location: "models/m.pkl", Line: 3, Digest: "sha256:ab"}, Attributes: map[string]string{}},
		{ID: "c", DetectionID: "CG-POS-001", Title: "Posture", Category: domain.CategoryPosture, Severity: domain.SeverityHigh,
			Source: "posture", Message: "exposed", Remediation: "add auth", Action: domain.ActionFlag, Time: at, Attributes: map[string]string{}},
	} {
		b, err := json.Marshal(FindingEvent(f, cat, Product{Name: "Cigua"}, "cigua/guard"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeCloudEvent(b)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, f) {
			t.Fatalf("round trip:\n got %+v\nwant %+v", got, f)
		}
	}
	if _, err := Decode([]byte(`{"finding_info":{}}`)); err == nil {
		t.Fatal("an event without a detection id is refused")
	}
	if _, err := Decode([]byte(`nope`)); err == nil {
		t.Fatal("bad JSON is refused")
	}
}
