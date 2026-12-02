package present_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thureon/thureon/adapters/present/ocsf"
	"github.com/thureon/thureon/adapters/present/sarif"
	"github.com/thureon/thureon/adapters/present/table"
	"github.com/thureon/thureon/catalog"
	"github.com/thureon/thureon/core/domain"
)

var findings = []domain.Finding{
	{ID: "f1", DetectionID: "TH-SC-001", Title: "Unsafe deserialization", Severity: domain.SeverityCritical,
		Category: domain.CategorySupplyChain, Source: "pickle", Message: "os.system import",
		Resource: domain.Resource{Kind: "model", Location: "models/evil.pkl"}, Time: time.Unix(1700000000, 0)},
	{ID: "f2", DetectionID: "TH-PI-001", Title: "Prompt injection", Severity: domain.SeverityHigh, Score: 0.93,
		Action: domain.ActionBlock, Source: "promptguard", Resource: domain.Resource{Kind: "content", Location: "/v1/chat"}},
	{ID: "f3", DetectionID: "TH-POS-001", Severity: domain.SeverityHigh, Remediation: "add auth",
		Resource: domain.Resource{Kind: "endpoint", Location: "ns/vllm"}},
}

func TestOCSF(t *testing.T) {
	cat := catalog.Default()
	classes := []int{2002, 2004, 2003}
	for i, f := range findings {
		ev := ocsf.Event(f, cat, ocsf.DefaultProduct)
		if ev["class_uid"] != classes[i] || ev["type_uid"] != classes[i]*100+1 {
			t.Errorf("%s: class %v type %v", f.ID, ev["class_uid"], ev["type_uid"])
		}
		if ev["metadata"].(map[string]any)["version"] != "1.8.0" {
			t.Error("metadata.version must be the pinned OCSF version")
		}
	}
	det := ocsf.Event(findings[1], cat, ocsf.DefaultProduct)
	if det["disposition"] != "Blocked" || det["confidence_score"] != 93 || det["severity_id"] != 4 {
		t.Errorf("detection finding fields wrong: %v", det)
	}
	if det["unmapped"].(map[string]any)["owasp_llm"] == nil {
		t.Error("OWASP mapping missing")
	}
	ce := ocsf.FindingEvent(findings[0], cat, ocsf.DefaultProduct, "thureon/cli")
	if ce["specversion"] != "1.0" || ce["type"] != "dev.thureon.finding.v1" || !strings.HasSuffix(ce["dataschema"].(string), "vulnerability_finding") {
		t.Errorf("bad cloudevent %v", ce)
	}
	if _, err := json.Marshal(ce); err != nil {
		t.Fatal(err)
	}
}

func TestSARIF(t *testing.T) {
	b, err := sarif.Render(findings, catalog.Default(), "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs[0].Tool.Driver.Rules) != 3 || len(log.Runs[0].Results) != 3 || log.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected SARIF: %s", b)
	}
	empty, _ := sarif.Render(nil, catalog.Default(), "1")
	if !bytes.Contains(empty, []byte(`"results": []`)) {
		t.Fatal("empty SARIF must have an empty results array")
	}
}

func TestTable(t *testing.T) {
	var buf bytes.Buffer
	if err := table.Findings(&buf, findings); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "models/evil.pkl") || !strings.Contains(buf.String(), "SEVERITY") {
		t.Fatal(buf.String())
	}
}
