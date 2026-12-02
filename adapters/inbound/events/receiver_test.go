package events

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
	"github.com/thureon/thureon/core/ports/fakes"
)

func TestReceiver(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "TH-SC-001", Title: "Pickle", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2002}})
	pub := &fakes.Publisher{}
	scans := &fakes.Scanners{Refs: []ports.ScannerRef{{Name: "pickle"}}, Results: map[string][]domain.Finding{"pickle": {{DetectionID: "TH-SC-001"}}}}
	sa := &app.ScanArtifact{Scanners: scans, Publisher: pub, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{},
		Policy: &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleCIGate: func(map[string]any) domain.Decision { return domain.Decision{} }}}}
	rc := &Receiver{Scan: sa, Publisher: pub, Catalog: cat, IDs: &fakes.IDGen{}}
	srv := httptest.NewServer(rc)
	defer srv.Close()

	// Binary mode scan request.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL, bytes.NewBufferString(`{"kind":"model","ref":"oci://reg/m@sha256:aa"}`))
	req.Header.Set("Ce-Type", TypeScanRequested)
	req.Header.Set("Ce-Id", "1")
	req.Header.Set("Ce-Source", "test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("scan request: %v %v", err, resp.StatusCode)
	}
	// Structured mode scanner output.
	resp, err = http.Post(srv.URL, "application/cloudevents+json", bytes.NewBufferString(
		`{"specversion":"1.0","id":"2","type":"`+TypeScannerOutput+`","source":"thureon/scanner/modelscan","data":{"detection_id":"TH-SC-001","message":"os.system","location":"m.pkl"}}`))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("scanner output: %v %v", err, resp.StatusCode)
	}
	if len(pub.Findings) != 2 || pub.Findings[1].Source != "modelscan" || pub.Findings[1].Severity != domain.SeverityCritical {
		t.Fatalf("unexpected published findings %+v", pub.Findings)
	}
	resp, _ = http.Post(srv.URL, "application/json", bytes.NewBufferString(`{}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatal("unknown event type must be rejected")
	}
}
