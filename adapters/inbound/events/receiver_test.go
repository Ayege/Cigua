package events

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestReceiver(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-SC-001", Title: "Pickle", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2002}})
	pub := &fakes.Publisher{}
	scans := &fakes.Scanners{Refs: []ports.ScannerRef{{Name: "pickle"}}, Results: map[string][]domain.Finding{"pickle": {{DetectionID: "CG-SC-001"}}}}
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
		`{"specversion":"1.0","id":"2","type":"`+TypeScannerOutput+`","source":"cigua/scanner/modelscan","data":{"detection_id":"CG-SC-001","message":"os.system","location":"m.pkl"}}`))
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

// A malformed scan request or scanner output is a 400, as a malformed finding
// or decision is: a 5xx makes the broker retry bytes that cannot change
// (found with FuzzReceive, B263).
func TestMalformedEventsAreNotRetried(t *testing.T) {
	cat, _ := domain.NewCatalog(nil)
	sa := &app.ScanArtifact{Scanners: &fakes.Scanners{}, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}, Policy: &fakes.Policy{}}
	rc := &Receiver{Scan: sa, Publisher: &fakes.Publisher{}, Catalog: cat, IDs: &fakes.IDGen{}}
	for _, c := range []struct{ name, ceType, body string }{
		{"scan request that is not JSON", TypeScanRequested, `{"kind":`},
		{"scan request with a wrong field type", TypeScanRequested, `{"kind":1}`},
		{"scanner output that is not a finding", TypeScannerOutput, `[]`},
		{"scanner output without a detection id", TypeScannerOutput, `{"message":"x"}`},
	} {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(c.body))
		req.Header.Set("Ce-Type", c.ceType)
		rec := httptest.NewRecorder()
		rc.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", c.name, rec.Code)
		}
	}
}

type decisionSink struct {
	events []domain.DecisionEvent
	err    error
}

func (s *decisionSink) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	s.events = append(s.events, es...)
	return s.err
}

// A requested scan in which a scanner cannot start is not a clean scan
// (B519): the worker logs the scanner and its error and records a
// scan_failed decision for search and alert rules, and answers 202, since
// a retry would fail the same way and publish the other scanners' findings
// again. A decision that cannot be recorded is retried (500).
func TestScanFailureIsRecorded(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-scanner")
	scanners, err := pluginrt.NewProcessScanners([]pluginrt.PluginSpec{{Name: "broken", Kind: "Scanner", Command: []string{missing}}})
	if err != nil {
		t.Fatal(err)
	}
	cat, _ := domain.NewCatalog(nil)
	gate := func(in map[string]any) domain.Decision {
		var reasons []string
		for _, s := range in["failed_scanners"].([]any) {
			reasons = append(reasons, "scanner "+s.(string)+" failed")
		}
		return domain.Decision{Allowed: len(reasons) == 0, Reasons: reasons}
	}
	for _, c := range []struct {
		name     string
		storeErr error
		want     int
	}{
		{"recorded", nil, http.StatusAccepted},
		{"not recorded", errors.New("store down"), http.StatusInternalServerError},
	} {
		t.Run(c.name, func(t *testing.T) {
			decisions := &decisionSink{err: c.storeErr}
			var logs bytes.Buffer
			sa := &app.ScanArtifact{Scanners: scanners, Decisions: decisions, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{},
				Policy: &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleCIGate: gate}}}
			rc := &Receiver{Scan: sa, Catalog: cat, IDs: &fakes.IDGen{}, Log: slog.New(slog.NewJSONHandler(&logs, nil))}
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"kind":"model","ref":"https://u:s3cret@reg/m?X-Amz-Signature=s1g","profile":"strict"}`))
			req.Header.Set("Ce-Type", TypeScanRequested)
			rec := httptest.NewRecorder()
			rc.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Errorf("status %d, want %d", rec.Code, c.want)
			}
			if len(decisions.events) != 1 {
				t.Fatalf("decisions %+v, want one scan_failed", decisions.events)
			}
			d := decisions.events[0]
			if d.Kind != domain.KindScanFailed || d.Action != domain.ActionBlock || d.ID == "" || d.Time.IsZero() ||
				!slices.Equal(d.Reasons, []string{"scan of model https://reg/m did not complete", "scanner broken failed"}) {
				t.Errorf("decision %+v", d)
			}
			if strings.Contains(logs.String(), "s3cret") || strings.Contains(logs.String(), "s1g") {
				t.Errorf("log holds the credentials of the URL: %s", logs.String())
			}
			if !strings.Contains(logs.String(), `"broken":"scanner broken: `) || !strings.Contains(logs.String(), missing) {
				t.Errorf("log does not name the failed scanner and its error: %s", logs.String())
			}
		})
	}
}
