package events

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// decisionLog collects stored decision events.
type decisionLog struct {
	mu     sync.Mutex
	events []domain.DecisionEvent
}

func (d *decisionLog) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, es...)
	return nil
}

// FuzzReceive posts arbitrary CloudEvents to the worker's receiver (B263):
// the body, its content type (structured or binary mode) and the Ce-Type and
// Ce-Source headers come from the broker, so from any sender that can
// publish to it. The receiver must not panic, must answer 202 or 400 (the
// fakes never fail, so a 500 is a malformed event the broker would retry),
// and everything it stores or publishes must already be capped (B174). The
// seed corpus in testdata/fuzz/FuzzReceive holds one event of each type in
// both modes.
func FuzzReceive(f *testing.F) {
	cat, err := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-SC-001", Title: "Pickle", Category: domain.CategorySupplyChain,
		DefaultSeverity: domain.SeverityCritical, OCSFClass: 2002}})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, contentType, ceType, ceSource string, body []byte) {
		pub, found, decided := &fakes.Publisher{}, &fakes.Publisher{}, &decisionLog{}
		scan := &app.ScanArtifact{Scanners: &fakes.Scanners{}, Publisher: pub, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)},
			IDs: &fakes.IDGen{}, Policy: &fakes.Policy{}}
		rc := &Receiver{Scan: scan, Publisher: pub, Catalog: cat, IDs: &fakes.IDGen{}, MaxBody: 1 << 20, Findings: found, Decisions: decided}
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Ce-Type", ceType)
		req.Header.Set("Ce-Source", ceSource)
		rec := httptest.NewRecorder()
		rc.ServeHTTP(rec, req)
		switch rec.Code {
		case http.StatusAccepted, http.StatusBadRequest:
		default:
			t.Fatalf("status %d for %q %q: %s", rec.Code, contentType, ceType, rec.Body.String())
		}
		for _, fs := range [][]domain.Finding{pub.Findings, found.Findings} {
			for _, f := range fs {
				if !reflect.DeepEqual(f, f.Capped()) {
					t.Fatalf("an uncapped finding was stored or published: %+v", f)
				}
			}
		}
		for _, d := range decided.events {
			if d.ID == "" || d.Time.IsZero() || !reflect.DeepEqual(d, d.Capped()) {
				t.Fatalf("a decision without an id or time, or uncapped, was stored: %+v", d)
			}
		}
	})
}
