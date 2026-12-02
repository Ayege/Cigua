package events

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/thureon/thureon/catalog"
	"github.com/thureon/thureon/core/domain"
)

func TestCloudEventsPublisherRetries(t *testing.T) {
	var calls atomic.Int32
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	p := &CloudEvents{Sink: srv.URL, Source: "thureon/test", Catalog: catalog.Default()}
	if err := p.Publish(context.Background(), domain.Finding{ID: "f1", DetectionID: "TH-PI-001", Severity: domain.SeverityHigh}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || got["type"] != "dev.thureon.finding.v1" || got["data"].(map[string]any)["class_uid"].(float64) != 2004 {
		t.Fatalf("calls=%d event=%v", calls.Load(), got)
	}
}
