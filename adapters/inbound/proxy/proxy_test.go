package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
	"github.com/thureon/thureon/core/ports/fakes"
)

func TestLocalGuardBlocksAndForwards(t *testing.T) {
	var upstreamSaw string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamSaw = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer up.Close()
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "TH-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if strings.Contains(string(c.Body), "attack") {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "TH-PI-001", Score: 0.9}}}, nil
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		if len(in["detections"].([]any)) > 0 {
			return domain.Decision{Action: domain.ActionBlock, Extra: map[string]any{"fired": []any{"TH-PI-001"}}}
		}
		return domain.Decision{Action: domain.ActionAllow}
	}}}
	eng := &guard.Engine{Inspect: &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}
	u, _ := url.Parse(up.URL)
	srv := httptest.NewServer((&Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler())
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"an attack"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || !strings.Contains(string(b), "TH-PI-001") || upstreamSaw != "" {
		t.Fatalf("attack must be blocked before upstream: %d %s (upstream saw %q)", resp.StatusCode, b, upstreamSaw)
	}
	resp, err = http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"hello"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"ok"`) || !strings.Contains(upstreamSaw, "hello") || resp.Header.Get("X-Thureon-Action") != "allow" {
		t.Fatalf("clean request must pass: %d %s", resp.StatusCode, b)
	}
}
