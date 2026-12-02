package proxy

import (
	"bytes"
	"compress/gzip"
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

// TestLocalGuardDecodesCompressedBodies is the T100 regression for the local
// guard: a gzip request is inspected decoded, and a gzip response too.
func TestLocalGuardDecodesCompressedBodies(t *testing.T) {
	upstreamCalls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzipBytes(`{"choices":[{"message":{"role":"assistant","content":"an attack in the reply"}}]}`))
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

	post := func(enc string, body []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", enc)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	if r := post("gzip", gzipBytes(`{"messages":[{"role":"user","content":"an attack"}]}`)); r.StatusCode != 403 || upstreamCalls != 0 {
		t.Fatalf("gzip attack must be blocked before upstream: %d (upstream calls %d)", r.StatusCode, upstreamCalls)
	}
	if r := post("br", []byte("opaque")); r.StatusCode != http.StatusUnsupportedMediaType || upstreamCalls != 0 {
		t.Fatalf("undecodable body must be refused: %d", r.StatusCode)
	}
	// Clean gzip request passes; the gzip response carries an attack and is blocked.
	if r := post("gzip", gzipBytes(`{"messages":[{"role":"user","content":"hello"}]}`)); r.StatusCode != 403 || upstreamCalls != 1 ||
		r.Header.Get("Content-Encoding") != "" {
		t.Fatalf("gzip response must be decoded and blocked: %d enc=%q", r.StatusCode, r.Header.Get("Content-Encoding"))
	}
}

func gzipBytes(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}
