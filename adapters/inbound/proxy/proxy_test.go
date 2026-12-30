package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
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
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if strings.Contains(string(c.Body), "attack") {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}}, nil
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		if len(in["detections"].([]any)) > 0 {
			return domain.Decision{Action: domain.ActionBlock, Extra: map[string]any{"fired": []any{"CG-PI-001"}}}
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
	if resp.StatusCode != 403 || !strings.Contains(string(b), "CG-PI-001") || upstreamSaw != "" {
		t.Fatalf("attack must be blocked before upstream: %d %s (upstream saw %q)", resp.StatusCode, b, upstreamSaw)
	}
	resp, err = http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"hello"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"ok"`) || !strings.Contains(upstreamSaw, "hello") || resp.Header.Get("X-Cigua-Action") != "allow" {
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
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if strings.Contains(string(c.Body), "attack") {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}}, nil
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		if len(in["detections"].([]any)) > 0 {
			return domain.Decision{Action: domain.ActionBlock, Extra: map[string]any{"fired": []any{"CG-PI-001"}}}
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

// TestLocalGuardWindowedStream: with streaming.mode=windowed the client gets
// the first window while the upstream is still streaming, and an attack later
// in the stream ends it with an error event (ADR-0031). This holds for SSE
// and, since the body's length is unknown, for a Bedrock event stream too
// and for an Ollama NDJSON stream.
func TestLocalGuardWindowedStream(t *testing.T) {
	sse := func(w string) string { return `data: {"choices":[{"delta":{"content":"` + w + `"}}]}` + "\n\n" }
	for _, c := range []struct {
		path, contentType, blocked string
		event                      func(string) string
		end                        string
	}{
		{"/v1/chat/completions", "text/event-stream", `"code":"blocked"`, sse, "data: [DONE]\n\n"},
		{"/model/m/converse-stream", "application/vnd.amazon.eventstream", "modelStreamErrorException", func(w string) string {
			return string(awsEvent("contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"`+w+`"}}`))
		}, ""},
		{"/api/chat", "application/x-ndjson", `{"error":"Blocked by Cigua`, func(w string) string {
			return `{"message":{"role":"assistant","content":"` + w + `"},"done":false}` + "\n"
		}, ""},
	} {
		t.Run(c.contentType, func(t *testing.T) {
			release := make(chan struct{})
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", c.contentType)
				_, _ = io.WriteString(w, c.event("hello there ")+c.event("my good friend ")+c.event("how are you "))
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-time.After(5 * time.Second):
				}
				_, _ = io.WriteString(w, c.event("an attack follows")+c.end)
			}))
			defer up.Close()
			eng := attackEngine()
			eng.Routes = windowed
			u, _ := url.Parse(up.URL)
			srv := httptest.NewServer((&Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler())
			defer srv.Close()

			resp, err := http.Post(srv.URL+c.path, "application/json", strings.NewReader(`{"stream":true,"messages":[{"role":"user","content":"hi"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			first := make([]byte, 4096)
			n, _ := resp.Body.Read(first)
			close(release)
			if !strings.Contains(string(first[:n]), "hello there") {
				t.Fatalf("first window not released early: %q", first[:n])
			}
			rest, _ := io.ReadAll(resp.Body)
			if strings.Contains(string(rest), "an attack") || !strings.Contains(string(rest), c.blocked) {
				t.Fatalf("attack must end the stream with an error event: %q", rest)
			}
		})
	}
}

// awsEvent encodes one AWS event-stream event message.
func awsEvent(kind, payload string) []byte {
	var h bytes.Buffer
	for _, kv := range [][2]string{{":message-type", "event"}, {":event-type", kind}} {
		h.WriteByte(byte(len(kv[0])))
		h.WriteString(kv[0])
		h.WriteByte(7) // string
		_ = binary.Write(&h, binary.BigEndian, uint16(len(kv[1])))
		h.WriteString(kv[1])
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(16+h.Len()+len(payload)))
	b = binary.BigEndian.AppendUint32(b, uint32(h.Len()))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	b = append(append(b, h.Bytes()...), payload...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// windowed is Engine.Routes with streams inspected in 64-byte windows.
func windowed(string) guard.Route {
	p := domain.DefaultProfile()
	p.Streaming = domain.StreamingPolicy{Mode: domain.StreamWindowed, WindowBytes: 64}
	return guard.Route{Profile: p}
}

// attackEngine blocks any text containing "attack".
func attackEngine() *guard.Engine {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if strings.Contains(string(c.Body), "attack") {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}}, nil
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		if len(in["detections"].([]any)) > 0 {
			return domain.Decision{Action: domain.ActionBlock, Extra: map[string]any{"fired": []any{"CG-PI-001"}}}
		}
		return domain.Decision{Action: domain.ActionAllow}
	}}}
	return &guard.Engine{Inspect: &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}
}

// The local guard refuses CONNECT and protocol upgrades with 403 and
// never contacts the upstream: httputil.ReverseProxy would otherwise splice
// an upgraded connection to the upstream uninspected.
func TestLocalGuardRefusesTunnels(t *testing.T) {
	upstreamCalls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { upstreamCalls++ }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h := (&Proxy{Engine: attackEngine(), Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler()

	connect := httptest.NewRequest(http.MethodConnect, "http://evil.example:443", nil)
	ws := httptest.NewRequest(http.MethodGet, "/v1/realtime", nil)
	ws.Header.Set("Connection", "Upgrade")
	ws.Header.Set("Upgrade", "websocket")
	h2c := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	h2c.Header.Set("Connection", "Upgrade, HTTP2-Settings")
	h2c.Header.Set("Upgrade", "h2c")
	for name, r := range map[string]*http.Request{"CONNECT": connect, "WebSocket upgrade": ws, "h2c upgrade": h2c} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusForbidden || upstreamCalls != 0 {
			t.Errorf("%s: status %d, upstream calls %d; want 403 and none", name, rec.Code, upstreamCalls)
		}
	}
}

// The local guard reads every Content-Encoding line, of the request
// and of the reply (RFC 9110 §5.3).
func TestLocalGuardMergesContentEncodingLines(t *testing.T) {
	upstreamCalls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("Content-Encoding", "identity")
		w.Header().Add("Content-Encoding", "gzip")
		_, _ = w.Write(gzipBytes(`{"choices":[{"message":{"content":"an attack in the reply"}}]}`))
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h := (&Proxy{Engine: attackEngine(), Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler()
	send := func(body []byte, encodings ...string) int {
		r := httptest.NewRequest(http.MethodPost, "/api/x", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for _, e := range encodings {
			r.Header.Add("Content-Encoding", e)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	if code := send(gzipBytes(`{"prompt":"an attack"}`), "identity", "gzip"); code != http.StatusForbidden || upstreamCalls != 0 {
		t.Fatalf("identity then gzip: status %d upstream calls %d, want 403 before the upstream", code, upstreamCalls)
	}
	if code := send(gzipBytes(string(gzipBytes(`{"prompt":"an attack"}`))), "gzip", "gzip"); code != http.StatusUnsupportedMediaType || upstreamCalls != 0 {
		t.Fatalf("gzip on two lines: status %d, want 415", code)
	}
	if code := send(gzipBytes(`{"prompt":"hello"}`), "identity", "gzip"); code != http.StatusForbidden || upstreamCalls != 1 {
		t.Fatalf("reply with identity then gzip: status %d upstream calls %d, want the reply blocked", code, upstreamCalls)
	}
}

// The local guard forwards a GET on a provider JSON path (OpenAI lists
// stored chat completions with GET /v1/chat/completions): an empty body is
// nothing to inspect, not malformed JSON.
func TestLocalGuardForwardsABodylessGetOnAProviderPath(t *testing.T) {
	upstreamCalls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h := (&Proxy{Engine: attackEngine(), Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/chat/completions", nil))
	if rec.Code != http.StatusOK || upstreamCalls != 1 {
		t.Fatalf("status %d upstream calls %d (%s), want 200 and one", rec.Code, upstreamCalls, rec.Body)
	}
}

// The local guard reads a buffered reply only up to the engine's limit
// (one byte more), and the engine refuses a longer one as it refuses one
// that decodes past the limit (413). The rest of the reply is never read.
func TestLocalGuardBoundsABufferedReply(t *testing.T) {
	const limit = 1 << 10
	eng := attackEngine()
	eng.Decode = guard.DecodeLimits{MaxBytes: limit}
	p := &Proxy{Engine: eng, InspectResponses: true}
	up := strings.NewReader(`{"choices":[{"message":{"content":"` + strings.Repeat("a", 16*limit) + `"}}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req = req.WithContext(contextWith(req, &state{meta: guard.Meta{RequestID: "r"}, format: guard.FormatChatCompletions}))
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(up), Request: req}
	if err := p.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if read := up.Size() - int64(up.Len()); resp.StatusCode != http.StatusRequestEntityTooLarge || read > limit+1 {
		t.Fatalf("status %d after reading %d bytes, want 413 after at most %d", resp.StatusCode, read, limit+1)
	}
}

// The local guard reads a request only up to the engine's request
// limit (one byte more), and the engine refuses a longer one (413) with its
// protocol's error; the upstream never sees it.
func TestLocalGuardBoundsARequest(t *testing.T) {
	const limit = 1 << 10
	upstreamCalls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { upstreamCalls++ }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	eng := attackEngine()
	eng.Decode = guard.DecodeLimits{MaxRequestBytes: limit}
	p := &Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}}
	body := strings.NewReader(`{"messages":[{"role":"user","content":"` + strings.Repeat("a", 16*limit) + `"}]}`)
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", body))
	if read := body.Size() - int64(body.Len()); rec.Code != http.StatusRequestEntityTooLarge || read > limit+1 || upstreamCalls != 0 || !strings.Contains(rec.Body.String(), "cigua_policy_violation") {
		t.Fatalf("status %d after reading %d bytes, upstream calls %d (%s), want a 413 block after at most %d bytes", rec.Code, read, upstreamCalls, rec.Body, limit+1)
	}
}

// redactingEngine redacts "a@b.co" (CG-DLP-001) and allows the rest.
func redactingEngine() *guard.Engine {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-DLP-001", Title: "PII", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004}})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if i := bytes.Index(c.Body, []byte("a@b.co")); i >= 0 {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-DLP-001", Score: 0.9, Spans: []domain.Span{{Start: i, End: i + 6}}}}}, nil
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		if len(in["detections"].([]any)) > 0 {
			return domain.Decision{Action: domain.ActionRedact, Extra: map[string]any{"fired": []any{"CG-DLP-001"}}}
		}
		return domain.Decision{Action: domain.ActionAllow}
	}}}
	return &guard.Engine{Inspect: &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}
}

// The local guard does not redact a body the agent signed with SigV4
// (the upstream would refuse the changed body): it blocks it.
func TestLocalGuardBlocksARedactionOfASignedBody(t *testing.T) {
	upstreamCalls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { upstreamCalls++ }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h := (&Proxy{Engine: redactingEngine(), Upstream: u, IDs: &fakes.IDGen{}}).Handler()
	r := httptest.NewRequest(http.MethodPost, "/model/m/converse", strings.NewReader(`{"messages":[{"role":"user","content":[{"text":"mail a@b.co"}]}]}`))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKID/20261208/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=abc")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || upstreamCalls != 0 {
		t.Fatalf("status %d upstream calls %d, want 403 before the upstream", rec.Code, upstreamCalls)
	}
}

// X-Cigua-Action carries the stricter of the request and response
// actions. A request that was flagged keeps its flag when the reply is clean,
// when replies are not inspected, and when the reply streams in windows.
func TestLocalGuardActionHeaderIsTheStricterOfBothLegs(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if strings.Contains(string(c.Body), "suspect") {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}}, nil
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		if len(in["detections"].([]any)) > 0 {
			return domain.Decision{Action: domain.ActionFlag, Extra: map[string]any{"fired": []any{"CG-PI-001"}}}
		}
		return domain.Decision{Action: domain.ActionAllow}
	}}}
	for _, tc := range []struct {
		name, prompt, reply string
		inspect, windowed   bool
		want                string
	}{
		{name: "clean both ways", prompt: "hello", reply: "ok", inspect: true, want: "allow"},
		{name: "flagged request, clean reply", prompt: "a suspect prompt", reply: "ok", inspect: true, want: "flag"},
		{name: "clean request, flagged reply", prompt: "hello", reply: "a suspect reply", inspect: true, want: "flag"},
		{name: "flagged request, replies not inspected", prompt: "a suspect prompt", reply: "ok", want: "flag"},
		{name: "clean request, replies not inspected", prompt: "hello", reply: "ok", want: "allow"},
		{name: "flagged request, windowed reply", prompt: "a suspect prompt", reply: "ok", inspect: true, windowed: true, want: "flag"},
		{name: "clean request, windowed reply", prompt: "hello", reply: "ok", inspect: true, windowed: true, want: "windowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.windowed {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, `data: {"choices":[{"delta":{"content":"`+tc.reply+`"}}]}`+"\n\ndata: [DONE]\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"`+tc.reply+`"}}]}`)
			}))
			defer up.Close()
			eng := &guard.Engine{Inspect: &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}
			if tc.windowed {
				eng.Routes = windowed
			}
			u, _ := url.Parse(up.URL)
			h := (&Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: tc.inspect}).Handler()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"stream":`+strconv.FormatBool(tc.windowed)+`,"messages":[{"role":"user","content":"`+tc.prompt+`"}]}`)))
			if got := rec.Header().Get("X-Cigua-Action"); rec.Code != http.StatusOK || got != tc.want {
				t.Fatalf("status %d, X-Cigua-Action %q; want 200 and %q", rec.Code, got, tc.want)
			}
		})
	}
}

// The local guard forwards a redacted body without the digest and
// checksum headers of the agent's body; an unchanged body keeps them.
func TestLocalGuardRemovesDigestsOfARedactedBody(t *testing.T) {
	var saw http.Header
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		saw, got = r.Header.Clone(), string(b)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h := (&Proxy{Engine: redactingEngine(), Upstream: u, IDs: &fakes.IDGen{}}).Handler()
	send := func(content string) {
		r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"`+content+`"}]}`))
		for _, k := range []string{"Content-MD5", "Content-Digest", "X-Amz-Checksum-Sha256", "X-Goog-Hash", "X-Request-Note"} {
			r.Header.Set(k, "v")
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	send("mail a@b.co")
	if !strings.Contains(got, "[REDACTED]") || saw.Get("Content-MD5") != "" || saw.Get("Content-Digest") != "" || saw.Get("X-Amz-Checksum-Sha256") != "" ||
		saw.Get("X-Goog-Hash") != "" || saw.Get("X-Request-Note") != "v" {
		t.Fatalf("upstream got %q with headers %v", got, saw)
	}
	send("hello")
	if saw.Get("Content-MD5") != "v" || saw.Get("X-Amz-Checksum-Sha256") != "v" {
		t.Fatalf("an unchanged body lost its digests: %v", saw)
	}
}

// The local guard returns a redacted reply without the upstream's
// digest and checksum headers, and a windowed one too, whose headers leave
// before a block can change its body; a reply returned unchanged keeps
// them.
func TestLocalGuardRemovesDigestsOfARedactedReply(t *testing.T) {
	for _, c := range []struct {
		name, reply string
		windowed    bool
		kept        bool
	}{
		{name: "redacted", reply: "mail a@b.co"},
		{name: "unchanged", reply: "ok", kept: true},
		{name: "windowed", reply: "ok", windowed: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, k := range []string{"Content-MD5", "X-Amz-Checksum-Sha256", "X-Reply-Note"} {
					w.Header().Set(k, "v")
				}
				if c.windowed {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, `data: {"choices":[{"delta":{"content":"`+c.reply+`"}}]}`+"\n\ndata: [DONE]\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"`+c.reply+`"}}]}`)
			}))
			defer up.Close()
			u, _ := url.Parse(up.URL)
			eng := redactingEngine()
			if c.windowed {
				eng.Routes = windowed
			}
			rec := httptest.NewRecorder()
			(&Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler().ServeHTTP(rec,
				httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`)))
			h := rec.Header()
			if kept := h.Get("Content-MD5") != "" || h.Get("X-Amz-Checksum-Sha256") != ""; kept != c.kept || h.Get("X-Reply-Note") != "v" {
				t.Fatalf("reply %q with headers %v; want the digests kept: %v", rec.Body, h, c.kept)
			}
		})
	}
}

// The local guard resolves the route once for an exchange, at its
// request headers: a reload while the request is upstream cannot give its
// reply another configuration. Here the reload makes the route buffered,
// and the reply is still windowed.
func TestLocalGuardResolvesTheRouteOncePerExchange(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"delta":{"content":"ok"}}]}`+"\n\ndata: [DONE]\n\n")
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	eng := redactingEngine()
	resolved := 0
	eng.Routes = func(route string) guard.Route {
		if resolved++; resolved == 1 {
			return windowed(route)
		}
		return guard.Route{Profile: domain.DefaultProfile()} // reloaded
	}
	rec := httptest.NewRecorder()
	(&Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler().ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	if got := rec.Header().Get(guard.ActionHeader); resolved != 1 || got != "windowed" {
		t.Fatalf("the route was resolved %d times, and the reply reports %q; want once, windowed", resolved, got)
	}
}

// The local guard inspects a reply with the question it answers, the
// request's last user message.
func TestLocalGuardInspectsAReplyWithTheQuestion(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	var queries []string
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if c.Direction == domain.DirectionResponse {
			queries = append(queries, string(c.Query))
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionAllow}
	}}}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Paris."}}]}`)
	}))
	defer up.Close()
	eng := &guard.Engine{Inspect: &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}, NoNormalize: true}}
	u, _ := url.Parse(up.URL)
	h := (&Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}, InspectResponses: true}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"messages":[{"role":"user","content":"capital of France?"}]}`)))
	if rec.Code != http.StatusOK || !slices.Equal(queries, []string{"capital of France?"}) {
		t.Fatalf("status %d, queries of the reply %q", rec.Code, queries)
	}
}
