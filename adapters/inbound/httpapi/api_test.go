package httpapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
	"github.com/prometheus/client_golang/prometheus"
)

func newAPI(t *testing.T, seen *map[string]string) *httptest.Server {
	t.Helper()
	return serve(t, newScanEngine(seen))
}

// newScanEngine is a guard engine with one detector that reports CG-PI-001
// at 0.9 for content holding "attack" and a policy that blocks it; seen
// gets the attributes of the last content inspected.
func newScanEngine(seen *map[string]string) *guard.Engine {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	var mu sync.Mutex // detectors run at once (the normalized text, the parts of a value)
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		mu.Lock()
		*seen = c.Attributes
		mu.Unlock()
		if bytes.Contains(c.Body, []byte("attack")) {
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
	prof := domain.DefaultProfile()
	prof.AllowedRenderDomains = []string{"corp.example"}
	return &guard.Engine{
		Inspect: &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}},
		Routes:  func(string) guard.Route { return guard.Route{Profile: prof} },
	}
}

func serve(t *testing.T, eng *guard.Engine) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer((&API{Engine: eng, IDs: &fakes.IDGen{}}).Handler())
	t.Cleanup(srv.Close)
	return srv
}

// TestScanAPIRecordsMetrics: a verdict of POST /v1/scan counts in the guard
// metrics as a verdict of the gateway path does (verdicts, detections and
// detector scores, by the route the call names).
func TestScanAPIRecordsMetrics(t *testing.T) {
	var seen map[string]string
	eng := newScanEngine(&seen)
	reg := prometheus.NewRegistry()
	eng.Metrics = guard.NewMetrics(reg)
	srv := serve(t, eng)
	resp, err := http.Post(srv.URL+"/v1/scan", "application/json", strings.NewReader(`{"content":"an attack","route":"chat"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	got := metricLabels(t, reg)
	for name, want := range map[string]string{
		"cigua_verdicts_total":   "action=block,direction=PROMPT,protocol=LLM_CHAT,route=chat",
		"cigua_detections_total": "detection_id=CG-PI-001,direction=PROMPT",
		"cigua_detection_score":  "detection_id=CG-PI-001,route=chat",
	} {
		if got[name] != want {
			t.Errorf("%s = {%s}, want {%s}", name, got[name], want)
		}
	}
}

// metricLabels gathers reg: the labels of each metric's last series, by
// metric name.
func metricLabels(t *testing.T, reg *prometheus.Registry) map[string]string {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			got[mf.GetName()] = strings.Join(labels, ",")
		}
	}
	return got
}

// A verdict of POST /v1/toolcall counts in cigua_verdicts_total as a
// tool call the guard decides in traffic does, by the route the call names.
func TestToolCallAPIRecordsMetrics(t *testing.T) {
	a := &API{}
	srv, _ := approvalAPI(t, a)
	reg := prometheus.NewRegistry()
	a.Engine.Metrics = guard.NewMetrics(reg)
	if code, out := do(t, srv, "POST", "/v1/toolcall", "", `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","route":"pay"}`); code != http.StatusOK || out["action"] != "require_approval" {
		t.Fatalf("%d %v", code, out)
	}
	if got, want := metricLabels(t, reg)["cigua_verdicts_total"], "action=require_approval,direction=TOOL_CALL,protocol=MCP,route=pay"; got != want {
		t.Fatalf("cigua_verdicts_total = {%s}, want {%s}", got, want)
	}
}

func TestScanAPICompressedRequests(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	post := func(enc string, body []byte) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/scan", bytes.NewReader(body))
		if enc != "" {
			req.Header.Set("Content-Encoding", enc)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte(`{"content":"an attack","direction":"PROMPT"}`))
	_ = w.Close()
	if code, out := post("gzip", gz.Bytes()); code != 200 || out["action"] != "block" {
		t.Fatalf("gzip scan request must be decoded and inspected: %d %v", code, out)
	}
	if code, _ := post("br", []byte("x")); code != http.StatusUnsupportedMediaType {
		t.Fatalf("unsupported encoding: %d", code)
	}
	if code, _ := post("gzip", []byte("not gzip")); code != http.StatusBadRequest {
		t.Fatalf("corrupt encoding: %d", code)
	}
}

// TestScanAPIBodyFollowsRequestLimit: a call has room for a message
// at the guard's request limit, so the Scan API takes what the guard
// would inspect inline; MaxBody overrides it and the query API keeps its own.
// A call may be as large as the largest message the guard inspects inline,
// a request or a reply under a reply limit set above it, plus
// the room of the call's other fields; MaxBody overrides it.
func TestScanAPIBodyFollowsRequestLimit(t *testing.T) {
	eng := &guard.Engine{Decode: guard.DecodeLimits{MaxRequestBytes: 4 << 20, MaxBytes: 2 << 20}}
	for _, c := range []struct {
		name string
		api  API
		want int64
	}{
		{"guard request limit", API{Engine: &guard.Engine{}}, guard.DefaultMaxRequestBytes + envelopeBytes},
		{"configured request limit", API{Engine: eng}, 4<<20 + envelopeBytes},
		{"reply limit above it", API{Engine: &guard.Engine{Decode: guard.DecodeLimits{MaxRequestBytes: 4 << 20, MaxBytes: 16 << 20}}}, 16<<20 + envelopeBytes},
		{"MaxBody", API{Engine: eng, MaxBody: 64}, 64},
		{"no engine", API{}, noEngineMaxBody},
	} {
		if got := c.api.maxBody(); got != c.want {
			t.Errorf("%s: maxBody = %d, want %d", c.name, got, c.want)
		}
	}
}

// The Scan API refuses attributes whose names and values together
// pass app.AttributeBytes, the most a detector call carries of one value:
// many of them went whole with every window of the content.
func TestScanAPIRefusesOversizedAttributes(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	attrs := func(n int) string {
		b, _ := json.Marshal(map[string]any{"content": "hi", "attributes": map[string]string{"a": strings.Repeat("x", n-1), "b": ""}})
		return string(b)
	}
	for n, want := range map[int]int{app.AttributeBytes - 1: http.StatusOK, app.AttributeBytes: http.StatusBadRequest} {
		resp, err := http.Post(srv.URL+"/v1/scan", "application/json", strings.NewReader(attrs(n)))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("attributes of %d bytes: %d, want %d", n+1, resp.StatusCode, want)
		}
	}
}

// A caller must not allowlist its own exfiltration host (CG-EXF-001).
func TestScanAPIRenderAllowlistComesFromProfile(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	body := `{"content":"hi","direction":"RESPONSE","attributes":{"allowed_render_domains":"evil.example"}}`
	resp, err := http.Post(srv.URL+"/v1/scan", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := seen[app.AttrAllowedRenderDomains]; got != "corp.example" {
		t.Fatalf("allowlist = %q, want the profile's corp.example", got)
	}
}

// The route a caller names reaches the content attributes, so decision
// events (shadow disagreements included) and findings carry it.
func TestScanAPIRouteAttribute(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	body := `{"content":"hi","route":"chat","attributes":{"route":"spoofed"}}`
	resp, err := http.Post(srv.URL+"/v1/scan", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if seen["route"] != "chat" {
		t.Fatalf("route attribute = %q, want chat", seen["route"])
	}
}

// The parts of a structured value come back with what may be forwarded for
// each when the value does not pass, [] when none can be singled out, and
// a content that is not the parts joined is refused.
func TestScanAPIParts(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	for _, tc := range []struct {
		name   string
		body   string
		status int
		parts  any
	}{
		{"passes", `{"content":"a\n\nb","parts":["a","b"]}`, http.StatusOK, nil},
		{"one part blocked", `{"content":"a\n\nattack","parts":["a","attack"]}`, http.StatusOK,
			[]any{"a", "Blocked by Cigua security policy (CG-PI-001): tool output withheld"}},
		{"one part", `{"content":"an attack","parts":["an attack"]}`, http.StatusOK,
			[]any{"Blocked by Cigua security policy (CG-PI-001): tool output withheld"}},
		{"content is not the parts", `{"content":"a","parts":["a","attack"]}`, http.StatusBadRequest, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := http.Post(srv.URL+"/v1/scan", "application/json", bytes.NewReader([]byte(tc.body)))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			if resp.StatusCode != tc.status || fmt.Sprint(out["parts"]) != fmt.Sprint(tc.parts) {
				t.Fatalf("status %d, parts %#v; want %d, %#v", resp.StatusCode, out["parts"], tc.status, tc.parts)
			}
		})
	}
}

// A request scanned with its content_type is read as the upstream
// reads it: a urlencoded form is split and its values decoded, so a percent
// escape does not hide text from the detectors.
func TestScanMessageFormRequest(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	for ct, want := range map[string]string{"application/x-www-form-urlencoded": "block", "": "allow"} {
		body := `{"path":"/upload","direction":"request","content_type":"` + ct + `","body":"note=an%61ttack"}`
		resp, err := http.Post(srv.URL+"/v1/scan/message", "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if out["action"] != want {
			t.Fatalf("content type %q: action %v, want %s", ct, out["action"], want)
		}
	}
}

// /v1/scan takes the four directions as the contract spells them and
// refuses any other with the list; /v1/scan/message takes request or
// response. An unknown direction used to be inspected as given, so a
// lower-case tool_call missed the rules and failure modes of TOOL_CALL.
func TestScanAPIRefusesAnUnknownDirection(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	for _, c := range []struct {
		path, body string
		code       int
		want       string
	}{
		{"/v1/scan", `{"content":"hi"}`, http.StatusOK, ""},
		{"/v1/scan", `{"content":"hi","direction":"TOOL_CALL"}`, http.StatusOK, ""},
		{"/v1/scan", `{"content":"hi","direction":"tool_call"}`, http.StatusBadRequest, "PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT"},
		{"/v1/scan", `{"content":"hi","direction":"sideways"}`, http.StatusBadRequest, `unknown direction "sideways"`},
		{"/v1/scan/message", `{"body":"{}","direction":"response"}`, http.StatusOK, ""},
		{"/v1/scan/message", `{"body":"{}"}`, http.StatusOK, ""},
		{"/v1/scan/message", `{"body":"{}","direction":"responses"}`, http.StatusBadRequest, "request or response"},
	} {
		resp, err := http.Post(srv.URL+c.path, "application/json", bytes.NewReader([]byte(c.body)))
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != c.code {
			t.Errorf("%s %s: %d %v, want %d", c.path, c.body, resp.StatusCode, out, c.code)
			continue
		}
		if msg, _ := out["error"].(string); c.want != "" && !strings.Contains(msg, c.want) {
			t.Errorf("%s %s: error %q, want it to name %q", c.path, c.body, msg, c.want)
		}
	}
}

// /v1/scan and /v1/toolcall take the three protocols as the contract
// spells them and refuse any other with the list. An unknown protocol used
// to be inspected as given, so it could miss protocol-specific detectors
// and rules without a word.
func TestScanAPIRefusesAnUnknownProtocol(t *testing.T) {
	var seen map[string]string
	scan := newAPI(t, &seen)
	calls, _ := approvalAPI(t, &API{})
	for _, c := range []struct {
		srv        *httptest.Server
		path, body string
		code       int
	}{
		{scan, "/v1/scan", `{"content":"hi"}`, http.StatusOK},
		{scan, "/v1/scan", `{"content":"hi","protocol":"A2A"}`, http.StatusOK},
		{scan, "/v1/scan", `{"content":"hi","protocol":"mcp"}`, http.StatusBadRequest},
		{scan, "/v1/scan", `{"content":"hi","protocol":"GRPC"}`, http.StatusBadRequest},
		{calls, "/v1/toolcall", `{"agent":"spiffe://acme/bot","server":"crm","tool":"lookup"}`, http.StatusOK},
		{calls, "/v1/toolcall", `{"agent":"spiffe://acme/bot","server":"crm","tool":"lookup","protocol":"LLM_CHAT"}`, http.StatusOK},
		{calls, "/v1/toolcall", `{"agent":"spiffe://acme/bot","server":"crm","tool":"lookup","protocol":"a2a"}`, http.StatusBadRequest},
	} {
		code, out := do(t, c.srv, "POST", c.path, "", c.body)
		if code != c.code {
			t.Errorf("%s %s: %d %v, want %d", c.path, c.body, code, out, c.code)
			continue
		}
		if msg, _ := out["error"].(string); c.code != http.StatusOK && !strings.Contains(msg, "LLM_CHAT, MCP, A2A") {
			t.Errorf("%s %s: error %q, want it to name the protocols", c.path, c.body, msg)
		}
	}
}

// A reply scanned without its request is read as the route's
// JSON-RPC protocol when the route carries only one, as the guard reads a
// request on it: on an A2A route a JSON-RPC reply is A2A, not MCP.
func TestScanMessageReplyTakesTheRouteProtocol(t *testing.T) {
	reply := `{"jsonrpc":"2.0","id":1,"result":{"kind":"message","role":"agent","messageId":"m1","parts":[{"kind":"text","text":"an attack"}]}}`
	for _, c := range []struct {
		name   string
		protos []domain.Protocol
		want   guard.Format
	}{
		{"A2A route", []domain.Protocol{domain.ProtocolA2A}, guard.FormatA2A},
		{"MCP route", []domain.Protocol{domain.ProtocolMCP}, guard.FormatMCP},
		{"no protocol", nil, guard.FormatMCP}, // the body and path decide
	} {
		t.Run(c.name, func(t *testing.T) {
			var seen map[string]string
			eng := newScanEngine(&seen)
			eng.Routes = func(string) guard.Route { return guard.Route{Profile: domain.DefaultProfile(), Protocols: c.protos} }
			srv := serve(t, eng)
			body, _ := json.Marshal(map[string]any{"path": "/rpc", "route": "agents", "direction": "response", "body": reply})
			resp, err := http.Post(srv.URL+"/v1/scan/message", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			_ = resp.Body.Close()
			if out["format"] != string(c.want) || seen["format"] != string(c.want) {
				t.Fatalf("reply read as %v (inspected as %q), want %s", out["format"], seen["format"], c.want)
			}
		})
	}
}

// A scan that names no direction did not say who wrote the text; PROMPT says
// that the user did (ADR-0088). A message says it with prompt_origin.
func TestScanAPIProvenance(t *testing.T) {
	var seen map[string]string
	srv := newAPI(t, &seen)
	const msg = `"path":"/v1/chat/completions","body":{"messages":[{"role":"user","content":"hello"}]}`
	for _, c := range []struct{ path, body, want string }{
		{"/v1/scan", `{"content":"hello"}`, "unknown"},
		{"/v1/scan", `{"content":"hello","direction":"PROMPT"}`, "user"},
		{"/v1/scan", `{"content":"hello","direction":"PROMPT","attributes":{"provenance":"unknown"}}`, "unknown"},
		{"/v1/scan", `{"content":"hello","attributes":{"provenance":"untrusted"}}`, "untrusted"},
		{"/v1/scan", `{"content":"hello","direction":"PROMPT","attributes":{"provenance":"trusted"}}`, "user"},
		{"/v1/scan", `{"content":"hello","direction":"TOOL_RESULT","attributes":{"provenance":"unknown"}}`, "untrusted"},
		{"/v1/scan/message", `{` + msg + `}`, "user"},
		{"/v1/scan/message", `{` + msg + `,"prompt_origin":"untrusted"}`, "untrusted"},
		{"/v1/scan/message", `{` + msg + `,"prompt_origin":"mine"}`, "unknown"},
	} {
		resp, err := http.Post(srv.URL+c.path, "application/json", strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || seen[app.AttrProvenance] != c.want {
			t.Errorf("%s %s: %d, provenance %q, want %q", c.path, c.body, resp.StatusCode, seen[app.AttrProvenance], c.want)
		}
	}
}
