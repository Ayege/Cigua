package extproc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/metadata"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// fakeStream replays ProcessingRequests and records the responses.
type fakeStream struct {
	in  []*extprocv3.ProcessingRequest
	out []*extprocv3.ProcessingResponse
}

func (f *fakeStream) Recv() (*extprocv3.ProcessingRequest, error) {
	if len(f.in) == 0 {
		return nil, io.EOF
	}
	r := f.in[0]
	f.in = f.in[1:]
	return r, nil
}
func (f *fakeStream) Send(r *extprocv3.ProcessingResponse) error {
	f.out = append(f.out, r)
	return nil
}
func (f *fakeStream) Context() context.Context     { return context.Background() }
func (f *fakeStream) SetHeader(metadata.MD) error  { return nil }
func (f *fakeStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeStream) SetTrailer(metadata.MD)       {}
func (f *fakeStream) SendMsg(any) error            { return nil }
func (f *fakeStream) RecvMsg(any) error            { return nil }

func headers(kv ...string) *corev3.HeaderMap {
	hm := &corev3.HeaderMap{}
	for i := 0; i < len(kv); i += 2 {
		hm.Headers = append(hm.Headers, &corev3.HeaderValue{Key: kv[i], RawValue: []byte(kv[i+1])})
	}
	return hm
}

func reqHeaders(kv ...string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: headers(kv...)}}}
}
func reqBody(b string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{RequestBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: true}}}
}
func respHeaders(kv ...string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extprocv3.HttpHeaders{Headers: headers(kv...)}}}
}
func respBody(b string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{ResponseBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: true}}}
}

// engine: "attack" -> CG-PI-001 block, e-mail -> CG-DLP-001 redact, tools named delete_* denied.
func newServer(t *testing.T) (*Server, *string) {
	t.Helper()
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-DLP-001", Title: "PII", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
	})
	agent := new(string)
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		*agent = c.Attributes["spiffe_id"]
		var out ports.DetectResult
		if bytes.Contains(c.Body, []byte("attack")) {
			out.Detections = append(out.Detections, domain.Detection{ID: "CG-PI-001", Score: 0.9})
		}
		if i := bytes.Index(c.Body, []byte("a@b.co")); i >= 0 {
			out.Detections = append(out.Detections, domain.Detection{ID: "CG-DLP-001", Score: 0.9, Spans: []domain.Span{{Start: i, End: i + 6}}})
		}
		return out, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
			act := domain.ActionAllow
			var fired []any
			for _, d := range in["detections"].([]any) {
				id := d.(map[string]any)["id"]
				fired = append(fired, id)
				if id == "CG-DLP-001" {
					act = domain.Stricter(act, domain.ActionRedact)
				} else {
					act = domain.ActionBlock
				}
			}
			return domain.Decision{Action: act, Extra: map[string]any{"fired": fired}}
		},
		app.RuleToolCall: func(in map[string]any) domain.Decision {
			if strings.HasPrefix(in["call"].(map[string]any)["tool"].(string), "delete_") {
				return domain.Decision{Action: domain.ActionBlock, Reasons: []string{"denied"}}
			}
			return domain.Decision{Action: domain.ActionAllow}
		},
	}}
	insp := &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	eng := &guard.Engine{Inspect: insp, ToolCalls: &app.DecideToolCall{Policy: pol, Inspect: insp},
		AgentPolicy: func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{Name: "p"}, true }}
	return New(eng, &fakes.IDGen{}), agent
}

func run(t *testing.T, s *Server, in ...*extprocv3.ProcessingRequest) []*extprocv3.ProcessingResponse {
	t.Helper()
	st := &fakeStream{in: in}
	if err := s.Process(st); err != nil {
		t.Fatal(err)
	}
	if len(st.out) != len(in) {
		t.Fatalf("%d responses for %d requests", len(st.out), len(in))
	}
	return st.out
}

const chatPath = "/v1/chat/completions"

func TestRequestBlockedWithImmediateResponse(t *testing.T) {
	s, _ := newServer(t)
	out := run(t, s, reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"attack"}]}`))
	ir := out[1].GetImmediateResponse()
	if ir == nil || ir.GetStatus().GetCode() != 403 || !bytes.Contains(ir.GetBody(), []byte("CG-PI-001")) {
		t.Fatalf("want a 403 immediate response naming the detection, got %v", out[1])
	}
}

func TestCleanExchangePassesAndAcceptEncodingIsRemoved(t *testing.T) {
	s, _ := newServer(t)
	out := run(t, s, reqHeaders(":path", chatPath, "accept-encoding", "br"), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`),
		respHeaders("content-type", "application/json"), respBody(`{"choices":[{"message":{"content":"hello"}}]}`))
	if rm := out[0].GetRequestHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders(); len(rm) != 1 || rm[0] != "accept-encoding" {
		t.Fatalf("accept-encoding must be removed so replies stay inspectable: %v", rm)
	}
	if out[1].GetImmediateResponse() != nil || out[1].GetRequestBody().GetResponse().GetBodyMutation() != nil {
		t.Fatalf("clean request must pass unchanged: %v", out[1])
	}
	if out[3].GetImmediateResponse() != nil || out[3].GetResponseBody().GetResponse().GetBodyMutation() != nil {
		t.Fatalf("clean response must pass unchanged: %v", out[3])
	}
}

func TestRedactionMutatesBodyAndLength(t *testing.T) {
	s, _ := newServer(t)
	out := run(t, s, reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"mail a@b.co"}]}`))
	c := out[1].GetRequestBody().GetResponse()
	body := c.GetBodyMutation().GetBody()
	if !bytes.Contains(body, []byte("[REDACTED]")) || bytes.Contains(body, []byte("a@b.co")) {
		t.Fatalf("body not redacted: %s", body)
	}
	var cl string
	for _, h := range c.GetHeaderMutation().GetSetHeaders() {
		if h.GetHeader().GetKey() == "content-length" {
			cl = string(h.GetHeader().GetRawValue())
		}
	}
	if cl == "" || cl != itoa(len(body)) {
		t.Fatalf("content-length %q does not match body length %d", cl, len(body))
	}
}

func itoa(n int) string {
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestResponseToolCallsAreAuthorized(t *testing.T) {
	sse := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"delete_all\",\"arguments\":\"{}\"}}]}}]}\n\n"
	for name, c := range map[string][2]string{
		"json":   {"application/json", `{"choices":[{"message":{"tool_calls":[{"function":{"name":"delete_all","arguments":"{}"}}]}}]}`},
		"stream": {"text/event-stream", sse},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newServer(t)
			out := run(t, s, reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`),
				respHeaders("content-type", c[0]), respBody(c[1]))
			if ir := out[3].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
				t.Fatalf("denied tool call must be blocked, got %v", out[3])
			}
		})
	}
}

func TestResponseInspectionCanBeDisabled(t *testing.T) {
	s, _ := newServer(t)
	s.InspectResponses = false
	out := run(t, s, reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`),
		respHeaders("content-type", "application/json"), respBody(`{"choices":[{"message":{"content":"attack"}}]}`))
	if out[3].GetImmediateResponse() != nil {
		t.Fatal("response inspection is off")
	}
	if out[0].GetRequestHeaders().GetResponse() != nil {
		t.Fatal("accept-encoding is only removed when responses are inspected")
	}
}

func TestUndecodableBodyIsRefused(t *testing.T) {
	s, _ := newServer(t)
	out := run(t, s, reqHeaders(":path", chatPath, "content-encoding", "zstd"), reqBody("opaque"))
	if ir := out[1].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 415 {
		t.Fatalf("want 415, got %v", out[1])
	}
}

func TestIdentity(t *testing.T) {
	xfcc := `By=spiffe://a/guard;Hash=x;URI=spiffe://old/first,By=spiffe://a/guard;Hash=y;Subject="CN=x";URI=spiffe://acme.dev/ns/support/sa/bot`
	cases := []struct {
		name, idHeader string
		hdr            []string
		want           string
	}{
		{"last XFCC element is the immediate client", "", []string{"x-forwarded-client-cert", xfcc}, "spiffe://acme.dev/ns/support/sa/bot"},
		{"XFCC wins over the identity header", "x-agent", []string{"x-forwarded-client-cert", xfcc, "x-agent", "spiffe://evil/x"}, "spiffe://acme.dev/ns/support/sa/bot"},
		{"identity header when enabled", "x-agent", []string{"x-agent", "spiffe://jwt/sub"}, "spiffe://jwt/sub"},
		{"identity header ignored unless enabled", "", []string{"x-agent", "spiffe://evil/x", "x-cigua-agent", "spiffe://evil/y"}, ""},
		{"non-SPIFFE URI ignored", "", []string{"x-forwarded-client-cert", "URI=https://evil"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, agent := newServer(t)
			s.IdentityHeader = c.idHeader
			run(t, s, reqHeaders(append([]string{":path", chatPath}, c.hdr...)...), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))
			if *agent != c.want {
				t.Fatalf("agent %q, want %q", *agent, c.want)
			}
		})
	}
}

// Phase 17.4: the MCP route's OAuth policy is enforced on request headers
// (GET streams have no body), the client token is removed, and a token
// minted for another resource is refused and reported as CG-AG-008.
func TestMCPAuthorizationAtHeaders(t *testing.T) {
	s, _ := newServer(t)
	pub := &fakes.Publisher{}
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: guard.IDTokenMisuse, Title: "misuse", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	s.Engine.Inspect.Catalog, s.Engine.Inspect.Publisher = cat, pub
	pol := &guard.MCPAuthPolicy{Resource: "https://mcp.example/mcp", Issuers: []guard.MCPIssuer{{Issuer: "iss", JWKS: testJWKS}}}
	if err := pol.Compile(); err != nil {
		t.Fatal(err)
	}
	s.Engine.MCPAuth = func(r string) *guard.MCPAuthPolicy {
		if r == "mcp" {
			return pol
		}
		return nil
	}
	out := run(t, s, reqHeaders(":path", "/mcp", ":method", "GET", ":authority", "mcp.example", "x-cigua-route", "mcp"))
	ir := out[0].GetImmediateResponse()
	if ir == nil || ir.GetStatus().GetCode() != 401 {
		t.Fatalf("GET without a token must be refused at headers: %v", out[0])
	}
	var challenge string
	for _, h := range ir.GetHeaders().GetSetHeaders() {
		if h.GetHeader().GetKey() == "www-authenticate" {
			challenge = string(h.GetHeader().GetRawValue())
		}
	}
	if !strings.Contains(challenge, "resource_metadata=") {
		t.Fatalf("missing RFC 9728 challenge: %q", challenge)
	}
	// A syntactically valid token whose signature we cannot produce here is
	// refused too; misuse reporting is covered by the guard tests. Here we
	// check that a non-MCP route keeps its Authorization header.
	out = run(t, s, reqHeaders(":path", chatPath, ":method", "POST", "authorization", "Bearer sk-upstream"), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))
	for _, h := range out[0].GetRequestHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders() {
		if h == "authorization" {
			t.Fatal("authorization must only be stripped on MCP routes")
		}
	}
}

var testJWKS = json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`)

func respChunk(b string, end bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{ResponseBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: end}}}
}

func TestWindowedStreamingSwitchesModeAndBlocksMidStream(t *testing.T) {
	s, _ := newServer(t)
	s.Engine.Profile = func(string) domain.Profile {
		p := domain.DefaultProfile()
		p.Streaming = domain.StreamingPolicy{Mode: domain.StreamWindowed, WindowBytes: 64}
		return p
	}
	ev := func(w string) string { return `data: {"choices":[{"delta":{"content":"` + w + `"}}]}` + "\n\n" }
	out := run(t, s, reqHeaders(":path", chatPath), reqBody(`{"stream":true,"messages":[{"role":"user","content":"hi"}]}`),
		respHeaders("content-type", "text/event-stream"),
		respChunk(ev("hello there ")+ev("friend, how are ")+ev("you doing ")+ev("today, my "), false),
		respChunk(ev("dear?")+ev("an attack now"), false),
		respChunk(ev("never shown"), true))
	mo := out[2].GetModeOverride()
	if mo.GetResponseBodyMode() != filterv3.ProcessingMode_STREAMED {
		t.Fatalf("expected a STREAMED mode override, got %v", out[2])
	}
	if rm := out[2].GetResponseHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders(); len(rm) != 1 || rm[0] != "content-length" {
		t.Fatalf("content-length must be removed, got %v", rm)
	}
	first := string(out[3].GetResponseBody().GetResponse().GetBodyMutation().GetBody())
	if !strings.Contains(first, "hello there") {
		t.Fatalf("first window should be released, got %q", first)
	}
	second := string(out[4].GetResponseBody().GetResponse().GetBodyMutation().GetBody())
	if !strings.Contains(second, `"code":"blocked"`) || strings.Contains(second, "an attack") {
		t.Fatalf("second chunk should become an error event, got %q", second)
	}
	if !out[5].GetResponseBody().GetResponse().GetBodyMutation().GetClearBody() {
		t.Fatalf("chunks after the block must be cleared, got %v", out[5])
	}
}

func TestBufferedProfileKeepsBufferedMode(t *testing.T) {
	s, _ := newServer(t)
	out := run(t, s, reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`),
		respHeaders("content-type", "text/event-stream"))
	if out[2].GetModeOverride() != nil {
		t.Fatal("default profile must not override the processing mode")
	}
}

func reqHeadersOnly(kv ...string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: headers(kv...), EndOfStream: true}}}
}

// A request without a body gets no RequestBody message: the exchange still
// refuses a quarantined agent at headers and inspects the response.
func TestBodilessExchange(t *testing.T) {
	s, _ := newServer(t)
	s.IdentityHeader = "x-agent"
	s.Engine.Quarantine = &app.Quarantines{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	if _, err := s.Engine.Quarantine.Add(domain.Quarantine{Agent: "spiffe://x/bad", By: "alice", Reason: "incident"}); err != nil {
		t.Fatal(err)
	}
	// A quarantined agent's GET (no body, so Envoy sends no RequestBody)
	// must not reach the upstream.
	out := run(t, s, reqHeadersOnly(":path", "/mcp", ":method", "GET", "x-agent", "spiffe://x/bad"))
	if ir := out[0].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
		t.Fatalf("bodiless request of a quarantined agent passed: %v", out[0])
	}
	// Anyone else's GET passes, and its response is still inspected.
	out = run(t, s, reqHeadersOnly(":path", "/mcp", ":method", "GET", "x-agent", "spiffe://x/good"),
		respHeaders("content-type", "text/plain"), respBody("an attack in the reply"))
	if out[0].GetRequestHeaders() == nil {
		t.Fatalf("clean bodiless request: want a headers response, got %v", out[0])
	}
	if ir := out[2].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
		t.Fatalf("response of a bodiless request was not inspected: %v", out[2])
	}
}
