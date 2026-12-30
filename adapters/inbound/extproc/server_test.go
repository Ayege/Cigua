package extproc

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/structpb"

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

// routesWith is Engine.Routes with the default profile on every route
// and what set adds to each.
func routesWith(set func(route string, r *guard.Route)) func(string) guard.Route {
	return func(route string) guard.Route {
		r := guard.Route{Profile: domain.DefaultProfile()}
		set(route, &r)
		return r
	}
}

// windowed is Engine.Routes with streams inspected in 64-byte windows.
func windowed(string) guard.Route {
	p := domain.DefaultProfile()
	p.Streaming = domain.StreamingPolicy{Mode: domain.StreamWindowed, WindowBytes: 64}
	return guard.Route{Profile: p}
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
	srv := New(eng, &fakes.IDGen{})
	srv.Gateway = func(context.Context) bool { return true } // the tests stand in for the authenticated gateway
	return srv, agent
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

// withAttributes adds Envoy's request attributes (request_attributes on the
// ext_proc filter) to the first message, as Envoy 1.40.2 sends them: one
// Struct under the filter name, keyed by attribute name.
func withAttributes(r *extprocv3.ProcessingRequest, kv ...string) *extprocv3.ProcessingRequest {
	if len(kv) == 0 {
		return r
	}
	fields := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		fields[kv[i]] = kv[i+1]
	}
	st, err := structpb.NewStruct(fields)
	if err != nil {
		panic(err)
	}
	r.Attributes = map[string]*structpb.Struct{"envoy.filters.http.ext_proc": st}
	return r
}

const credAgent = "spiffe://acme.dev/ns/support/sa/bot"

// ADR-0042 decision 3: identity headers are read only from
// the authenticated gateway. Another peer's request has no identity, and
// what it claimed is recorded as untrusted.
func TestIdentity(t *testing.T) {
	xfcc := `By=spiffe://a/guard;Hash=x;URI=spiffe://old/first,By=spiffe://a/guard;Hash=y;Subject="CN=x";URI=spiffe://acme.dev/ns/support/sa/bot`
	cases := []struct {
		name, idHeader string
		gateway        bool
		hdr            []string
		want           string
		untrusted      []string
	}{
		{"last XFCC element is the immediate client", "", true, []string{"x-forwarded-client-cert", xfcc}, "spiffe://acme.dev/ns/support/sa/bot", nil},
		{"XFCC wins over the identity header", "x-agent", true, []string{"x-forwarded-client-cert", xfcc, "x-agent", "spiffe://evil/x"}, "spiffe://acme.dev/ns/support/sa/bot", nil},
		{"identity header when enabled", "x-agent", true, []string{"x-agent", "spiffe://jwt/sub"}, "spiffe://jwt/sub", nil},
		{"identity header ignored unless enabled", "", true, []string{"x-agent", "spiffe://evil/x", "x-cigua-agent", "spiffe://evil/y"}, "", []string{"x-cigua-agent=spiffe://evil/y"}},
		{"non-SPIFFE URI ignored", "", true, []string{"x-forwarded-client-cert", "URI=https://evil"}, "", nil},
		{"two XFCC lines name no single client", "", true, []string{"x-forwarded-client-cert", "URI=spiffe://acme.dev/a", "x-forwarded-client-cert", "URI=spiffe://acme.dev/b"}, "", nil},
		{"two identity header lines name no single client", "x-agent", true, []string{"x-agent", "spiffe://jwt/a", "x-agent", "spiffe://jwt/b"}, "", nil},
		{"XFCC from a peer that is not the gateway", "", false, []string{"x-forwarded-client-cert", xfcc}, "",
			[]string{"x-forwarded-client-cert=" + xfcc}},
		{"identity header from a peer that is not the gateway", "x-agent", false, []string{"x-agent", "spiffe://jwt/sub"}, "",
			[]string{"x-agent=spiffe://jwt/sub"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, agent := newServer(t)
			s.IdentityHeader = c.idHeader
			s.Gateway = func(context.Context) bool { return c.gateway }
			run(t, s, reqHeaders(append([]string{":path", chatPath}, c.hdr...)...), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))
			if *agent != c.want {
				t.Fatalf("agent %q, want %q", *agent, c.want)
			}
			x := &exchange{}
			s.requestHeaders(x, headers(append([]string{":path", chatPath}, c.hdr...)...), nil, c.gateway)
			if !slices.Equal(x.meta.Untrusted, c.untrusted) {
				t.Fatalf("untrusted %q, want %q", x.meta.Untrusted, c.untrusted)
			}
		})
	}
	t.Run("no Gateway function trusts no peer", func(t *testing.T) {
		s, agent := newServer(t)
		s.Gateway = nil
		run(t, s, reqHeaders(":path", chatPath, "x-forwarded-client-cert", xfcc), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))
		if *agent != "" {
			t.Fatalf("agent %q from an unauthenticated stream", *agent)
		}
	})
}

// ADR-0043: the route and the MCP server come from Envoy's
// xds attributes. x-cigua-route and x-cigua-peer are read only with
// TrustGatewayHeaders, only from the authenticated gateway, and only where
// Envoy sent no attribute; a value that is not read is recorded as
// untrusted. :authority is never a fallback.
func TestGatewayInputs(t *testing.T) {
	const egRoute, egCluster = "httproute/cigua-system/chat/rule/0/match/0/*", "httproute/cigua-system/mcp/rule/1"
	client := []string{"x-cigua-route", "admin", "x-cigua-peer", "trusted", ":authority", "trusted"}
	cases := []struct {
		name                  string
		gateway, trustHeaders bool
		attrs, hdr            []string
		route, peer           string
		untrusted             []string
	}{
		{"attributes, client headers ignored", true, false,
			[]string{"xds.route_name", "chat", "xds.cluster_name", "github-mcp", "xds.virtual_host_name", "llm"}, client,
			"chat", "github-mcp", []string{"x-cigua-route=admin", "x-cigua-peer=trusted"}},
		{"Envoy Gateway route name is the HTTPRoute", true, false, []string{"xds.route_name", egRoute}, nil, "cigua-system/chat", "cigua-system/chat", nil},
		{"Envoy Gateway cluster name is the HTTPRoute", true, false, []string{"xds.route_name", egRoute, "xds.cluster_name", egCluster}, nil, "cigua-system/chat", "cigua-system/mcp", nil},
		{"virtual host when the route has no name", true, false, []string{"xds.virtual_host_name", "llm", "xds.cluster_name", "openai"}, nil, "llm", "openai", nil},
		{"no attributes: no route and no server", true, false, nil, client, "", "", []string{"x-cigua-route=admin", "x-cigua-peer=trusted"}},
		{"trusted gateway headers fill in for missing attributes", true, true, nil, client, "admin", "trusted", nil},
		{"attributes win over trusted gateway headers", true, true, []string{"xds.route_name", "chat", "xds.cluster_name", "github-mcp"}, client, "chat", "github-mcp", nil},
		{"trusted peer header beside a route attribute", true, true, []string{"xds.route_name", "chat"}, client, "chat", "trusted", nil},
		{"gateway headers from a peer that is not the gateway", false, true, nil, client, "", "", []string{"x-cigua-route=admin", "x-cigua-peer=trusted"}},
		{"attributes from a peer that is not the gateway still route", false, false, []string{"xds.route_name", "chat"}, nil, "chat", "chat", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, _ := newServer(t)
			s.TrustGatewayHeaders = c.trustHeaders
			r := withAttributes(reqHeaders(append([]string{":path", "/mcp"}, c.hdr...)...), c.attrs...)
			x := &exchange{}
			s.requestHeaders(x, r.GetRequestHeaders().GetHeaders(), r.GetAttributes(), c.gateway)
			if x.meta.Route != c.route || x.meta.Peer != c.peer {
				t.Fatalf("route %q peer %q, want %q %q", x.meta.Route, x.meta.Peer, c.route, c.peer)
			}
			if !slices.Equal(x.meta.Untrusted, c.untrusted) {
				t.Fatalf("untrusted %q, want %q", x.meta.Untrusted, c.untrusted)
			}
		})
	}
	t.Run("the prompt's origin from any peer", func(t *testing.T) {
		for _, gateway := range []bool{true, false} {
			s, _ := newServer(t)
			x := &exchange{}
			s.requestHeaders(x, headers(":path", chatPath, "x-cigua-prompt-origin", "user", "X-Cigua-Prompt-Origin", "untrusted"), nil, gateway)
			if x.meta.PromptOrigin != "untrusted" || len(x.meta.Untrusted) != 0 {
				t.Fatalf("gateway %v: %+v", gateway, x.meta)
			}
		}
	})
	t.Run("session, parent session and grounding only from the gateway", func(t *testing.T) {
		s, _ := newServer(t)
		hm := headers(":path", chatPath, "x-cigua-session", "s1", "x-cigua-parent-session", "p1", "x-cigua-grounding", "prompt")
		x := &exchange{}
		s.requestHeaders(x, hm, nil, true)
		// From the gateway the session headers are read, and ADR-0044 then
		// ignores the client's own id and parent unless a policy opts into
		// them.
		if x.meta.Session != "" || x.meta.SessionSource != domain.SessionClientIgnored || x.meta.ParentSession != "" ||
			x.meta.ParentSource != domain.SessionClientIgnored || !x.groundingOn || len(x.meta.Untrusted) != 0 {
			t.Fatalf("gateway: %+v grounding %v", x.meta, x.groundingOn)
		}
		x = &exchange{}
		s.requestHeaders(x, hm, nil, false)
		want := []string{"x-cigua-session=s1", "x-cigua-parent-session=p1", "x-cigua-grounding=prompt"}
		if x.meta.Session != "" || x.meta.SessionSource != "" || x.meta.ParentSession != "" || x.groundingOn || !slices.Equal(x.meta.Untrusted, want) {
			t.Fatalf("other peer: %+v grounding %v", x.meta, x.groundingOn)
		}
	})
	t.Run("a session claim from another peer is not read", func(t *testing.T) {
		// ADR-0042 with ADR-0044: the claim header is an x-cigua-* input, so
		// a peer that is not the gateway cannot pick the session with it.
		s, _ := newServer(t)
		hm := headers(":path", chatPath, "x-cigua-session-claim", "a.b.c", "x-cigua-session", "s1")
		x := &exchange{}
		s.requestHeaders(x, hm, nil, false)
		want := []string{"x-cigua-session-claim=a.b.c", "x-cigua-session=s1"}
		if x.meta.Session != "" || x.meta.SessionSource != "" || x.sessionErr != nil || !slices.Equal(x.meta.Untrusted, want) {
			t.Fatalf("other peer: %+v err %v", x.meta, x.sessionErr)
		}
	})
	t.Run("at most eight untrusted headers are recorded", func(t *testing.T) {
		s, _ := newServer(t)
		var kv []string
		for i := 0; i < 20; i++ {
			kv = append(kv, "x-cigua-h"+strconv.Itoa(i), "v")
		}
		x := &exchange{}
		s.requestHeaders(x, headers(kv...), nil, false)
		if len(x.meta.Untrusted) != 8 {
			t.Fatalf("%d recorded", len(x.meta.Untrusted))
		}
	})
}

// Envoy Gateway names an HTTPRoute's xDS route
// "httproute/<ns>/<name>/rule/<i>/match/<j>/<host>" and its cluster
// "httproute/<ns>/<name>/rule/<i>" (internal/gatewayapi/helpers.go,
// v1.10.0); the guard keys both by "<ns>/<name>". Other names are kept.
func TestRouteKey(t *testing.T) {
	cases := map[string]string{
		"httproute/cigua-system/chat/rule/0/match/0/*":               "cigua-system/chat",
		"httproute/cigua-system/chat/rule/0/match/0/api_example_com": "cigua-system/chat",
		"httproute/cigua-system/mcp/rule/2":                          "cigua-system/mcp",
		"grpcroute/apps/svc/rule/0/match/-1/*":                       "apps/svc",
		"httproute/cigua-system/chat":                                "httproute/cigua-system/chat",
		"httproute//chat/rule/0":                                     "httproute//chat/rule/0",
		"somethingelse/ns/name/rule/0":                               "somethingelse/ns/name/rule/0",
		"chat":                                                       "chat",
		"":                                                           "",
	}
	for in, want := range cases {
		if got := routeKey(in); got != want {
			t.Errorf("routeKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// ADR-0042 decision 3 end to end: a tool call on a stream that is not the
// gateway's has no identity, so zero trust blocks it even with the agent's
// XFCC; the gateway's stream with the same headers is decided by policy.
func TestUntrustedPeerToolCallIsBlocked(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`
	for _, gw := range []bool{true, false} {
		s, _ := newServer(t)
		s.Gateway = func(context.Context) bool { return gw }
		s.Engine.RequireAgentPolicy = true
		s.Engine.AgentPolicy = func(id string) (domain.AgentPolicy, bool) {
			return domain.AgentPolicy{Name: "support", Agents: []string{credAgent}}, id == credAgent
		}
		out := run(t, s, withAttributes(reqHeaders(":path", "/mcp", ":method", "POST", "x-forwarded-client-cert", "URI="+credAgent), "xds.route_name", "mcp"), reqBody(call))
		blocked := out[1].GetImmediateResponse() != nil
		if blocked == gw {
			t.Fatalf("gateway=%v: blocked=%v (%v)", gw, blocked, out[1])
		}
	}
}

// T189: the guard asks the broker for nothing on a request without an
// identity; the broker would refuse it, and the guard must not depend on it.
func TestNoCredentialWithoutIdentity(t *testing.T) {
	s, _ := newServer(t)
	b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	s.Engine.Broker = b
	s.Engine.Routes = routesWith(func(_ string, r *guard.Route) { r.Credential.Audience = "https://crm.example" })
	out := run(t, s, withAttributes(reqHeadersOnly(":method", "GET", ":path", "/v1/items"), "xds.route_name", "crm"))
	if ir := out[0].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 || b.Calls != 0 {
		t.Fatalf("want 403 and no mint, got %v (calls %d)", out[0], b.Calls)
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
	s.Engine.Routes = routesWith(func(route string, r *guard.Route) {
		if route == "mcp" {
			r.MCPAuth = pol
		}
	})
	out := run(t, s, withAttributes(reqHeaders(":path", "/mcp", ":method", "GET", ":authority", "mcp.example"), "xds.route_name", "mcp"))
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
	s.Engine.Routes = windowed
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

// The phases of one exchange (request headers, request body, reply
// headers, reply body) read the route's configuration as it was resolved at
// request headers, so a reload between them cannot give the request one
// configuration and its reply another: here the reload makes the route
// buffered, and the reply is still windowed.
func TestAnExchangeResolvesItsRouteOnce(t *testing.T) {
	sse := respChunk(`data: {"choices":[{"delta":{"content":"ok"}}]}`+"\n\ndata: [DONE]\n\n", true)
	for _, c := range []struct {
		name string
		in   []*extprocv3.ProcessingRequest
	}{
		{"with a body", []*extprocv3.ProcessingRequest{reqHeaders(":path", chatPath), reqBody(`{"stream":true,"messages":[{"role":"user","content":"hi"}]}`),
			respHeaders("content-type", "text/event-stream"), sse}},
		{"without a body", []*extprocv3.ProcessingRequest{reqHeadersOnly(":path", chatPath, ":method", "GET"),
			respHeaders("content-type", "text/event-stream"), sse}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := newServer(t)
			resolved := 0
			s.Engine.Routes = func(route string) guard.Route {
				if resolved++; resolved == 1 {
					return windowed(route)
				}
				return guard.Route{Profile: domain.DefaultProfile()} // reloaded
			}
			out := run(t, s, c.in...)
			if replied := out[len(out)-2]; resolved != 1 || replied.GetModeOverride() == nil {
				t.Fatalf("the route was resolved %d times, and the reply windowed: %v; want once, windowed", resolved, replied.GetModeOverride() != nil)
			}
		})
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

func gzipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

// CONNECT, extended CONNECT (:protocol) and Upgrade are refused at
// request headers: once the stream is a tunnel, ext_proc sees no more of it.
func TestTunnelsAreRefusedAtHeaders(t *testing.T) {
	for name, hdr := range map[string][]string{
		"CONNECT":           {":method", "CONNECT", ":authority", "evil.example:443"},
		"extended CONNECT":  {":method", "CONNECT", ":protocol", "websocket", ":path", "/chat"},
		"WebSocket upgrade": {":method", "GET", ":path", "/chat", "upgrade", "websocket", "connection", "upgrade"},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newServer(t)
			out := run(t, s, reqHeadersOnly(hdr...))
			if ir := out[0].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
				t.Fatalf("want a 403 immediate response, got %v", out[0])
			}
		})
	}
	s, _ := newServer(t)
	if out := run(t, s, reqHeadersOnly(":method", "GET", ":path", "/v1/models")); out[0].GetImmediateResponse() != nil {
		t.Fatalf("a plain GET is not a tunnel: %v", out[0])
	}
}

// Repeated Content-Encoding lines are one field (RFC 9110 §5.3). Each
// line is decoded in order; stacked codings are refused, as in one line.
func TestRepeatedContentEncodingLinesAreMerged(t *testing.T) {
	attack := `{"messages":[{"role":"user","content":"attack"}]}`
	t.Run("identity then gzip: decoded and inspected", func(t *testing.T) {
		s, _ := newServer(t)
		out := run(t, s, reqHeaders(":path", "/api/x", "content-encoding", "identity", "content-encoding", "gzip"), reqBody(gzipped(attack)))
		if ir := out[1].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
			t.Fatalf("the gzip line was not decoded: %v", out[1])
		}
	})
	t.Run("gzip on two lines: stacked, refused", func(t *testing.T) {
		s, _ := newServer(t)
		out := run(t, s, reqHeaders(":path", "/api/x", "content-encoding", "gzip", "content-encoding", "gzip"), reqBody(gzipped(gzipped(attack))))
		if ir := out[1].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 415 {
			t.Fatalf("want 415 for stacked codings, got %v", out[1])
		}
	})
	t.Run("gzip then br: refused", func(t *testing.T) {
		s, _ := newServer(t)
		out := run(t, s, reqHeaders(":path", "/api/x", "content-encoding", "gzip", "content-encoding", "br"), reqBody(gzipped(attack)))
		if ir := out[1].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 415 {
			t.Fatalf("want 415, got %v", out[1])
		}
	})
	t.Run("reply: identity then gzip", func(t *testing.T) {
		s, _ := newServer(t)
		out := run(t, s, reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`),
			respHeaders("content-type", "application/json", "content-encoding", "identity", "content-encoding", "gzip"),
			respBody(gzipped(`{"choices":[{"message":{"content":"an attack"}}]}`)))
		if ir := out[3].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
			t.Fatalf("the reply's gzip line was not decoded: %v", out[3])
		}
	})
}

// A digest or checksum header describes the agent's body. When the
// guard forwards another body (a redaction), it is removed, so the upstream
// gets the redacted body without a digest that no longer matches; a body
// forwarded as it came keeps its digests.
func TestRedactionRemovesBodyDigests(t *testing.T) {
	digests := []string{"content-md5", "Content-Digest", "repr-digest", "digest", "x-amz-checksum-crc32", "X-Amz-Checksum-Crc64nvme",
		"x-amz-sdk-checksum-algorithm", "x-goog-hash", "x-ms-content-crc64"}
	var kv []string
	for _, h := range append(digests, "x-request-note") {
		kv = append(kv, h, "v")
	}
	removed := func(out []*extprocv3.ProcessingResponse) map[string]bool {
		rm := map[string]bool{}
		for _, h := range out[1].GetRequestBody().GetResponse().GetHeaderMutation().GetRemoveHeaders() {
			rm[h] = true
		}
		return rm
	}
	s, _ := newServer(t)
	rm := removed(run(t, s, reqHeaders(append([]string{":path", chatPath}, kv...)...), reqBody(`{"messages":[{"role":"user","content":"mail a@b.co"}]}`)))
	for _, h := range digests {
		if !rm[strings.ToLower(h)] {
			t.Errorf("redaction kept %s (removed %v)", h, rm)
		}
	}
	if rm["x-request-note"] {
		t.Errorf("an unrelated header was removed")
	}
	if rm := removed(run(t, s, reqHeaders(append([]string{":path", chatPath}, kv...)...), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))); len(rm) != 0 {
		t.Errorf("a body forwarded unchanged lost headers: %v", rm)
	}
}

// A redacted reply goes to the client without the upstream's digest
// and checksum headers, and so does a windowed one, whose headers leave
// before a block can change its body; a reply forwarded unchanged keeps
// them.
func TestRedactedReplyRemovesBodyDigests(t *testing.T) {
	reply := func(content string) string {
		return `{"choices":[{"message":{"role":"assistant","content":"` + content + `"}}]}`
	}
	for _, c := range []struct {
		name     string
		windowed bool
		in       []*extprocv3.ProcessingRequest
		want     []string
	}{
		{name: "redacted", want: []string{"content-md5", "x-amz-checksum-sha256"},
			in: []*extprocv3.ProcessingRequest{respHeaders("content-type", "application/json", "Content-MD5", "v", "x-amz-checksum-sha256", "v", "x-reply-note", "v"),
				respBody(reply("mail a@b.co"))}},
		{name: "unchanged",
			in: []*extprocv3.ProcessingRequest{respHeaders("content-type", "application/json", "Content-MD5", "v", "x-reply-note", "v"), respBody(reply("ok"))}},
		{name: "windowed", windowed: true, want: []string{"content-length", "content-md5"},
			in: []*extprocv3.ProcessingRequest{respHeaders("content-type", "text/event-stream", "content-md5", "v", "x-reply-note", "v")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := newServer(t)
			if c.windowed {
				s.Engine.Routes = windowed
			}
			out := run(t, s, append([]*extprocv3.ProcessingRequest{reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`)}, c.in...)...)
			hm := out[len(out)-1].GetResponseBody().GetResponse().GetHeaderMutation()
			if c.windowed {
				hm = out[2].GetResponseHeaders().GetResponse().GetHeaderMutation()
			}
			if got := hm.GetRemoveHeaders(); !slices.Equal(got, c.want) {
				t.Fatalf("removed %v, want %v", got, c.want)
			}
		})
	}
}

// A body the agent signed with SigV4 is not redacted, since AWS would
// refuse the changed body; without the guard's credentials it is blocked.
func TestRedactionOfASigV4SignedBodyIsBlocked(t *testing.T) {
	s, _ := newServer(t)
	body := `{"messages":[{"role":"user","content":[{"text":"mail a@b.co"}]}]}`
	out := run(t, s, reqHeaders(":path", "/model/m/converse", "authorization", "AWS4-HMAC-SHA256 Credential=AKID/20261208/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=abc"),
		reqBody(body))
	if ir := out[1].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
		t.Fatalf("want 403, got %v", out[1])
	}
	out = run(t, s, reqHeaders(":path", "/model/m/converse?X-Amz-Signature=abc"), reqBody(body))
	if ir := out[1].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
		t.Fatalf("query signature: want 403, got %v", out[1])
	}
}

// Two Authorization lines on an MCP OAuth route are a repeated token
// (RFC 6750 §3.1 invalid_request): the guard would check one while the
// server might read the other, so the request is refused with 400.
func TestRepeatedAuthorizationLinesAreRefused(t *testing.T) {
	s, _ := newServer(t)
	pol := &guard.MCPAuthPolicy{Resource: "https://mcp.example/mcp", Issuers: []guard.MCPIssuer{{Issuer: "iss", JWKS: testJWKS}}}
	if err := pol.Compile(); err != nil {
		t.Fatal(err)
	}
	s.Engine.Routes = routesWith(func(_ string, r *guard.Route) { r.MCPAuth = pol })
	out := run(t, s, reqHeadersOnly(":path", "/mcp", ":method", "GET", ":authority", "mcp.example",
		"authorization", "Bearer a.b.c", "authorization", "Bearer d.e.f"))
	if ir := out[0].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 400 {
		t.Fatalf("want 400, got %v", out[0])
	}
}

// A request with no body on a credential route gets its credential at
// request headers (Envoy sends no body message for it in BUFFERED mode), and
// the agent's own credential headers are removed there for every request.
func TestBodylessCredentialRoute(t *testing.T) {
	newCredServer := func(t *testing.T, b *fakes.Broker) *Server {
		s, _ := newServer(t)
		s.IdentityHeader = "x-agent"
		s.Engine.Broker = b
		s.Engine.Routes = routesWith(func(route string, r *guard.Route) {
			if route == "crm" {
				r.Credential.Audience = "https://crm.example"
			}
		})
		return s
	}
	mutation := func(r *extprocv3.ProcessingResponse) (map[string]string, map[string]bool) {
		hm := r.GetRequestHeaders().GetResponse().GetHeaderMutation()
		if hm == nil {
			hm = r.GetRequestBody().GetResponse().GetHeaderMutation()
		}
		set, rm := map[string]string{}, map[string]bool{}
		for _, h := range hm.GetSetHeaders() {
			set[h.GetHeader().GetKey()] = string(h.GetHeader().GetRawValue())
		}
		for _, h := range hm.GetRemoveHeaders() {
			rm[h] = true
		}
		return set, rm
	}
	t.Run("GET is minted at headers", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		out := run(t, newCredServer(t, b), withAttributes(reqHeadersOnly(":method", "GET", ":path", "/v1/items", "x-agent", credAgent,
			"authorization", "Bearer agent-own-key", "cookie", "session=agent"), "xds.route_name", "crm"))
		set, rm := mutation(out[0])
		if b.Calls != 1 || set["authorization"] != "Bearer tok-1" || !rm["cookie"] || !rm["x-api-key"] || rm["authorization"] {
			t.Fatalf("calls %d set %v remove %v", b.Calls, set, rm)
		}
	})
	t.Run("GET with a credential in the query is refused", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		out := run(t, newCredServer(t, b), withAttributes(reqHeadersOnly(":method", "GET", ":path", "/v1/items?key=agent-own-key", "x-agent", credAgent), "xds.route_name", "crm"))
		if ir := out[0].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 || b.Calls != 0 {
			t.Fatalf("want 403 and no mint, got %v (calls %d)", out[0], b.Calls)
		}
	})
	t.Run("GET whose mint fails is refused", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}, Err: errors.New("no grant")}
		out := run(t, newCredServer(t, b), withAttributes(reqHeadersOnly(":method", "GET", ":path", "/v1/items", "x-agent", credAgent), "xds.route_name", "crm"))
		if ir := out[0].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
			t.Fatalf("want 403, got %v", out[0])
		}
	})
	t.Run("POST: stripped at headers, minted at the body", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		out := run(t, newCredServer(t, b), withAttributes(reqHeaders(":method", "POST", ":path", "/mcp", "x-agent", credAgent, "authorization", "Bearer agent-own-key"), "xds.route_name", "crm"),
			reqBody(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`))
		set, rm := mutation(out[0])
		if len(set) != 0 || !rm["authorization"] || !rm["cookie"] {
			t.Fatalf("headers phase: set %v remove %v", set, rm)
		}
		if set, _ := mutation(out[1]); b.Calls != 1 || set["authorization"] != "Bearer tok-1" {
			t.Fatalf("body phase: calls %d set %v", b.Calls, set)
		}
	})
	// A Gemini request with the agent's key in the query is stripped at
	// headers and refused at the body, before anything is minted.
	t.Run("POST with a credential in the query is refused at the body", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		out := run(t, newCredServer(t, b), withAttributes(reqHeaders(":method", "POST", ":path", "/v1beta/models/g:generateContent?oauth_token=agent-own", "x-agent", credAgent), "xds.route_name", "crm"),
			reqBody(`{"contents":[{"parts":[{"text":"hi"}]}]}`))
		if _, rm := mutation(out[0]); !rm["authorization"] || !rm["x-goog-api-key"] {
			t.Fatalf("headers phase: remove %v", rm)
		}
		if ir := out[1].GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 || b.Calls != 0 {
			t.Fatalf("want 403 and no mint, got %v (calls %d)", out[1], b.Calls)
		}
	})
	t.Run("route without a binding is untouched", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		out := run(t, newCredServer(t, b), reqHeadersOnly(":method", "GET", ":path", "/v1/items", "authorization", "Bearer k"))
		if set, rm := mutation(out[0]); b.Calls != 0 || len(set) != 0 || rm["authorization"] {
			t.Fatalf("calls %d set %v remove %v", b.Calls, set, rm)
		}
	})
}

// TestServerOptionsTakeAWholeBufferedBody: in BUFFERED mode Envoy sends a
// whole body in one message. A body the engine inspects (a request up to
// MaxRequest, a reply up to MaxReply) must reach it, not be refused by
// gRPC's 4 MiB default with RESOURCE_EXHAUSTED, which Envoy turns into a
// 500 before the guard sees the body.
func TestServerOptionsTakeAWholeBufferedBody(t *testing.T) {
	s, _ := newServer(t)
	s.Engine.Decode = guard.DecodeLimits{MaxRequestBytes: 6 << 20} // the reply limit stays 8 MiB
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(ServerOptions(s.Engine)...)
	extprocv3.RegisterExternalProcessorServer(gs, s)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(16<<20)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	chat := func(n int) string { return `{"messages":[{"role":"user","content":"` + strings.Repeat("a", n) + `"}]}` }
	reply := func(n int) string {
		return `{"choices":[{"message":{"role":"assistant","content":"` + strings.Repeat("b", n) + `"}}]}`
	}
	for _, tc := range []struct {
		name string
		in   []*extprocv3.ProcessingRequest
	}{
		{"a request at the request limit", []*extprocv3.ProcessingRequest{
			reqHeaders(":path", chatPath), reqBody(chat(int(s.Engine.MaxRequest()) - 64))}},
		{"a reply at the reply limit", []*extprocv3.ProcessingRequest{
			reqHeaders(":path", chatPath), reqBody(chat(8)), respHeaders(":status", "200"),
			respBody(reply(int(s.Engine.MaxReply()) - 128))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for i, r := range tc.in {
				if err := st.Send(r); err != nil {
					t.Fatalf("send %d: %v", i, err)
				}
				resp, err := st.Recv()
				if err != nil {
					t.Fatalf("message %d (%d bytes) refused: %v", i, len(r.String()), err)
				}
				if resp.GetImmediateResponse() != nil {
					t.Fatalf("message %d blocked: %v", i, resp.GetImmediateResponse())
				}
			}
		})
	}
}

// The reply's x-cigua-action is the stricter of the request's and the
// reply's actions, as the local guard sets it; a request-side
// rewrite never sends the header upstream.
func TestActionHeaderIsTheStricterOfBothLegs(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-DLP-001", Title: "PII", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
	})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		var out ports.DetectResult
		if bytes.Contains(c.Body, []byte("suspect")) {
			out.Detections = append(out.Detections, domain.Detection{ID: "CG-PI-001", Score: 0.9})
		}
		if i := bytes.Index(c.Body, []byte("a@b.co")); i >= 0 {
			out.Detections = append(out.Detections, domain.Detection{ID: "CG-DLP-001", Score: 0.9, Spans: []domain.Span{{Start: i, End: i + 6}}})
		}
		return out, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		act, fired := domain.ActionAllow, []any{}
		for _, d := range in["detections"].([]any) {
			id := d.(map[string]any)["id"].(string)
			fired = append(fired, id)
			act = domain.Stricter(act, map[string]domain.Action{"CG-PI-001": domain.ActionFlag, "CG-DLP-001": domain.ActionRedact}[id])
		}
		return domain.Decision{Action: act, Extra: map[string]any{"fired": fired}}
	}}}
	reported := func(rs ...*extprocv3.ProcessingResponse) string {
		got := ""
		for _, r := range rs {
			hm := r.GetResponseHeaders().GetResponse().GetHeaderMutation()
			if hm == nil {
				hm = r.GetResponseBody().GetResponse().GetHeaderMutation()
			}
			for _, h := range hm.GetSetHeaders() {
				if h.GetHeader().GetKey() == "x-cigua-action" {
					got = string(h.GetHeader().GetRawValue())
				}
			}
		}
		return got
	}
	ev := func(w string) string { return `data: {"choices":[{"delta":{"content":"` + w + `"}}]}` + "\n\n" }
	for _, tc := range []struct {
		name, prompt, reply string
		noInspect, windowed bool
		bodiless            bool // the reply has no body: its headers end the stream
		want                string
	}{
		{name: "clean both ways", prompt: "hello", reply: "ok", want: "allow"},
		{name: "flagged request, clean reply", prompt: "a suspect prompt", reply: "ok", want: "flag"},
		{name: "clean request, flagged reply", prompt: "hello", reply: "a suspect reply", want: "flag"},
		{name: "redacted request, clean reply", prompt: "mail a@b.co", reply: "ok", want: "redact"},
		{name: "flagged request, redacted reply", prompt: "a suspect prompt", reply: "mail a@b.co", want: "redact"},
		{name: "flagged request, replies not inspected", prompt: "a suspect prompt", reply: "ok", noInspect: true, want: "flag"},
		{name: "clean request, replies not inspected", prompt: "hello", reply: "ok", noInspect: true, want: "allow"},
		{name: "flagged request, reply without a body", prompt: "a suspect prompt", bodiless: true, want: "flag"},
		{name: "flagged request, windowed reply", prompt: "a suspect prompt", reply: "ok", windowed: true, want: "flag"},
		{name: "clean request, windowed reply", prompt: "hello", reply: "ok", windowed: true, want: "windowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insp := &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
			s := New(&guard.Engine{Inspect: insp}, &fakes.IDGen{})
			s.InspectResponses = !tc.noInspect
			if tc.windowed {
				s.Engine.Routes = windowed
			}
			in := []*extprocv3.ProcessingRequest{reqHeaders(":path", chatPath),
				reqBody(`{"stream":` + strconv.FormatBool(tc.windowed) + `,"messages":[{"role":"user","content":"` + tc.prompt + `"}]}`)}
			switch {
			case tc.bodiless:
				in = append(in, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extprocv3.HttpHeaders{
					Headers: headers("content-type", "application/json"), EndOfStream: true}}})
			case tc.windowed:
				in = append(in, respHeaders("content-type", "text/event-stream"), respChunk(ev(tc.reply)+"data: [DONE]\n\n", true))
			default:
				in = append(in, respHeaders("content-type", "application/json"), respBody(`{"choices":[{"message":{"role":"assistant","content":"`+tc.reply+`"}}]}`))
			}
			out := run(t, s, in...)
			for _, h := range out[1].GetRequestBody().GetResponse().GetHeaderMutation().GetSetHeaders() {
				if h.GetHeader().GetKey() == "x-cigua-action" {
					t.Fatal("x-cigua-action went upstream with the request")
				}
			}
			if got := reported(out[2:]...); got != tc.want {
				t.Fatalf("x-cigua-action %q, want %q", got, tc.want)
			}
		})
	}
}

// A request without a body gets no body message, so it is counted at its
// headers; one with a body is counted once, when the body is inspected.
func TestRequestLimitCountsEveryRequestOnce(t *testing.T) {
	s, _ := newServer(t)
	s.Engine.Requests = &guard.MinuteLimit{Limits: map[string]int{"r": 2}}
	s.TrustGatewayHeaders = true
	h := []string{":path", chatPath, "x-cigua-route", "r"}
	refused := func(out []*extprocv3.ProcessingResponse) bool {
		im := out[len(out)-1].GetImmediateResponse()
		return im != nil && im.GetStatus().GetCode() == 429
	}
	if refused(run(t, s, reqHeadersOnly(h...))) {
		t.Fatal("first request (no body) refused")
	}
	if refused(run(t, s, reqHeaders(h...), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))) {
		t.Fatal("second request refused: a request with a body was counted twice")
	}
	if !refused(run(t, s, reqHeadersOnly(h...))) {
		t.Fatal("third request without a body passed the limit")
	}
	if !refused(run(t, s, reqHeaders(h...), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))) {
		t.Fatal("fourth request passed the limit")
	}
}

// The reply is inspected with the question it answers, the request's last
// user message, buffered or in windows.
func TestReplyInspectionGetsTheQuestion(t *testing.T) {
	const reply = `{"choices":[{"message":{"role":"assistant","content":"Paris."}}]}`
	stream := `data: {"choices":[{"delta":{"content":"Paris."}}]}` + "\n\ndata: [DONE]\n\n"
	for _, tc := range []struct{ name, contentType, body string }{
		{"buffered", "application/json", reply},
		{"windowed", "text/event-stream", stream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newServer(t)
			s.Engine.Routes = windowed
			var queries []string
			funcs := s.Engine.Inspect.Detectors.(*fakes.Detectors).Funcs
			inner := funcs["d"]
			funcs["d"] = func(ctx context.Context, c domain.Content) (ports.DetectResult, error) {
				if c.Direction == domain.DirectionResponse {
					queries = append(queries, string(c.Query))
				}
				return inner(ctx, c)
			}
			run(t, s, reqHeaders(":path", chatPath), reqBody(`{"messages":[{"role":"user","content":"capital of France?"}]}`),
				respHeaders("content-type", tc.contentType), respBody(tc.body))
			if len(queries) == 0 || queries[0] != "capital of France?" {
				t.Fatalf("queries of the reply %q", queries)
			}
		})
	}
}

// An HTML part of an MCP reply passes the gateway path with a flag when no
// extractor serves HTML and its markup is clean, and is blocked when the
// markup hides an attack or its charset cannot be decoded.
func TestHTMLPartWithoutAnExtractor(t *testing.T) {
	reply := func(mediaType, body string) string {
		return `{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"mail://1","mimeType":"` + mediaType + `","blob":"` +
			base64.StdEncoding.EncodeToString([]byte("<html><body><p>hello</p>"+body+"</body></html>")) + `"}]}}`
	}
	for name, c := range map[string]struct {
		body   string
		passes bool
	}{
		"clean":                   {reply("text/html", ""), true},
		"an attack in a comment":  {reply("text/html", "<!-- attack -->"), false},
		"a charset nobody reads":  {reply("text/html; charset=utf-7", ""), false},
		"HTML that is also a ZIP": {reply("text/html", "PK\x03\x04"), false},
	} {
		s, _ := newServer(t)
		out := run(t, s, reqHeaders(":path", "/mcp", ":method", "POST"), reqBody(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"mail://1"}}`),
			respHeaders(":status", "200", "content-type", "application/json"), respBody(c.body))
		got := out[3].String()
		if blocked := strings.Contains(got, "Blocked by Cigua") || out[3].GetImmediateResponse() != nil; blocked == c.passes {
			t.Errorf("%s: passes %v, want %v: %s", name, !blocked, c.passes, got)
		}
	}
}
