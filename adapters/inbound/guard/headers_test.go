package guard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// B153: a request that asks to leave HTTP (CONNECT, extended CONNECT with
// :protocol, or an Upgrade such as WebSocket or h2c) is refused at headers:
// after the switch the guard sees no more messages, so nothing on the tunnel
// would be inspected.
func TestTunnelsAreRefused(t *testing.T) {
	cases := []struct {
		name, method, upgrade, protocol string
		refused                         bool
	}{
		{"CONNECT", "CONNECT", "", "", true},
		{"CONNECT in lower case", "connect", "", "", true},
		{"WebSocket upgrade", "GET", "websocket", "", true},
		{"h2c upgrade", "GET", "h2c", "", true},
		{"extended CONNECT (RFC 8441)", "CONNECT", "", "websocket", true},
		{":protocol on another method", "GET", "", "websocket", true},
		{"plain POST", "POST", "", "", false},
		{"plain GET", "GET", "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t)
			out, refused := e.RefuseTunnel(Meta{RequestID: "r", Method: c.method, Path: "/v1/chat/completions"}, c.upgrade, c.protocol)
			if refused != c.refused {
				t.Fatalf("refused=%v, want %v", refused, c.refused)
			}
			if !refused {
				return
			}
			if out.Action != domain.ActionBlock || out.Status != http.StatusForbidden || !json.Valid(out.Body) {
				t.Fatalf("want a 403 block with a JSON body, got %v %d %s", out.Action, out.Status, out.Body)
			}
		})
	}
}

// B167: on a credential route the request-headers phase removes every header
// that can carry the agent's own credential. A request with no body (a GET,
// a stream open) has no body phase in Envoy's BUFFERED mode, so its
// credential is minted there too; a request with a body is minted when the
// body is inspected.
func TestCredentialHeadersPhase(t *testing.T) {
	agentHeaders := []string{"authorization", "proxy-authorization", "x-api-key", "api-key", "x-goog-api-key",
		"ocp-apim-subscription-key", "cookie", "x-amz-security-token", "x-amz-date", "x-amz-content-sha256"}
	removes := func(out Outcome, want []string) bool {
		got := map[string]bool{}
		for _, h := range out.RemoveHeaders {
			got[h] = true
		}
		for _, h := range want {
			if !got[h] {
				return false
			}
		}
		return true
	}
	m := Meta{RequestID: "r", Route: "crm", Path: "/v1/items", Method: "GET", Agent: "spiffe://a/b"}

	t.Run("a body follows: strip only", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		out := brokerEngine(t, b).CredentialHeaders(context.Background(), m, false)
		if out.Action != domain.ActionAllow || b.Calls != 0 || len(out.SetHeaders) != 0 || !removes(out, agentHeaders) {
			t.Fatalf("action %v calls %d set %v remove %v", out.Action, b.Calls, out.SetHeaders, out.RemoveHeaders)
		}
	})
	t.Run("no body: strip and mint", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		out := brokerEngine(t, b).CredentialHeaders(context.Background(), m, true)
		if out.Action != domain.ActionAllow || b.Calls != 1 || out.SetHeaders["authorization"] != "Bearer tok-1" {
			t.Fatalf("action %v calls %d set %v (%v)", out.Action, b.Calls, out.SetHeaders, out.Reasons)
		}
		if !removes(out, agentHeaders[1:]) {
			t.Fatalf("agent credentials kept: remove %v", out.RemoveHeaders)
		}
		for _, h := range out.RemoveHeaders {
			if h == "authorization" {
				t.Fatal("a header is both removed and set in one mutation")
			}
		}
	})
	t.Run("no body, credential in the query: refused", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		mq := m
		mq.Path = "/v1/items?key=agent-own-key"
		out := brokerEngine(t, b).CredentialHeaders(context.Background(), mq, true)
		if out.Action != domain.ActionBlock || out.Status != http.StatusForbidden || b.Calls != 0 || !json.Valid(out.Body) {
			t.Fatalf("action %v status %d calls %d body %s", out.Action, out.Status, b.Calls, out.Body)
		}
	})
	t.Run("no body, mint fails: refused", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}, Err: errors.New("no grant")}
		out := brokerEngine(t, b).CredentialHeaders(context.Background(), m, true)
		if out.Action != domain.ActionBlock || out.Status != http.StatusForbidden || len(out.SetHeaders) != 0 {
			t.Fatalf("action %v status %d set %v", out.Action, out.Status, out.SetHeaders)
		}
	})
	t.Run("no body, AWS route: signed over the empty body", func(t *testing.T) {
		e, _ := newEngine(t)
		e.Broker = awsBroker{}
		e.Now = func() time.Time { return time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC) }
		e.CredentialRoute = func(string) (CredentialRoute, bool) {
			return CredentialRoute{Audience: "bedrock.us-east-1.amazonaws.com"}, true
		}
		ma := Meta{RequestID: "r", Route: "bedrock", Path: "/foundation-models", Method: "GET", Agent: "spiffe://a/b"}
		out := e.CredentialHeaders(context.Background(), ma, true)
		u, _ := url.Parse("https://bedrock.us-east-1.amazonaws.com/foundation-models")
		h := http.Header{}
		credentials.SigV4{Region: "us-east-1", Service: "bedrock"}.Sign("GET", u, h, nil,
			credentials.AWSCredentials{AccessKeyID: "ASIAEXAMPLE", SecretAccessKey: "secret", SessionToken: "tok"}, e.Now())
		if out.Action != domain.ActionAllow || out.SetHeaders["authorization"] == "" || out.SetHeaders["authorization"] != h.Get("Authorization") {
			t.Fatalf("action %v (%v): signature %q, want an independent signing %q", out.Action, out.Reasons, out.SetHeaders["authorization"], h.Get("Authorization"))
		}
	})
	t.Run("route without a credential binding: untouched", func(t *testing.T) {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		mo := m
		mo.Route = "chat"
		out := brokerEngine(t, b).CredentialHeaders(context.Background(), mo, true)
		if out.Action != domain.ActionAllow || b.Calls != 0 || len(out.RemoveHeaders) != 0 || len(out.SetHeaders) != 0 {
			t.Fatalf("action %v calls %d set %v remove %v", out.Action, b.Calls, out.SetHeaders, out.RemoveHeaders)
		}
	})
}

// B152: repeated header lines are one field (RFC 9110 §5.3): HeaderList
// joins them with ", " in order, without empty values.
func TestHeaderList(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"gzip"}, "gzip"},
		{[]string{"identity", "gzip"}, "identity, gzip"},
		{[]string{"gzip", "", " br "}, "gzip, br"},
	}
	for _, c := range cases {
		if got := HeaderList(c.in); got != c.want {
			t.Errorf("HeaderList(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
