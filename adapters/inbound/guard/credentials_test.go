package guard

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func brokerEngine(t *testing.T, b *fakes.Broker) *Engine {
	e, _ := newEngine(t)
	e.Broker = b
	e.CredentialRoute = func(route string) (CredentialRoute, bool) {
		if route == "crm" {
			return CredentialRoute{Audience: "https://crm.example"}, true
		}
		return CredentialRoute{}, false
	}
	return e
}

const lookupCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"}}}`

func TestUpstreamCredentialIsInjected(t *testing.T) {
	b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	e := brokerEngine(t, b)
	out := e.Request(context.Background(), Meta{Route: "crm", Path: "/mcp", Agent: "spiffe://a/b", Session: "t1"}, []byte(lookupCall))
	if out.Action != domain.ActionAllow || b.Calls != 1 {
		t.Fatalf("action %v calls %d (%v)", out.Action, b.Calls, out.Reasons)
	}
	if len(out.SetHeaders) != 1 || !strings.Contains(strings.Join(out.RemoveHeaders, ","), "authorization") {
		t.Fatalf("headers: set %v remove %v", out.SetHeaders, out.RemoveHeaders)
	}
	for _, r := range out.Reasons {
		for _, v := range out.SetHeaders {
			if strings.Contains(r, v) {
				t.Fatal("the credential must never appear in reasons")
			}
		}
	}
	if out := e.Request(context.Background(), Meta{Route: "chat", Path: "/mcp"}, []byte(lookupCall)); out.SetHeaders != nil || b.Calls != 1 {
		t.Fatal("routes without a credential audience are untouched")
	}
}

func TestCredentialMintingFailsClosed(t *testing.T) {
	cases := map[string]*fakes.Broker{
		"broker refuses":         {Err: errors.New("denied: no grant")},
		"credential for another": {Audience: "https://evil.example"},
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			b.Clock = fakes.Clock{T: time.Unix(0, 0)}
			e := brokerEngine(t, b)
			out := e.Request(context.Background(), Meta{Route: "crm", Path: "/mcp", Agent: "spiffe://a/b"}, []byte(lookupCall))
			if out.Action != domain.ActionBlock || out.SetHeaders != nil {
				t.Fatalf("want block without a credential, got %v %v", out.Action, out.SetHeaders)
			}
		})
	}
}

func TestBlockedRequestsMintNothing(t *testing.T) {
	b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	e := brokerEngine(t, b)
	denied := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all","arguments":{}}}`
	if out := e.Request(context.Background(), Meta{Route: "crm", Path: "/mcp"}, []byte(denied)); out.Action != domain.ActionBlock || b.Calls != 0 {
		t.Fatalf("a denied call must not get a credential: %v calls %d", out.Action, b.Calls)
	}
}

// awsBroker returns AWS credentials, as awsWebIdentity does.
type awsBroker struct{}

func (awsBroker) Mint(_ context.Context, r ports.MintRequest) (ports.Credential, error) {
	return ports.Credential{Audience: r.Audience, Fields: map[string]string{
		"access_key_id": "ASIAEXAMPLE", "secret_access_key": "secret", "session_token": "tok", "region": "us-east-1"}}, nil
}

// G7: AWS credentials sign the forwarded request; the signature verifies
// against an independent signing of the same request, and the agent's own
// credential headers are removed.
func TestAWSCredentialsSignTheForwardedRequest(t *testing.T) {
	e, _ := newEngine(t)
	e.Broker = awsBroker{}
	e.Now = func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) }
	e.CredentialRoute = func(string) (CredentialRoute, bool) {
		return CredentialRoute{Audience: "bedrock-runtime.us-east-1.amazonaws.com"}, true
	}
	body := `{"messages":[{"role":"user","content":"hi"}]}`
	m := Meta{Route: "bedrock", Path: "/model/m/converse", Method: "POST", Agent: "spiffe://a/b"}
	out := e.Request(context.Background(), m, []byte(body))
	if out.Action == domain.ActionBlock {
		t.Fatalf("blocked: %v", out.Reasons)
	}
	auth := out.SetHeaders["authorization"]
	if !strings.Contains(auth, "Credential=ASIAEXAMPLE/20261202/us-east-1/bedrock/aws4_request") || out.SetHeaders["x-amz-security-token"] != "tok" {
		t.Fatalf("signing headers: %v", out.SetHeaders)
	}
	u, _ := url.Parse("https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse")
	h := http.Header{}
	credentials.SigV4{Region: "us-east-1", Service: "bedrock"}.Sign("POST", u, h, []byte(body),
		credentials.AWSCredentials{AccessKeyID: "ASIAEXAMPLE", SecretAccessKey: "secret", SessionToken: "tok"}, e.Now())
	if h.Get("Authorization") != auth {
		t.Fatalf("signature does not match an independent signing:\n%s\n%s", auth, h.Get("Authorization"))
	}
	for _, r := range out.RemoveHeaders {
		if _, set := out.SetHeaders[r]; set {
			t.Fatalf("header %s is both removed and set", r)
		}
	}
	found := false
	for _, r := range out.RemoveHeaders {
		found = found || r == "x-api-key"
	}
	if !found {
		t.Fatal("the agent's own credential headers must be removed")
	}
}

func TestAWSSigningRefusesUnknownService(t *testing.T) {
	e, _ := newEngine(t)
	e.Broker = awsBroker{}
	e.CredentialRoute = func(string) (CredentialRoute, bool) { return CredentialRoute{Audience: "api.example.com"}, true }
	if out := e.Request(context.Background(), Meta{Route: "x", Path: "/"}, []byte(`{}`)); out.Action != domain.ActionBlock {
		t.Fatalf("a host whose AWS region cannot be told must fail closed, got %v", out.Action)
	}
}
