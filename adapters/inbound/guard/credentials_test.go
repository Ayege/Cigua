package guard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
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

// T189 (ADR-0042): a request without an identity (a peer that is not the
// authenticated gateway, or no identity header) gets no credential, and the
// broker is not asked.
func TestNoCredentialWithoutIdentity(t *testing.T) {
	b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	e := brokerEngine(t, b)
	out := e.Request(context.Background(), Meta{Route: "crm", Path: "/mcp", Session: "t1"}, []byte(lookupCall))
	if out.Action != domain.ActionBlock || b.Calls != 0 || len(out.SetHeaders) != 0 || !strings.Contains(strings.Join(out.Reasons, ";"), "no authenticated identity") {
		t.Fatalf("action %v calls %d set %v reasons %v", out.Action, b.Calls, out.SetHeaders, out.Reasons)
	}
}

// TestAgentCredentialHeadersAreAllDropped: every header that can carry the
// agent's own credential is removed on a credential route (critical-code §5),
// including cookies and Azure API Management keys (B166).
func TestAgentCredentialHeadersAreAllDropped(t *testing.T) {
	b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	e := brokerEngine(t, b)
	out := e.Request(context.Background(), Meta{Route: "crm", Path: "/mcp", Agent: "spiffe://a/b", Session: "t1"}, []byte(lookupCall))
	if out.Action != domain.ActionAllow {
		t.Fatalf("action %v (%v)", out.Action, out.Reasons)
	}
	removed := map[string]bool{}
	for _, h := range out.RemoveHeaders {
		removed[h] = true
	}
	for h := range out.SetHeaders {
		removed[h] = true // replaced by the minted credential
	}
	for _, h := range []string{"authorization", "proxy-authorization", "x-api-key", "api-key", "x-goog-api-key",
		"ocp-apim-subscription-key", "cookie", "x-amz-security-token"} {
		if !removed[h] {
			t.Errorf("%s is forwarded beside the minted credential", h)
		}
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

// TestMintErrorStaysOutOfTheReply: the broker's error text can name grants,
// sources and token endpoints; the agent gets a fixed reason (B168).
func TestMintErrorStaysOutOfTheReply(t *testing.T) {
	secret := "denied: no grant for agent in source keycloak.internal"
	b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}, Err: errors.New(secret)}
	e := brokerEngine(t, b)
	out := e.Request(context.Background(), Meta{Route: "crm", Path: "/mcp", Agent: "spiffe://a/b"}, []byte(lookupCall))
	if out.Action != domain.ActionBlock {
		t.Fatalf("want block, got %v", out.Action)
	}
	all := strings.Join(out.Reasons, "\n")
	for _, v := range out.Verdicts {
		all += "\n" + strings.Join(v.Reasons, "\n")
	}
	if strings.Contains(all, "keycloak") || strings.Contains(all, "no grant") {
		t.Fatalf("the broker's error reached the agent: %q", all)
	}
	if !strings.Contains(all, mintFailedReason) {
		t.Fatalf("want the fixed reason, got %q", all)
	}
}

// TestMintFailureLogCapsRequestValues (B174): the log line of a failed mint
// names the route, agent and request id the request carried, capped by
// domain.CapField.
func TestMintFailureLogCapsRequestValues(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	defer slog.SetDefault(prev)
	e := brokerEngine(t, &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}, Err: errors.New("denied")})
	e.CredentialRoute = func(string) (CredentialRoute, bool) { return CredentialRoute{Audience: "https://crm.example"}, true }
	forged := strings.Repeat("é", 200) + "\nlevel=INFO msg=forged"
	e.Request(context.Background(), Meta{Route: forged, Path: "/mcp", Agent: forged, RequestID: forged}, []byte(lookupCall))
	var rec map[string]any
	line, _, _ := strings.Cut(buf.String(), "\n")
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("log line %q: %v", line, err)
	}
	for _, k := range []string{"route", "agent", "request_id"} {
		s, _ := rec[k].(string)
		if s == "" || len(s) > domain.MaxFieldBytes || strings.Contains(s, "\n") || !utf8.ValidString(s) {
			t.Errorf("%s: %q (%d bytes)", k, s, len(s))
		}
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

// awsCreds are the credentials awsBroker mints.
var awsCreds = credentials.AWSCredentials{AccessKeyID: "ASIAEXAMPLE", SecretAccessKey: credtest.AWSSecret, SessionToken: "tok"}

// awsBroker returns AWS credentials, as awsWebIdentity does: awsCreds, or
// awsCreds with secret as the secret access key.
type awsBroker struct{ secret string }

func (b awsBroker) Mint(_ context.Context, r ports.MintRequest) (ports.Credential, error) {
	return ports.Credential{Audience: r.Audience, Fields: map[string]string{
		"access_key_id": awsCreds.AccessKeyID, "secret_access_key": cmp.Or(b.secret, awsCreds.SecretAccessKey), "session_token": awsCreds.SessionToken, "region": "us-east-1"}}, nil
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
	if err := (credentials.SigV4{Region: "us-east-1", Service: "bedrock"}).Sign("POST", u, h, []byte(body), awsCreds, e.Now()); err != nil {
		t.Fatal(err)
	}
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

// B427: a minted secret too short for strict FIPS mode blocks the request
// with a reason; it used to panic in crypto/hmac and crash the guard.
func TestAWSSigningRefusesAShortSecretUnderFIPSOnly(t *testing.T) {
	if !credtest.FIPSOnly(t) {
		return
	}
	e, _ := newEngine(t)
	e.Broker = awsBroker{secret: "minio123"}
	e.CredentialRoute = func(string) (CredentialRoute, bool) {
		return CredentialRoute{Audience: "bedrock-runtime.us-east-1.amazonaws.com"}, true
	}
	out := e.Request(context.Background(), Meta{Route: "bedrock", Path: "/model/m/converse", Method: "POST", Agent: "spiffe://a/b"}, []byte(`{}`))
	if out.Action != domain.ActionBlock || out.SetHeaders["authorization"] != "" ||
		!strings.Contains(strings.Join(out.Reasons, " "), "FIPS 140-only") {
		t.Fatalf("action %v, headers %v, reasons %v", out.Action, out.SetHeaders, out.Reasons)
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

func TestQueryCredentialIsRefusedOnACredentialRoute(t *testing.T) {
	const secret = "AIzaSECRETSECRET"
	for _, path := range []string{
		"/mcp?key=" + secret,                  // the Gemini API key parameter
		"/mcp?alt=sse&KEY=" + secret,          // names are compared without case
		"/mcp?a=1;api%5Fkey=" + secret,        // ";" separates too, names are percent-decoded
		"/mcp?access_token=" + secret + "#f",  // bearer token in the query
		"/mcp?oauth_token=" + secret,          // Google's other OAuth parameter (Gemini discovery document, B48)
		"/mcp?subscription-key=" + secret,     // Azure API Management's query key (B48)
		"/model/x/invoke?X-Amz-Signature=abc", // a presigned URL
		"/mcp?%zz=1",                          // unreadable: not forwarded with a credential
	} {
		b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
		e := brokerEngine(t, b)
		out := e.Request(context.Background(), Meta{Route: "crm", Path: path, Agent: "spiffe://a/b", Session: "t1"}, []byte(lookupCall))
		if out.Action != domain.ActionBlock || b.Calls != 0 || len(out.SetHeaders) != 0 {
			t.Fatalf("%s: action %v status %d minted %d set %v reasons %v", path, out.Action, out.Status, b.Calls, out.SetHeaders, out.Reasons)
		}
		if strings.Contains(strings.Join(out.Reasons, " "), secret) {
			t.Fatalf("%s: the reason must name the parameter, never its value", path)
		}
	}
	b := &fakes.Broker{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	e := brokerEngine(t, b)
	// Ordinary parameters pass, and routes without a credential are untouched.
	if out := e.Request(context.Background(), Meta{Route: "crm", Path: "/mcp?alt=sse&keys=1&monkey=2", Agent: "spiffe://a/b", Session: "t1"}, []byte(lookupCall)); out.Action != domain.ActionAllow || b.Calls != 1 {
		t.Fatalf("ordinary query: %v %v", out.Action, out.Reasons)
	}
	if out := e.Request(context.Background(), Meta{Route: "chat", Path: "/mcp?key=" + secret}, []byte(lookupCall)); out.Action == domain.ActionBlock && strings.Contains(strings.Join(out.Reasons, " "), "query string") {
		t.Fatal("a route without a credential audience keeps the caller's own key")
	}
}

func FuzzQueryCredential(f *testing.F) {
	for _, s := range []string{"/a?key=1", "/a?%zz", "/a?a=1;b=2&c", "", "?", "/a?#key=1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		name, found := queryCredential(path)
		if name != "" && (!found || !queryCredentials[name]) {
			t.Fatalf("%q: reported %q", path, name)
		}
	})
}

// B49: SigV4 covers the payload hash. A redaction of a body the agent signed
// is a block unless the guard signs the forwarded request itself, which it
// does on an AWS credential route, over the redacted bytes.
func TestRedactionOfASignedBody(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[{"text":"mail a.b@c.de"}]}]}`
	m := Meta{Route: "bedrock", Path: "/model/m/converse", Method: "POST", Agent: "spiffe://a/b", SignedBody: true}
	t.Run("the agent's signature: blocked", func(t *testing.T) {
		e, _ := newEngine(t)
		out := e.Request(context.Background(), m, []byte(body))
		if out.Action != domain.ActionBlock || out.Mutated || !strings.Contains(strings.Join(out.Reasons, " "), "signed") {
			t.Fatalf("action %v mutated %v reasons %v", out.Action, out.Mutated, out.Reasons)
		}
	})
	t.Run("unsigned: redacted", func(t *testing.T) {
		e, _ := newEngine(t)
		unsigned := m
		unsigned.SignedBody = false
		if out := e.Request(context.Background(), unsigned, []byte(body)); out.Action != domain.ActionRedact || !out.Mutated {
			t.Fatalf("action %v mutated %v", out.Action, out.Mutated)
		}
	})
	t.Run("the guard signs: redacted and signed over the redacted body", func(t *testing.T) {
		e, _ := newEngine(t)
		e.Broker = awsBroker{}
		e.Now = func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) }
		e.CredentialRoute = func(string) (CredentialRoute, bool) {
			return CredentialRoute{Audience: "bedrock-runtime.us-east-1.amazonaws.com"}, true
		}
		out := e.Request(context.Background(), m, []byte(body))
		if out.Action != domain.ActionRedact || !out.Mutated || strings.Contains(string(out.Body), "a.b@c.de") {
			t.Fatalf("action %v mutated %v body %s (%v)", out.Action, out.Mutated, out.Body, out.Reasons)
		}
		u, _ := url.Parse("https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse")
		h := http.Header{}
		if err := (credentials.SigV4{Region: "us-east-1", Service: "bedrock"}).Sign("POST", u, h, out.Body, awsCreds, e.Now()); err != nil {
			t.Fatal(err)
		}
		if h.Get("Authorization") != out.SetHeaders["authorization"] {
			t.Fatal("the signature must cover the redacted body that is forwarded")
		}
	})
}

func TestSignsBody(t *testing.T) {
	sig := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261202/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc"
	for _, c := range []struct {
		path string
		auth []string
		want bool
	}{
		{"/model/m/converse", []string{sig}, true},
		{"/model/m/converse", []string{"aws4-ecdsa-p256-sha256 Credential=x"}, true}, // SigV4a, any case
		{"/model/m/converse", []string{"Bearer t", sig}, true},                       // any line
		{"/model/m/converse?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc", nil, true},
		{"/model/m/converse?x%2Damz%2Dsignature=abc", nil, true},
		{"/model/m/converse", []string{"Bearer t"}, false},
		{"/model/m/converse?X-Amz-Date=20261202T100000Z", nil, false},
		{"/model/m/converse", nil, false},
	} {
		if got := SignsBody(c.path, c.auth); got != c.want {
			t.Errorf("%s %v: %v, want %v", c.path, c.auth, got, c.want)
		}
	}
}
