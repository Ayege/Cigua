package guard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports/fakes"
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
