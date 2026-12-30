package extproc

import (
	"context"
	"net"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/ayege/cigua/core/domain"
)

// peerStream is a fakeStream from the Envoy at addr.
type peerStream struct {
	*fakeStream
	addr net.Addr
}

func (p peerStream) Context() context.Context {
	if p.addr == nil {
		return context.Background()
	}
	return peer.NewContext(context.Background(), &peer.Peer{Addr: p.addr})
}

func envoyAt(ip string, port int) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: port} }

// downstream is what Envoy 1.40.2 sends for one request: the downstream
// connection's id (a number), "ip:port" and port.
func downstream() map[string]any {
	return map[string]any{"connection.id": 4, "source.address": "10.1.2.3:52000", "source.port": 52000}
}

// connSession runs one request from the Envoy at addr and returns the
// session and source the detectors saw.
func connSession(t *testing.T, s *Server, seen *[2]string, addr net.Addr, attrs map[string]any, hdr ...string) (string, string) {
	t.Helper()
	req := reqHeaders(append([]string{":path", chatPath, "x-forwarded-client-cert", "URI=" + vectorAgent}, hdr...)...)
	st, err := structpb.NewStruct(attrs)
	if err != nil {
		t.Fatal(err)
	}
	req.Attributes = map[string]*structpb.Struct{attributesKey: st}
	f := &fakeStream{in: []*extprocv3.ProcessingRequest{req, reqBody(`{"messages":[{"role":"user","content":"hi"}]}`)}}
	*seen = [2]string{}
	if err := s.Process(peerStream{f, addr}); err != nil {
		t.Fatal(err)
	}
	return seen[0], seen[1]
}

// The Envoy instance in a connection session is the address of the ext_proc
// peer: connection.id is unique in one Envoy process only, so two replicas
// send the same connection.id, address and port for two connections.
func TestConnectionSessionNamesTheEnvoyInstance(t *testing.T) {
	s, seen := sessionServer(t, domain.AgentPolicy{})
	s.SessionFromConnection = true
	a, source := connSession(t, s, seen, envoyAt("10.0.0.1", 40000), downstream())
	if !strings.HasPrefix(a, "conn:") || source != "connection" {
		t.Fatalf("session %q from %q, want a conn: id from connection", a, source)
	}
	if b, _ := connSession(t, s, seen, envoyAt("10.0.0.2", 40000), downstream()); b == a {
		t.Fatalf("two Envoy replicas with one connection.id and source port share session %q", a)
	}
	// One Envoy opens several gRPC connections to the guard, from several
	// ports, and may reach it IPv4-mapped.
	for _, addr := range []net.Addr{envoyAt("10.0.0.1", 40000), envoyAt("10.0.0.1", 40001), envoyAt("::ffff:10.0.0.1", 40002)} {
		if b, _ := connSession(t, s, seen, addr, downstream()); b != a {
			t.Fatalf("one Envoy, one connection, from %v: session %q then %q", addr, a, b)
		}
	}
	// Another replica of the guard derives the same id.
	other, otherSeen := sessionServer(t, domain.AgentPolicy{})
	other.SessionFromConnection = true
	if b, _ := connSession(t, other, otherSeen, envoyAt("10.0.0.1", 40000), downstream()); b != a {
		t.Fatalf("two guard replicas derive %q and %q for one connection", a, b)
	}
	for name, change := range map[string]any{"connection.id": 5, "source.address": "10.1.2.4:52000", "source.port": 52001} {
		attrs := downstream()
		attrs[name] = change
		if b, _ := connSession(t, s, seen, envoyAt("10.0.0.1", 40000), attrs); b == a || b == "" {
			t.Fatalf("another %s: session %q, the first was %q", name, b, a)
		}
	}
	// connection.id 0 is a connection.
	attrs := downstream()
	attrs["connection.id"] = 0
	if b, src := connSession(t, s, seen, envoyAt("10.0.0.1", 40000), attrs); b == "" || b == a || src != "connection" {
		t.Fatalf("connection.id 0: session %q from %q", b, src)
	}
}

// No part of the id is guessed: without the flag, the authenticated
// gateway, a peer address or both attributes there is no connection session.
func TestConnectionSessionNeedsEveryPart(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*Server)
		addr  net.Addr
		attrs func(map[string]any)
	}{
		{"off by default", func(s *Server) { s.SessionFromConnection = false }, envoyAt("10.0.0.1", 1), nil},
		{"not the gateway", func(s *Server) { s.Gateway = func(context.Context) bool { return false } }, envoyAt("10.0.0.1", 1), nil},
		{"no peer address", nil, nil, nil},
		{"a peer address that names no host", nil, &net.TCPAddr{}, nil},
		{"no connection.id", nil, envoyAt("10.0.0.1", 1), func(a map[string]any) { delete(a, "connection.id") }},
		{"connection.id is not a number", nil, envoyAt("10.0.0.1", 1), func(a map[string]any) { a["connection.id"] = "4" }},
		{"no source.address", nil, envoyAt("10.0.0.1", 1), func(a map[string]any) { delete(a, "source.address") }},
		{"an empty source.address", nil, envoyAt("10.0.0.1", 1), func(a map[string]any) { a["source.address"] = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, seen := sessionServer(t, domain.AgentPolicy{})
			s.SessionFromConnection = true
			if c.setup != nil {
				c.setup(s)
			}
			attrs := downstream()
			if c.attrs != nil {
				c.attrs(attrs)
			}
			if id, src := connSession(t, s, seen, c.addr, attrs); id != "" || src != "" {
				t.Fatalf("session %q from %q, want none", id, src)
			}
		})
	}
}

// A claim and the gateway's header come before the connection, the client's
// own id after it; a policy that expects signed claims does not take the
// connection for a dropped claim.
func TestConnectionSessionOrder(t *testing.T) {
	signed := domain.AgentPolicy{SessionKeys: []string{"k1"}}
	cases := []struct {
		name   string
		pol    domain.AgentPolicy
		hdr    []string
		source string
	}{
		{"a signed claim wins", signed, []string{"x-cigua-session-claim", vectorClaim}, "claim"},
		{"the gateway header wins", domain.AgentPolicy{}, []string{"x-jwt-sid", "gw-7"}, "gateway"},
		{"before the client's own id", domain.AgentPolicy{SessionSource: domain.SessionSourceClient}, []string{"x-cigua-session", "chosen"}, "connection"},
		{"a client id the policy does not accept", domain.AgentPolicy{}, []string{"x-cigua-session", "chosen"}, "connection"},
		{"a dropped claim stays unsigned", signed, nil, "unsigned"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, seen := sessionServer(t, c.pol)
			s.SessionFromConnection, s.SessionHeader = true, "x-jwt-sid"
			if _, src := connSession(t, s, seen, envoyAt("10.0.0.1", 1), downstream(), c.hdr...); src != c.source {
				t.Fatalf("session from %q, want %q", src, c.source)
			}
		})
	}
}
