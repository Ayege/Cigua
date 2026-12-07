package extproc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"testing"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

func tlsPeer(addr net.Addr, uris ...string) *peer.Peer {
	cert := &x509.Certificate{}
	for _, u := range uris {
		p, _ := url.Parse(u)
		cert.URIs = append(cert.URIs, p)
	}
	return &peer.Peer{Addr: addr, AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}}}
}

// ADR-0042 decisions 2 and 3: the gateway is a TLS peer whose verified
// certificate carries the gateway id, or, on a plaintext loopback or Unix
// socket listener (local mode), a peer on the same host. Nothing else is.
func TestPeerTrust(t *testing.T) {
	gwID := "spiffe://acme.dev/ns/envoy-gateway-system/sa/envoy"
	tcp := &net.TCPAddr{IP: net.ParseIP("10.0.0.7"), Port: 4000}
	lo := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 4000}
	lo6 := &net.TCPAddr{IP: net.ParseIP("::1"), Port: 4000}
	unix := &net.UnixAddr{Name: "@", Net: "unix"}
	mtls := PeerTrust{GatewayIDs: []string{gwID}}
	glob := PeerTrust{GatewayIDs: []string{"spiffe://acme.dev/ns/envoy-gateway-system/*"}}
	local := PeerTrust{Local: true}
	cases := []struct {
		name  string
		trust PeerTrust
		peer  *peer.Peer
		want  bool
	}{
		{"gateway certificate", mtls, tlsPeer(tcp, gwID), true},
		{"gateway certificate matched by a glob", glob, tlsPeer(tcp, gwID), true},
		{"another workload's certificate", mtls, tlsPeer(tcp, "spiffe://acme.dev/ns/apps/sa/agent"), false},
		{"glob does not reach another namespace", glob, tlsPeer(tcp, "spiffe://acme.dev/ns/apps/sa/agent"), false},
		{"two SPIFFE ids in one certificate", mtls, tlsPeer(tcp, gwID, "spiffe://acme.dev/ns/apps/sa/agent"), false},
		{"certificate without a SPIFFE id", mtls, tlsPeer(tcp), false},
		{"TLS without a verified chain", mtls, &peer.Peer{Addr: tcp, AuthInfo: credentials.TLSInfo{}}, false},
		{"TLS peer with no gateway id configured", local, tlsPeer(lo, gwID), false},
		{"plaintext peer on an mTLS server", mtls, &peer.Peer{Addr: lo}, false},
		{"loopback in local mode", local, &peer.Peer{Addr: lo}, true},
		{"IPv6 loopback in local mode", local, &peer.Peer{Addr: lo6}, true},
		{"Unix socket in local mode", local, &peer.Peer{Addr: unix}, true},
		{"pod address in local mode", local, &peer.Peer{Addr: tcp}, false},
		{"loopback when local mode is off", PeerTrust{}, &peer.Peer{Addr: lo}, false},
		{"no peer", mtls, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			if c.peer != nil {
				ctx = peer.NewContext(ctx, c.peer)
			}
			if got := c.trust.Gateway(ctx); got != c.want {
				t.Fatalf("Gateway() = %v, want %v", got, c.want)
			}
		})
	}
}
