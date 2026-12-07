package extproc

import (
	"context"
	"net"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	creds "github.com/ayege/cigua/adapters/outbound/credentials"
)

// PeerTrust decides whether the peer of an ext_proc stream is the gateway
// (ADR-0042). Only the gateway's identity headers (XFCC, the identity
// header) and x-cigua-* headers are read; any other peer's request has no
// identity, and zero trust blocks its tool calls (CG-AG-004).
type PeerTrust struct {
	// GatewayIDs are the SPIFFE ids (a trailing "*" matches any suffix) the
	// gateway's client certificate may carry, on an mTLS listener.
	GatewayIDs []string
	// Local trusts a plaintext peer on the loopback interface or a Unix
	// socket: local mode, where the gateway runs on the guard's host or in
	// its pod and the host is the boundary.
	Local bool
}

// Gateway reports whether the stream in ctx comes from the gateway.
func (p PeerTrust) Gateway(ctx context.Context) bool {
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	if ti, ok := pr.AuthInfo.(credentials.TLSInfo); ok {
		// The TLS stack verified the chain against the trust bundle (and
		// the handshake checked the id too); the id is checked again here
		// so a server built without that check still trusts no one else.
		chains := ti.State.VerifiedChains
		if len(p.GatewayIDs) == 0 || len(chains) == 0 || len(chains[0]) == 0 {
			return false
		}
		id := creds.SPIFFEID(chains[0][0])
		return id != "" && creds.MatchID(p.GatewayIDs, id)
	}
	if !p.Local || len(p.GatewayIDs) > 0 {
		return false
	}
	switch a := pr.Addr.(type) {
	case *net.TCPAddr:
		return a.IP.IsLoopback()
	case *net.UnixAddr:
		return true
	}
	return false
}
