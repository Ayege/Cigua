package extproc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
)

// sessionSources reads the session ids a request offers (ADR-0044). It is
// the one place the ext_proc path reads them: the framework hook's signed
// claim (x-cigua-session-claim), the gateway's session header (only when
// SessionHeader names one), and the client's own x-cigua-session and
// x-cigua-parent-session. guard.Engine.Session decides which counts.
func (s *Server) sessionSources(hm *corev3.HeaderMap) app.SessionSources {
	in := app.SessionSources{Claim: header(hm, guard.SessionClaimHeader), Client: header(hm, guard.ClientSessionHeader),
		ParentClient: header(hm, guard.ClientParentHeader)}
	if s.SessionHeader != "" {
		in.Gateway = header(hm, s.SessionHeader)
	}
	return in
}

// sessionClaimRemoval returns the claim header to remove from the forwarded
// request: it is meant for the guard, not the upstream.
func sessionClaimRemoval(hm *corev3.HeaderMap) []string {
	if header(hm, guard.SessionClaimHeader) == "" {
		return nil
	}
	return []string{strings.ToLower(guard.SessionClaimHeader)}
}

// Envoy's attributes of the downstream connection a request came on.
const (
	attrConnectionID  = "connection.id"
	attrSourceAddress = "source.address"
	attrSourcePort    = "source.port"
)

// envoyInstance names the Envoy a stream comes from: the address of the
// ext_proc peer, without its port, since one Envoy opens several gRPC
// connections. The guard sees it itself, so it needs no attribute. Envoys
// that reach the guard from one address (through a NAT or a proxy, or over
// loopback or a Unix socket) are one instance to it. Empty when the stream
// has no such address.
func envoyInstance(ctx context.Context) string {
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	switch a := pr.Addr.(type) {
	case *net.TCPAddr:
		if ip := a.AddrPort().Addr(); ip.IsValid() {
			return ip.Unmap().String()
		}
	case *net.UnixAddr:
		return "unix"
	}
	return ""
}

// connectionSession is the session id of the downstream connection attrs
// describe, on the Envoy instance names (ADR-0044 amendment 4):
// connection.id counts connections within one Envoy process, so it is
// hashed with the instance and the client's address and port. Every guard
// replica derives the same id. It is empty, so no connection session is
// used, when the instance, connection.id or source.address is missing.
func connectionSession(instance string, attrs map[string]*structpb.Value) string {
	id, number := attrs[attrConnectionID].GetKind().(*structpb.Value_NumberValue)
	address := attrs[attrSourceAddress].GetStringValue()
	if instance == "" || !number || address == "" {
		return ""
	}
	h := sha256.New()
	for _, part := range []string{"cigua-connection-session", instance, strconv.FormatFloat(id.NumberValue, 'f', -1, 64),
		address, strconv.FormatFloat(attrs[attrSourcePort].GetNumberValue(), 'f', -1, 64)} {
		fmt.Fprintf(h, "%d:%s", len(part), part) // lengths keep the parts apart
	}
	return "conn:" + hex.EncodeToString(h.Sum(nil))
}
