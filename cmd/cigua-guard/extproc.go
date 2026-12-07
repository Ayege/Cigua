package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"

	"github.com/ayege/cigua/adapters/inbound/extproc"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/core/domain"
)

// extprocOptions say how ext_proc is served (ADR-0042).
type extprocOptions struct {
	Addr string
	// GatewayIDs are the SPIFFE ids the gateway's client certificate may
	// carry (-gateway-id). Set, ext_proc is served with mTLS.
	GatewayIDs []string
	// TLS is the guard's own certificate and the bundle client
	// certificates must chain to (-svid-cert, -svid-key, -svid-bundle).
	TLS credentials.TLSFiles
	// InsecurePlaintext serves plaintext beyond loopback, trusting no peer.
	InsecurePlaintext bool
}

// extprocListener opens the ext_proc listener and returns the gRPC server
// options and the peer trust that go with it:
//
//   - with gateway ids: mTLS with the guard's certificate. Only a client
//     certificate that chains to the bundle and carries a gateway id
//     completes the handshake, and only that peer's identity and x-cigua-*
//     headers are read. The files are read again on each handshake, so a
//     rotated certificate needs no restart.
//   - without, on a loopback address or a Unix socket ("unix:/path"):
//     plaintext, and a peer on the host is the gateway (local mode).
//   - without, beyond loopback, with InsecurePlaintext: plaintext, and no
//     peer is trusted, so no request has an identity.
//
// Anything else is refused at start.
func extprocListener(o extprocOptions) (net.Listener, []grpc.ServerOption, extproc.PeerTrust, error) {
	path, unix := strings.CutPrefix(o.Addr, "unix:")
	switch {
	case len(o.GatewayIDs) > 0:
		if o.InsecurePlaintext {
			return nil, nil, extproc.PeerTrust{}, errors.New("-gateway-id serves ext_proc with mTLS; drop -insecure-extproc-plaintext")
		}
		if err := checkGatewayIDs(o.GatewayIDs); err != nil {
			return nil, nil, extproc.PeerTrust{}, err
		}
		if o.TLS.Cert == "" || o.TLS.Key == "" || o.TLS.Bundle == "" {
			return nil, nil, extproc.PeerTrust{}, errors.New("-gateway-id needs the guard's certificate: -svid-cert, -svid-key and -svid-bundle")
		}
		cfg, err := credentials.ServerTLS(o.TLS, o.GatewayIDs)
		if err != nil {
			return nil, nil, extproc.PeerTrust{}, err
		}
		lis, err := listen(path, unix)
		if err != nil {
			return nil, nil, extproc.PeerTrust{}, err
		}
		return lis, []grpc.ServerOption{grpc.Creds(grpccreds.NewTLS(cfg))}, extproc.PeerTrust{GatewayIDs: o.GatewayIDs}, nil
	case unix || isLoopback(o.Addr):
		lis, err := listen(path, unix)
		return lis, nil, extproc.PeerTrust{Local: true}, err
	case o.InsecurePlaintext:
		lis, err := listen(path, unix)
		return lis, nil, extproc.PeerTrust{}, err
	}
	return nil, nil, extproc.PeerTrust{}, fmt.Errorf("ext_proc on %q needs mTLS (ADR-0042): set -gateway-id with -svid-cert, -svid-key and -svid-bundle, "+
		"listen on loopback or a Unix socket (local mode), or pass -insecure-extproc-plaintext, which trusts no identity header", o.Addr)
}

// checkGatewayIDs refuses a gateway id that is not a SPIFFE id or pattern
// (domain.ValidateSPIFFEPattern), and one that names no workload: "*",
// "spiffe://*" or a whole trust domain would let every workload with a
// certificate from the bundle, agents included, act as the gateway.
func checkGatewayIDs(ids []string) error {
	for _, id := range ids {
		if err := domain.ValidateSPIFFEPattern(id); err != nil {
			return fmt.Errorf("gateway id: %w", err)
		}
		prefix := strings.TrimSuffix(strings.TrimSuffix(id, "*"), "/")
		if _, path, _ := strings.Cut(strings.TrimPrefix(prefix, "spiffe://"), "/"); path == "" {
			return fmt.Errorf("gateway id %q names no workload: give the gateway's SPIFFE id or a pattern below its trust domain", id)
		}
	}
	return nil
}

func listen(path string, unix bool) (net.Listener, error) {
	if !unix {
		return net.Listen("tcp", path)
	}
	// A socket left by a previous run is replaced; any other file is not.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	return net.Listen("unix", path)
}

// isLoopback reports whether a host:port address listens on loopback only.
// An empty host (":9002") listens on every interface.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
