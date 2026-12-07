// Package pluginserve is what a Go plugin needs to serve the plugin
// contract beyond the generated stubs: TLS from files (ADR-0046 decision
// 1). The guard reaches a plugin that is not on loopback or a Unix socket
// over mTLS only, and pins its identity.
//
//	opts, mode, err := pluginserve.Options(os.Getenv)
//	if err != nil { log.Fatal(err) }
//	s := grpc.NewServer(opts...)
//	log.Printf("listening on %s (%s)", lis.Addr(), mode)
//
// The variables are the Python SDK's: CIGUA_TLS_CERT, CIGUA_TLS_KEY and
// CIGUA_TLS_BUNDLE name the plugin's certificate, its key and the bundle
// that signs its clients' certificates (an X.509-SVID from the SPIFFE CSI
// driver or spiffe-helper, or a cert-manager Certificate's Secret), read
// again on every handshake. CIGUA_TLS_CLIENTS optionally lists the client
// identities accepted (SPIFFE ids, a trailing "*" allowed, or DNS names);
// without it any client the bundle signs is accepted.
package pluginserve

import (
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"

	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
)

// Options returns the gRPC server options for a plugin: TLS from the
// CIGUA_TLS_* files when CIGUA_TLS_CERT is set, plaintext otherwise, and
// the mode ("mTLS" or "plaintext") for the start-up log line.
func Options(getenv func(string) string, extra ...grpc.ServerOption) ([]grpc.ServerOption, string, error) {
	cfg, err := mtls.ServerTLSFromEnv(getenv)
	if err != nil {
		return nil, "", err
	}
	if cfg == nil {
		return extra, "plaintext", nil
	}
	return append(append([]grpc.ServerOption(nil), extra...), grpc.Creds(grpccreds.NewTLS(cfg))), "mTLS", nil
}
