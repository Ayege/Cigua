package pluginrt

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
)

// Transport to gRPC plugins (ADR-0046 decision 1). A plugin sees all
// inspected content, and since the guard validates its replies (decision
// 2), the remaining risk is an endpoint that is not the plugin: it could
// read the content and answer "clean". So the guard reaches a plugin over
// mTLS, presenting its own certificate and pinning the plugin's identity,
// and plaintext stays for loopback addresses and Unix sockets, where
// nothing else is on the path. Plaintext to any other address needs
// plaintext: true, an explicit opt-out for development.

// checkTransport validates how a plugin is reached.
func checkTransport(sp PluginSpec) error {
	switch {
	case sp.TLS && sp.Plaintext:
		return fmt.Errorf("plugin %s: tls and plaintext exclude each other", sp.Name)
	case sp.TLS:
		if err := mtls.CheckIdentities(sp.Identity); err != nil {
			return fmt.Errorf("plugin %s: tls needs an identity to pin (ADR-0046): %w", sp.Name, err)
		}
		if f := sp.ClientTLS; f.Cert == "" || f.Key == "" || f.Bundle == "" {
			return fmt.Errorf("plugin %s: tls needs the caller's certificate, key and trust bundle (the plugins file's tls block, or --tls-cert, --tls-key and --tls-bundle)", sp.Name)
		}
	case len(sp.Identity) > 0:
		return fmt.Errorf("plugin %s: identity is pinned over TLS only; set tls: true", sp.Name)
	case !sp.Plaintext && !localEndpoint(sp.Endpoint):
		return fmt.Errorf("plugin %s: plaintext to %s refused: anything on the path could read the content and answer for the plugin. "+
			"Set tls: true with the plugin's identity (ADR-0046), or plaintext: true for development", sp.Name, sp.Endpoint)
	}
	return nil
}

// Transports reports how specs are reached (ADR-0074): tls is false when
// one is reached in plaintext beyond loopback or a Unix socket
// (plaintext: true), pinned is false when one is reached without mTLS at
// all, on loopback too. Both are true for no specs.
func Transports(specs []PluginSpec) (tls, pinned bool) {
	tls, pinned = true, true
	for _, sp := range specs {
		if sp.TLS {
			continue // checkTransport: tls always pins an identity
		}
		pinned = false
		if !localEndpoint(sp.Endpoint) {
			tls = false
		}
	}
	return tls, pinned
}

// localEndpoint reports a gRPC target on a Unix socket or a loopback
// address (127.0.0.0/8, ::1 or "localhost").
func localEndpoint(target string) bool {
	if strings.HasPrefix(target, "unix:") || strings.HasPrefix(target, "unix-abstract:") {
		return true
	}
	for _, scheme := range []string{"dns:///", "passthrough:///"} {
		target = strings.TrimPrefix(target, scheme)
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = strings.Trim(target, "[]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Dial connects to a gRPC plugin over the transport its spec names
// (checkTransport): mTLS with the caller's certificate and the plugin's
// pinned identity, or plaintext to a local endpoint (or with plaintext).
func Dial(sp PluginSpec) (*grpc.ClientConn, error) {
	if sp.Endpoint == "" {
		return nil, errors.New("endpoint required")
	}
	if err := checkTransport(sp); err != nil {
		return nil, err
	}
	creds := insecure.NewCredentials()
	if sp.TLS {
		cfg, err := mtls.PinnedClientTLS(sp.ClientTLS, sp.Identity)
		if err != nil {
			return nil, fmt.Errorf("plugin %s: %w", sp.Name, err)
		}
		creds = grpccreds.NewTLS(cfg)
	}
	return grpc.NewClient(sp.Endpoint, grpc.WithTransportCredentials(creds))
}
