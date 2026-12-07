package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Plugin mTLS (ADR-0046 decision 1). The guard reaches detector and
// extractor plugins over mTLS and pins each plugin's identity; a plugin
// serves TLS from the same kind of files and may name the clients it
// accepts. An identity is a SPIFFE id pattern (an X.509-SVID from the
// SPIFFE CSI driver or spiffe-helper) or, for a certificate without a
// SPIFFE id (a cert-manager Certificate with DNS names only), a DNS name.
// The files are read again on every handshake, so rotation needs no
// restart.

// CheckIdentities validates the identities a peer may be named by: SPIFFE
// id patterns (domain.ValidateSPIFFEPattern) that do not match every id,
// or exact DNS names. There must be at least one.
func CheckIdentities(ids []string) error {
	if len(ids) == 0 {
		return errors.New("no identity: name the SPIFFE id or DNS name the peer presents")
	}
	for _, id := range ids {
		if strings.HasPrefix(strings.ToLower(id), "spiffe:") {
			if id == "spiffe://*" {
				return fmt.Errorf("identity %q matches every SPIFFE id; name the peer", id)
			}
			if err := domain.ValidateSPIFFEPattern(id); err != nil {
				return fmt.Errorf("identity %q: %w", id, err)
			}
			continue
		}
		if !dnsName(id) {
			return fmt.Errorf("identity %q is neither a SPIFFE id (spiffe://...) nor a DNS name", id)
		}
	}
	return nil
}

// dnsName reports an exact DNS name: labels of letters, digits and '-',
// separated by dots (no wildcard, scheme, port or space).
func dnsName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !dnsChar(label[i]) {
				return false
			}
		}
	}
	return true
}

// dnsChar reports a letter, a digit or '-'.
func dnsChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

// MatchIdentity reports whether cert is one of identities: its SPIFFE id
// (valid by the standard, B192) matches a SPIFFE pattern, or it is valid
// for a DNS name in identities.
func MatchIdentity(identities []string, cert *x509.Certificate) bool {
	id := SPIFFEID(cert)
	validID := id != "" && domain.ValidSPIFFEID(id)
	for _, want := range identities {
		if strings.HasPrefix(want, "spiffe://") {
			if validID && MatchID([]string{want}, id) {
				return true
			}
			continue
		}
		if cert.VerifyHostname(want) == nil {
			return true
		}
	}
	return false
}

// PinnedClientTLS presents the caller's certificate and accepts only a
// server whose certificate the bundle signs (server auth) and that is one
// of identities (MatchIdentity).
func PinnedClientTLS(f Files, identities []string) (*tls.Config, error) {
	if err := CheckIdentities(identities); err != nil {
		return nil, err
	}
	if _, _, err := f.load(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, _, err := f.load()
			return &cert, err
		},
		// The peer is identified by MatchIdentity after the chain is
		// verified against the bundle, in VerifyConnection, which also runs
		// on resumed sessions. Not by the dialled host name: in-cluster
		// SVIDs carry none.
		InsecureSkipVerify: true, // #nosec G402 -- full chain and identity verification in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, pool, err := f.load()
			if err != nil {
				return err
			}
			return verifyPeer(cs.PeerCertificates, pool, x509.ExtKeyUsageServerAuth, identities)
		},
	}, nil
}

// PinnedServerTLS serves the certificate in f and requires a client
// certificate the bundle signs. With clients set, the client must also be
// one of them (MatchIdentity); without, any client the bundle signs is
// accepted, and the NetworkPolicy decides who may connect.
func PinnedServerTLS(f Files, clients []string) (*tls.Config, error) {
	if len(clients) > 0 {
		if err := CheckIdentities(clients); err != nil {
			return nil, err
		}
	}
	if _, _, err := f.load(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cert, pool, err := f.load()
			if err != nil {
				return nil, err
			}
			return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs: pool, VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
						return errors.New("no verified client certificate")
					}
					if len(clients) > 0 && !MatchIdentity(clients, cs.VerifiedChains[0][0]) {
						return fmt.Errorf("client %q is not allowed", SPIFFEID(cs.VerifiedChains[0][0]))
					}
					return nil
				}}, nil
		},
	}, nil
}

// verifyPeer verifies the chain against pool for usage and the leaf's
// identity.
func verifyPeer(certs []*x509.Certificate, pool *x509.CertPool, usage x509.ExtKeyUsage, identities []string) error {
	if len(certs) == 0 {
		return errors.New("no peer certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return err
	}
	if !MatchIdentity(identities, certs[0]) {
		return fmt.Errorf("peer (SPIFFE id %q, DNS names %v) is not %v", SPIFFEID(certs[0]), certs[0].DNSNames, identities)
	}
	return nil
}

// Plugin server environment (the Go plugins and the Python SDK read the
// same variables).
const (
	EnvTLSCert    = "CIGUA_TLS_CERT"    // the plugin's certificate (PEM)
	EnvTLSKey     = "CIGUA_TLS_KEY"     // its private key (PEM)
	EnvTLSBundle  = "CIGUA_TLS_BUNDLE"  // CA bundle that signs the clients' certificates
	EnvTLSClients = "CIGUA_TLS_CLIENTS" // optional: comma-separated client identities
)

// ServerTLSFromEnv builds a plugin's server TLS from CIGUA_TLS_CERT,
// CIGUA_TLS_KEY, CIGUA_TLS_BUNDLE and the optional CIGUA_TLS_CLIENTS
// (PinnedServerTLS). Without CIGUA_TLS_CERT it returns nil: the plugin
// serves plaintext, which the guard accepts on loopback and Unix sockets
// only.
func ServerTLSFromEnv(getenv func(string) string) (*tls.Config, error) {
	cert := getenv(EnvTLSCert)
	if cert == "" {
		return nil, nil
	}
	f := Files{Cert: cert, Key: getenv(EnvTLSKey), Bundle: getenv(EnvTLSBundle)}
	if f.Key == "" || f.Bundle == "" {
		return nil, fmt.Errorf("%s is set: %s and %s are required too", EnvTLSCert, EnvTLSKey, EnvTLSBundle)
	}
	var clients []string
	for _, c := range strings.Split(getenv(EnvTLSClients), ",") {
		if c = strings.TrimSpace(c); c != "" {
			clients = append(clients, c)
		}
	}
	cfg, err := PinnedServerTLS(f, clients)
	if err != nil {
		return nil, fmt.Errorf("plugin TLS (%s, %s, %s, %s): %w", EnvTLSCert, EnvTLSKey, EnvTLSBundle, EnvTLSClients, err)
	}
	return cfg, nil
}
