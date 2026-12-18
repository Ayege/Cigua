// Package mtls holds the X.509 mTLS helpers shared by the credential broker
// and the plugin transport (ADR-0046 decision 1): certificate files read
// again on every handshake (X.509-SVIDs from the SPIFFE CSI driver or
// spiffe-helper, or cert-manager Secrets), and peers identified by SPIFFE id
// or DNS name. Standard library and core/domain only, so Go plugins can
// serve TLS (sdk/go/pluginserve) without the broker's dependencies.
package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SPIFFEID returns the SPIFFE id in a certificate's URI SANs ("" if none or
// more than one: an X.509-SVID carries exactly one).
func SPIFFEID(cert *x509.Certificate) string {
	id := ""
	for _, u := range cert.URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		if id != "" {
			return ""
		}
		id = u.String()
	}
	return id
}

// MatchID matches a SPIFFE id against patterns where a trailing "*" matches
// any suffix ("spiffe://acme.dev/ns/cigua/*").
func MatchID(patterns []string, id string) bool {
	for _, p := range patterns {
		if p == id || (strings.HasSuffix(p, "*") && strings.HasPrefix(id, strings.TrimSuffix(p, "*"))) {
			return true
		}
	}
	return false
}

// Files names an X.509-SVID, its key and the trust bundle, as written by
// spiffe-helper or the SPIFFE CSI driver.
type Files struct {
	Cert, Key, Bundle string
}

func (f Files) load() (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(f.Cert, f.Key)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("load SVID: %w", err)
	}
	pool, err := loadBundle(f.Bundle)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return cert, pool, nil
}

// loadBundle reads a PEM trust bundle.
func loadBundle(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return nil, fmt.Errorf("load trust bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("trust bundle holds no certificate")
	}
	return pool, nil
}

// BundleTLS trusts a server whose certificate for host chains to the PEM
// bundle at path, without a client certificate: an https endpoint with a
// private CA. The system roots are not used, and the bundle is read again
// on every handshake, so a rotated CA needs no restart.
func BundleTLS(path, host string) (*tls.Config, error) {
	if _, err := loadBundle(path); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
		// The chain and the host name are verified against the bundle read
		// for this handshake, in VerifyConnection.
		InsecureSkipVerify: true, // #nosec G402 -- full chain and host name verification in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			pool, err := loadBundle(path)
			if err != nil {
				return err
			}
			return verifyLeaf(cs.PeerCertificates, x509.VerifyOptions{Roots: pool, DNSName: host})
		},
	}, nil
}

// PresentCertificate makes cfg send the certificate in the files cert and
// key to a server that asks for one (mTLS to an https endpoint, such as the
// SIEM collector's receiver). The files are read again for every new
// connection, so a renewed certificate needs no restart; the pair is read
// once now, so a bad one is an error at start.
func PresentCertificate(cfg *tls.Config, cert, key string) error {
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		return fmt.Errorf("load client certificate: %w", err)
	}
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		c, err := tls.LoadX509KeyPair(cert, key)
		return &c, err
	}
	return nil
}

// ServerTLS requires a client certificate from the bundle whose SPIFFE id
// matches allowed (mTLS, SEC-07). The files are read again on each
// handshake so rotated SVIDs need no restart.
func ServerTLS(f Files, allowed []string) (*tls.Config, error) {
	if _, _, err := f.load(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		// Per-handshake config so rotated SVIDs and bundles are picked up.
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cert, pool, err := f.load()
			if err != nil {
				return nil, err
			}
			// VerifyConnection (not VerifyPeerCertificate) also runs on
			// resumed sessions, so a resumption cannot skip the id check.
			return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs: pool, VerifyConnection: verifyClient(allowed)}, nil
		},
	}, nil
}

// ClientTLS presents the caller's SVID and accepts only a server whose
// SPIFFE id matches serverIDs.
func ClientTLS(f Files, serverIDs []string) (*tls.Config, error) {
	return clientTLS(f, serverIDs, verifyChain)
}

// peerCheck verifies a peer's chain against pool for usage and checks that
// the peer is one of allowed: verifyChain (SPIFFE ids) or verifyPeer
// (SPIFFE ids or DNS names, MatchIdentity).
type peerCheck func(certs []*x509.Certificate, pool *x509.CertPool, usage x509.ExtKeyUsage, allowed []string) error

// clientTLS presents the caller's certificate in f and accepts only a
// server that check accepts as one of allowed, for server auth. The files
// are read again on every handshake.
func clientTLS(f Files, allowed []string, check peerCheck) (*tls.Config, error) {
	if _, _, err := f.load(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, _, err := f.load()
			return &cert, err
		},
		// The chain is verified against the bundle and the peer identified
		// by check, in VerifyConnection, which also runs on resumed
		// sessions. Not by the dialled host name: in-cluster SVIDs carry no
		// DNS name.
		InsecureSkipVerify: true, // #nosec G402 -- full chain and identity verification in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, pool, err := f.load()
			if err != nil {
				return err
			}
			return check(cs.PeerCertificates, pool, x509.ExtKeyUsageServerAuth, allowed)
		},
	}, nil
}

// verifyClient checks the SPIFFE id of a client whose chain the TLS stack
// has already verified against the bundle.
func verifyClient(allowed []string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
			return errors.New("no verified client certificate")
		}
		id := SPIFFEID(cs.VerifiedChains[0][0])
		if id == "" || !MatchID(allowed, id) {
			return fmt.Errorf("client %q is not allowed", id)
		}
		return nil
	}
}

// verifyLeaf verifies a peer's chain, leaf first, with opts and the rest of
// the chain as intermediates.
func verifyLeaf(certs []*x509.Certificate, opts x509.VerifyOptions) error {
	if len(certs) == 0 {
		return errors.New("no peer certificate")
	}
	opts.Intermediates = x509.NewCertPool()
	for _, c := range certs[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := certs[0].Verify(opts)
	return err
}

func verifyChain(certs []*x509.Certificate, pool *x509.CertPool, usage x509.ExtKeyUsage, allowed []string) error {
	if err := verifyLeaf(certs, x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return err
	}
	id := SPIFFEID(certs[0])
	if id == "" || !MatchID(allowed, id) {
		return fmt.Errorf("peer %q is not allowed", id)
	}
	return nil
}
