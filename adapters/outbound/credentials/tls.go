package credentials

import (
	"crypto/tls"
	"crypto/x509"

	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
)

// The mTLS helpers live in package mtls, which the plugin transport and Go
// plugins share; these names keep the broker's callers unchanged.

// TLSFiles names an X.509-SVID, its key and the trust bundle (mtls.Files).
type TLSFiles = mtls.Files

// SPIFFEID returns the SPIFFE id in a certificate's URI SANs (mtls.SPIFFEID).
func SPIFFEID(cert *x509.Certificate) string { return mtls.SPIFFEID(cert) }

// MatchID matches a SPIFFE id against patterns (mtls.MatchID).
func MatchID(patterns []string, id string) bool { return mtls.MatchID(patterns, id) }

// ServerTLS requires a client SVID whose SPIFFE id matches allowed
// (mtls.ServerTLS).
func ServerTLS(f TLSFiles, allowed []string) (*tls.Config, error) { return mtls.ServerTLS(f, allowed) }

// ClientTLS presents the caller's SVID and accepts only a server whose
// SPIFFE id matches serverIDs (mtls.ClientTLS).
func ClientTLS(f TLSFiles, serverIDs []string) (*tls.Config, error) {
	return mtls.ClientTLS(f, serverIDs)
}
