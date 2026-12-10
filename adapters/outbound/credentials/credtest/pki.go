// Package credtest holds fixtures for tests of credentials: throwaway
// SPIFFE-style PKI for the credential broker, an AWS secret, and FIPSOnly to
// run a test in strict FIPS 140 mode. It is test support only.
package credtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// PKI is a CA plus helpers to issue X.509-SVIDs into a directory.
type PKI struct {
	Dir    string
	Bundle string // CA certificate PEM path
	ca     *x509.Certificate
	key    *ecdsa.PrivateKey
	serial int64
}

// New creates a CA in a temporary directory.
func New(t testing.TB) *PKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test trust domain"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &PKI{Dir: t.TempDir(), ca: ca, key: key, serial: 1}
	p.Bundle = filepath.Join(p.Dir, "bundle.pem")
	write(t, p.Bundle, "CERTIFICATE", der)
	return p
}

// SVID issues a certificate with the SPIFFE id as URI SAN (and a DNS name,
// for plain TLS clients) and returns the cert and key paths.
func (p *PKI) SVID(t testing.TB, name, spiffeID string) (cert, key string) {
	t.Helper()
	u, _ := url.Parse(spiffeID)
	return p.issue(t, name, &x509.Certificate{URIs: []*url.URL{u}, DNSNames: []string{"localhost"}})
}

// DNSCert issues a certificate with DNS names only (no SPIFFE id), as a
// cert-manager Certificate without uris has, and returns the paths.
func (p *PKI) DNSCert(t testing.TB, name string, dnsNames ...string) (cert, key string) {
	t.Helper()
	return p.issue(t, name, &x509.Certificate{DNSNames: dnsNames})
}

func (p *PKI) issue(t testing.TB, name string, tmpl *x509.Certificate) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.serial++
	tmpl.SerialNumber, tmpl.NotBefore, tmpl.NotAfter = big.NewInt(p.serial), time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &k.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	cert, key = filepath.Join(p.Dir, name+".pem"), filepath.Join(p.Dir, name+".key")
	write(t, cert, "CERTIFICATE", der)
	write(t, key, "EC PRIVATE KEY", kb)
	return cert, key
}

func write(t testing.TB, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}
