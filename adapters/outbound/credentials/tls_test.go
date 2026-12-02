package credentials

import (
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/thureon/thureon/adapters/outbound/credentials/credtest"
)

func TestSPIFFEIDAndMatch(t *testing.T) {
	u1, _ := url.Parse("spiffe://acme/guard")
	u2, _ := url.Parse("spiffe://acme/other")
	web, _ := url.Parse("https://acme")
	if SPIFFEID(&x509.Certificate{URIs: []*url.URL{web, u1}}) != "spiffe://acme/guard" {
		t.Fatal("one SPIFFE URI SAN")
	}
	if SPIFFEID(&x509.Certificate{URIs: []*url.URL{u1, u2}}) != "" {
		t.Fatal("two SPIFFE ids are not an SVID")
	}
	if !MatchID([]string{"spiffe://acme/ns/thureon/*"}, "spiffe://acme/ns/thureon/sa/guard") || MatchID([]string{"spiffe://acme/guard"}, "spiffe://acme/guard2") {
		t.Fatal("MatchID")
	}
}

// mTLS end to end: only the allowed client SVID gets through, and the
// client only accepts the expected server id.
func TestMutualTLS(t *testing.T) {
	pki := credtest.New(t)
	sc, sk := pki.SVID(t, "broker", "spiffe://acme/ns/thureon/sa/broker")
	gc, gk := pki.SVID(t, "guard", "spiffe://acme/ns/thureon/sa/guard")
	ac, ak := pki.SVID(t, "agent", "spiffe://acme/ns/apps/sa/agent")
	srvTLS, err := ServerTLS(TLSFiles{Cert: sc, Key: sk, Bundle: pki.Bundle}, []string{"spiffe://acme/ns/thureon/sa/guard"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, SPIFFEID(r.TLS.PeerCertificates[0]))
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	call := func(cert, key string, serverIDs []string) (string, error) {
		cfg, err := ClientTLS(TLSFiles{Cert: cert, Key: key, Bundle: pki.Bundle}, serverIDs)
		if err != nil {
			return "", err
		}
		resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}).Get(srv.URL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}
	if id, err := call(gc, gk, []string{"spiffe://acme/ns/thureon/sa/broker"}); err != nil || id != "spiffe://acme/ns/thureon/sa/guard" {
		t.Fatalf("guard: %q %v", id, err)
	}
	if _, err := call(ac, ak, []string{"spiffe://acme/ns/thureon/sa/broker"}); err == nil {
		t.Fatal("an agent SVID must not reach the broker")
	}
	if _, err := call(gc, gk, []string{"spiffe://acme/ns/thureon/sa/someone-else"}); err == nil {
		t.Fatal("the client must reject an unexpected server id")
	}
	other := credtest.New(t)
	oc, ok := other.SVID(t, "guard", "spiffe://acme/ns/thureon/sa/guard")
	if _, err := ClientTLS(TLSFiles{Cert: oc, Key: ok, Bundle: other.Bundle}, nil); err != nil {
		t.Fatal(err)
	}
	cfg, _ := ClientTLS(TLSFiles{Cert: oc, Key: ok, Bundle: other.Bundle}, []string{"spiffe://acme/ns/thureon/sa/broker"})
	if _, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}).Get(srv.URL); err == nil {
		t.Fatal("a certificate from another trust domain must fail")
	}
	if _, err := ServerTLS(TLSFiles{Cert: "/nonexistent", Key: sk, Bundle: pki.Bundle}, nil); err == nil {
		t.Fatal("missing files must fail at startup")
	}
}
