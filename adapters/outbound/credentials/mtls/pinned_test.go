package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
)

// Plugin mTLS (ADR-0046 decision 1): the caller pins the plugin by SPIFFE
// id or, for a certificate without one, by DNS name; the plugin accepts
// only the clients it names, or any client the bundle signs when it names
// none.
func TestPinnedMutualTLS(t *testing.T) {
	pki := credtest.New(t)
	const plugin, guard = "spiffe://acme/ns/cigua/sa/cigua-coraza", "spiffe://acme/ns/cigua/sa/cigua-guard"
	pc, pk := pki.SVID(t, "plugin", plugin)
	gc, gk := pki.SVID(t, "guard", guard)
	oc, ok := pki.SVID(t, "other", "spiffe://acme/ns/cigua/sa/other")
	dc, dk := pki.DNSCert(t, "dns", "cigua-coraza.cigua.svc")
	foreign := credtest.New(t)
	fc, fk := foreign.SVID(t, "guard", guard)

	start := func(cert, key string, clients []string) *httptest.Server {
		cfg, err := PinnedServerTLS(Files{Cert: cert, Key: key, Bundle: pki.Bundle}, clients)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, SPIFFEID(r.TLS.PeerCertificates[0]))
		}))
		srv.TLS = cfg
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	call := func(srv *httptest.Server, cert, key, bundle string, identities []string) error {
		cfg, err := PinnedClientTLS(Files{Cert: cert, Key: key, Bundle: bundle}, identities)
		if err != nil {
			return err
		}
		resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}).Get(srv.URL)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	pinned := start(pc, pk, []string{guard})
	dns := start(dc, dk, nil)
	for _, tt := range []struct {
		name             string
		srv              *httptest.Server
		cert, key, trust string
		identities       []string
		ok               bool
	}{
		{"guard reaches the plugin it pins", pinned, gc, gk, pki.Bundle, []string{plugin}, true},
		{"a pattern pins a namespace", pinned, gc, gk, pki.Bundle, []string{"spiffe://acme/ns/cigua/*"}, true},
		{"another SPIFFE id is refused", pinned, gc, gk, pki.Bundle, []string{"spiffe://acme/ns/cigua/sa/cigua-ml"}, false},
		{"the plugin refuses a client it does not name", pinned, oc, ok, pki.Bundle, []string{plugin}, false},
		{"a client from another trust bundle is refused", pinned, fc, fk, pki.Bundle, []string{plugin}, false},
		{"a DNS name pins a certificate without a SPIFFE id", dns, gc, gk, pki.Bundle, []string{"cigua-coraza.cigua.svc"}, true},
		{"another DNS name is refused", dns, gc, gk, pki.Bundle, []string{"cigua-ml.cigua.svc"}, false},
		{"a DNS identity does not match a SPIFFE pattern", dns, gc, gk, pki.Bundle, []string{"spiffe://acme/*"}, false},
		{"no client list: any client the bundle signs", dns, oc, ok, pki.Bundle, []string{"cigua-coraza.cigua.svc"}, true},
		{"the caller refuses a plugin outside its bundle", pinned, gc, gk, foreign.Bundle, []string{plugin}, false},
	} {
		if err := call(tt.srv, tt.cert, tt.key, tt.trust, tt.identities); (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok=%v", tt.name, err, tt.ok)
		}
	}
	if _, err := PinnedClientTLS(Files{Cert: gc, Key: gk, Bundle: pki.Bundle}, nil); err == nil {
		t.Error("a client with no identity to pin was built")
	}
}

func TestCheckIdentities(t *testing.T) {
	for _, ok := range [][]string{
		{"spiffe://cluster.local/ns/cigua/sa/cigua-coraza"},
		{"spiffe://cluster.local/ns/cigua/*", "cigua-coraza.cigua.svc"},
	} {
		if err := CheckIdentities(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{
		nil,
		{"*"},
		{"spiffe://*"},
		{"spiffe://cluster.local/ns/../x"},
		{"SPIFFE://cluster.local/x"},
		{"*.cigua.svc"},
		{"https://cigua-coraza"},
		{"cigua coraza"},
		{""},
	} {
		if err := CheckIdentities(bad); err == nil {
			t.Errorf("%q accepted as a plugin identity", bad)
		}
	}
}

// A SPIFFE id that is not one by the standard (B192) never matches, even
// when a pattern's prefix would: "../" cannot climb out of a namespace.
func TestMatchIdentityRefusesInvalidSPIFFEIDs(t *testing.T) {
	u, _ := url.Parse("spiffe://acme/ns/cigua/sa/../../apps/sa/agent")
	if MatchIdentity([]string{"spiffe://acme/ns/cigua/*"}, &x509.Certificate{URIs: []*url.URL{u}}) {
		t.Error("a dot segment matched")
	}
}

func TestServerTLSFromEnv(t *testing.T) {
	pki := credtest.New(t)
	pc, pk := pki.SVID(t, "plugin", "spiffe://acme/ns/cigua/sa/p")
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if cfg, err := ServerTLSFromEnv(env(nil)); cfg != nil || err != nil {
		t.Fatalf("no CIGUA_TLS_CERT: want plaintext (nil, nil), got %v %v", cfg, err)
	}
	cfg, err := ServerTLSFromEnv(env(map[string]string{"CIGUA_TLS_CERT": pc, "CIGUA_TLS_KEY": pk, "CIGUA_TLS_BUNDLE": pki.Bundle,
		"CIGUA_TLS_CLIENTS": "spiffe://acme/ns/cigua/sa/cigua-guard, spiffe://acme/ns/cigua/sa/cigua-bench"}))
	if err != nil || cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("cfg %v err %v", cfg, err)
	}
	for _, m := range []map[string]string{
		{"CIGUA_TLS_CERT": pc, "CIGUA_TLS_BUNDLE": pki.Bundle},                                                // no key
		{"CIGUA_TLS_CERT": pc, "CIGUA_TLS_KEY": pk},                                                           // no bundle
		{"CIGUA_TLS_CERT": pc, "CIGUA_TLS_KEY": pk, "CIGUA_TLS_BUNDLE": pki.Bundle, "CIGUA_TLS_CLIENTS": "*"}, // matches anyone
	} {
		if _, err := ServerTLSFromEnv(env(m)); err == nil || !strings.Contains(err.Error(), "CIGUA_TLS") {
			t.Errorf("%v: want an error naming the variable, got %v", m, err)
		}
	}
}
