package main

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/core/ports"
)

func TestParseCredentialRoutes(t *testing.T) {
	m, err := parseCredentialRoutes([]string{"crm=https://crm.example", "gh=api.github.com"})
	if err != nil || m["crm"] != "https://crm.example" || m["gh"] != "api.github.com" {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"noequals", "=aud", "route="} {
		if _, err := parseCredentialRoutes([]string{bad}); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestWireBrokerRequiresMTLS(t *testing.T) {
	if err := wireBroker(&guard.Engine{}, "https://b", "", credentials.TLSFiles{}, nil); err == nil {
		t.Fatal("the broker must not be reachable without mTLS")
	}
}

// The guard's client to the broker is Go's default transport with the
// guard's certificate (B372): HTTPS_PROXY and NO_PROXY apply, and HTTP/2,
// dial and idle timeouts are kept. It was built by hand, which dropped them.
// A -broker URL that is not https is refused, since the certificate and the
// broker's pinned id apply only to https.
func TestWireBrokerClient(t *testing.T) {
	pki := credtest.New(t)
	cert, key := pki.SVID(t, "guard", "spiffe://acme.dev/ns/cigua-system/sa/cigua-guard")
	files := credentials.TLSFiles{Cert: cert, Key: key, Bundle: pki.Bundle}
	const brokerID = "spiffe://acme.dev/ns/cigua-system/sa/cigua-broker"
	e := &guard.Engine{}
	if err := wireBroker(e, "https://cigua-broker:8443/", brokerID, files, nil); err != nil {
		t.Fatal(err)
	}
	c, ok := e.Broker.(*credentials.Client)
	if !ok || c.Endpoint != "https://cigua-broker:8443" || c.HTTPClient == nil || c.HTTPClient.Timeout != 5*time.Second {
		t.Fatalf("broker client %+v", e.Broker)
	}
	tr, ok := c.HTTPClient.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil || !tr.ForceAttemptHTTP2 || tr.TLSClientConfig == nil || tr.TLSClientConfig.GetClientCertificate == nil || tr.IdleConnTimeout == 0 {
		t.Error("want the default transport's proxy and HTTP/2 settings with the guard's certificate")
	}
	for _, u := range []string{"http://cigua-broker:8443", "cigua-broker:8443", "https://"} {
		if err := wireBroker(&guard.Engine{}, u, brokerID, files, nil); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("-broker %s: %v, want it refused", u, err)
		}
	}
}

// A mint request carries the agent's subject token: a broker that answers
// with a redirect gets an error, and the request is never sent again to the
// redirect's URL.
func TestWireBrokerDoesNotFollowRedirects(t *testing.T) {
	pki := credtest.New(t)
	cert, key := pki.SVID(t, "guard", "spiffe://acme.dev/ns/cigua-system/sa/cigua-guard")
	const brokerID = "spiffe://acme.dev/ns/cigua-system/sa/cigua-broker"
	bcert, bkey := pki.SVID(t, "broker", brokerID)
	pair, err := tls.LoadX509KeyPair(bcert, bkey)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var followed []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/mint" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		followed = append(followed, string(b))
		mu.Unlock()
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	e := &guard.Engine{}
	if err := wireBroker(e, srv.URL, brokerID, credentials.TLSFiles{Cert: cert, Key: key, Bundle: pki.Bundle}, nil); err != nil {
		t.Fatal(err)
	}
	_, err = e.Broker.Mint(context.Background(), ports.MintRequest{Agent: "spiffe://acme.dev/ns/a/sa/b", Audience: "api.example", SubjectToken: "subject-secret"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Errorf("mint through a redirect: %v, want HTTP 307", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(followed) != 0 {
		t.Errorf("the mint request followed the redirect: %q", followed)
	}
}
