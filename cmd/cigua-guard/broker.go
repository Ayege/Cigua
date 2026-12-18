package main

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/events"
)

// brokerTimeout bounds one mint call.
const brokerTimeout = 5 * time.Second

// wireBroker connects the guard to the credential broker over mTLS (the
// guard presents its SVID; the broker must present brokerID) and maps
// routes to the audience whose credential is injected (Phase 17.1).
func wireBroker(e *guard.Engine, endpoint, brokerID string, files credentials.TLSFiles, routes []string) error {
	if brokerID == "" || files.Cert == "" || files.Key == "" || files.Bundle == "" {
		return errors.New("-broker needs -broker-id, -svid-cert, -svid-key and -svid-bundle (mTLS is required)")
	}
	// The certificate and the pinned broker id apply only to https: an
	// http URL would send the mint requests in clear (B372).
	if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("-broker must be an https URL (mTLS is required)")
	}
	m, err := parseCredentialRoutes(routes)
	if err != nil {
		return err
	}
	cfg, err := credentials.ClientTLS(files, []string{brokerID})
	if err != nil {
		return err
	}
	// Go's default transport with the guard's certificate, as the sink's
	// client: HTTPS_PROXY and NO_PROXY apply (a CONNECT tunnel, so mTLS
	// stays end to end with the broker), and HTTP/2 and the dial and idle
	// timeouts are kept (B372).
	hc := events.TLSClient(cfg)
	hc.Timeout = brokerTimeout
	// A mint request carries the caller's subject token, which a followed
	// redirect would send again to another URL, http included: the broker
	// answers itself, and a redirect is an error (HTTP 3xx).
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	e.Broker = &credentials.Client{Endpoint: strings.TrimRight(endpoint, "/"), HTTPClient: hc}
	crd := &guard.Engine{Routes: e.Routes} // GatewayPolicy.spec.credentialAudience
	e.Routes = func(route string) guard.Route {
		r := crd.Route(route)
		if aud, ok := m[route]; ok {
			r.Credential.Audience = aud
		}
		return r
	}
	return nil
}

func parseCredentialRoutes(routes []string) (map[string]string, error) {
	m := map[string]string{}
	for _, r := range routes {
		route, aud, ok := strings.Cut(r, "=")
		if !ok || route == "" || aud == "" {
			return nil, errors.New("-credential-route must be route=audience, got " + r)
		}
		m[route] = aud
	}
	return m, nil
}
