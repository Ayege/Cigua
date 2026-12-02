package main

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/adapters/outbound/credentials"
)

// wireBroker connects the guard to the credential broker over mTLS (the
// guard presents its SVID; the broker must present brokerID) and maps
// routes to the audience whose credential is injected (Phase 17.1).
func wireBroker(e *guard.Engine, url, brokerID string, files credentials.TLSFiles, routes []string) error {
	if brokerID == "" || files.Cert == "" || files.Key == "" || files.Bundle == "" {
		return errors.New("-broker needs -broker-id, -svid-cert, -svid-key and -svid-bundle (mTLS is required)")
	}
	m, err := parseCredentialRoutes(routes)
	if err != nil {
		return err
	}
	cfg, err := credentials.ClientTLS(files, []string{brokerID})
	if err != nil {
		return err
	}
	e.Broker = &credentials.Client{Endpoint: strings.TrimRight(url, "/"),
		HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}}
	fromCRD := e.CredentialRoute // GatewayPolicy.spec.credentialAudience
	e.CredentialRoute = func(route string) (guard.CredentialRoute, bool) {
		if aud, ok := m[route]; ok {
			return guard.CredentialRoute{Audience: aud}, true
		}
		if fromCRD != nil {
			return fromCRD(route)
		}
		return guard.CredentialRoute{}, false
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
