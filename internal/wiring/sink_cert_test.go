package wiring

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/adapters/outbound/events"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

// B370: a collector that requires a client certificate (mTLS on its
// receiver, deploy/otel/siem/mtls.yaml) takes the publishers' events when
// they present one signed by the CA it trusts for clients, read again for
// each new connection so a renewed certificate needs no restart; one from
// another CA, or none, is refused by the handshake, and a half-set pair,
// a certificate without the sink's CA, one for a plain http sink and files
// that are not a pair stop the publisher at start.
func TestSinkPublisherPresentsAClientCertificate(t *testing.T) {
	servers, clients, foreign := credtest.New(t), credtest.New(t), credtest.New(t)
	pair, err := tls.LoadX509KeyPair(servers.DNSCert(t, "siem", "localhost"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if b, err := os.ReadFile(clients.Bundle); err != nil || !pool.AppendCertsFromPEM(b) {
		t.Fatalf("client CA: %v", err)
	}
	var got atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Add(1); w.WriteHeader(http.StatusAccepted) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	sink := "https://localhost:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:] + "/events"
	finding := domain.Finding{ID: "f1", DetectionID: "CG-PI-001", Severity: domain.SeverityHigh}
	cert, key := clients.DNSCert(t, "publisher", "cigua-guard")
	env := func(cert, key string) map[string]string {
		return map[string]string{SinkCAEnv: servers.Bundle, SinkCertEnv: cert, SinkKeyEnv: key}
	}
	publisher := func(e map[string]string) *events.CloudEvents {
		p, err := SinkPublisher(sink, "cigua/test", envMap(e), catalog.Default(), ocsf.Product{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := publisher(env(cert, key)).Publish(context.Background(), finding); err != nil || got.Load() != 1 {
		t.Fatalf("a publisher with a certificate of the client CA: %v (%d received)", err, got.Load())
	}
	if err := publisher(map[string]string{SinkCAEnv: servers.Bundle}).Publish(context.Background(), finding); err == nil || got.Load() != 1 {
		t.Errorf("a publisher without a certificate reached the receiver: %v (%d received)", err, got.Load())
	}
	fc, fk := foreign.DNSCert(t, "other", "cigua-guard")
	if err := publisher(env(fc, fk)).Publish(context.Background(), finding); err == nil || got.Load() != 1 {
		t.Errorf("a certificate of another CA reached the receiver: %v (%d received)", err, got.Load())
	}

	// The files are read again for each new connection: a publisher started
	// with a certificate the receiver refuses takes the one that replaces it.
	rot := t.TempDir()
	rotCert, rotKey := filepath.Join(rot, "tls.crt"), filepath.Join(rot, "tls.key")
	install := func(cert, key string) {
		for from, to := range map[string]string{cert: rotCert, key: rotKey} {
			b, err := os.ReadFile(from)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(to, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	install(fc, fk)
	p := publisher(env(rotCert, rotKey))
	if err := p.Publish(context.Background(), finding); err == nil {
		t.Fatal("a certificate of another CA reached the receiver")
	}
	install(cert, key)
	p.Client.CloseIdleConnections()
	if err := p.Publish(context.Background(), finding); err != nil {
		t.Errorf("the renewed certificate was not read: %v", err)
	}
	// A pair that is gone or unreadable at a later connection fails that
	// handshake: nothing is sent, with no certificate or in clear (audit).
	sent := got.Load()
	if err := os.Remove(rotKey); err != nil {
		t.Fatal(err)
	}
	p.Client.CloseIdleConnections()
	if err := p.Publish(context.Background(), finding); err == nil || got.Load() != sent {
		t.Errorf("a publisher whose key file is gone still sent: %v (%d received, %d before)", err, got.Load(), sent)
	}

	for name, tc := range map[string]struct {
		sink string
		env  map[string]string
		want string
	}{
		"a certificate without its key": {sink, map[string]string{SinkCAEnv: servers.Bundle, SinkCertEnv: cert}, SinkKeyEnv},
		"a key without its certificate": {sink, map[string]string{SinkCAEnv: servers.Bundle, SinkKeyEnv: key}, SinkCertEnv},
		"a certificate without the CA":  {sink, map[string]string{SinkCertEnv: cert, SinkKeyEnv: key}, SinkCAEnv},
		"a plain http sink":             {"http://cigua-siem.cigua.svc:8088/events", env(cert, key), SinkCAEnv},
		"files that are not a pair":     {sink, env(cert, servers.Bundle), SinkCertEnv},
	} {
		if _, err := SinkPublisher(tc.sink, "cigua/test", envMap(tc.env), catalog.Default(), ocsf.Product{}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want an error naming %s at start, got %v", name, tc.want, err)
		}
	}
}
