package wiring

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/adapters/outbound/events"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// publishTo publishes one finding through SinkPublisher and returns the
// Authorization header the sink received.
func publishTo(t *testing.T, sink func(srv *httptest.Server) string, env map[string]string) string {
	t.Helper()
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	p, err := SinkPublisher(sink(srv), "cigua/test", envMap(env), catalog.Default(), ocsf.Product{Name: "Cigua"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(context.Background(), domain.Finding{ID: "f1", DetectionID: "CG-PI-001", Severity: domain.SeverityHigh}); err != nil {
		t.Fatal(err)
	}
	return <-got
}

// B46: the K_SINK publishers send headers whose values come from variables
// (a Secret), named in CIGUA_SINK_HEADERS_ENV as headersEnv does for an
// alert channel; credentials in the URL keep working.
func TestSinkPublisherSendsHeadersFromTheEnvironment(t *testing.T) {
	for name, tc := range map[string]struct {
		sink func(srv *httptest.Server) string
		env  map[string]string
		want string
	}{
		"header from a variable": {
			sink: func(srv *httptest.Server) string { return srv.URL + "/events" },
			env:  map[string]string{SinkHeadersEnv: " Authorization = SIEM_AUTH ", "SIEM_AUTH": "Bearer t0ken"},
			want: "Bearer t0ken",
		},
		"credentials in the URL": {
			sink: func(srv *httptest.Server) string {
				return strings.Replace(srv.URL, "://", "://cigua:t0ken@", 1) + "/events"
			},
			want: "Basic Y2lndWE6dDBrZW4=", // cigua:t0ken
		},
	} {
		if got := publishTo(t, tc.sink, tc.env); got != tc.want {
			t.Errorf("%s: Authorization = %q, want %q", name, got, tc.want)
		}
	}
}

func TestSinkPublisherRefusesBadHeaderSettings(t *testing.T) {
	const secret = "SUPERSECRETTOKEN"
	for name, tc := range map[string]struct {
		sink string
		env  map[string]string
		want string
	}{
		"variable not set":     {env: map[string]string{SinkHeadersEnv: "Authorization=SIEM_AUTH"}, want: "SIEM_AUTH is not set"},
		"no variable":          {env: map[string]string{SinkHeadersEnv: "Authorization"}, want: "Header=VARIABLE"},
		"no header":            {env: map[string]string{SinkHeadersEnv: "=SIEM_AUTH", "SIEM_AUTH": secret}, want: "Header=VARIABLE"},
		"bad header name":      {env: map[string]string{SinkHeadersEnv: "X Token=SIEM_AUTH", "SIEM_AUTH": secret}, want: "header name"},
		"header twice":         {env: map[string]string{SinkHeadersEnv: "Authorization=A,authorization=B", "A": secret, "B": secret}, want: "twice"},
		"trailing newline":     {env: map[string]string{SinkHeadersEnv: "Authorization=SIEM_AUTH", "SIEM_AUTH": "Bearer " + secret + "\n"}, want: "control character"},
		"header and URL login": {sink: "https://cigua:" + secret + "@siem.example/events", env: map[string]string{SinkHeadersEnv: "Authorization=SIEM_AUTH", "SIEM_AUTH": secret}, want: "user info"},
		"not http":             {sink: "ftp://siem.example/" + secret, want: "http or https"},
		"no host":              {sink: "http:///" + secret, want: "http or https"},
	} {
		sink := tc.sink
		if sink == "" {
			sink = "http://cigua-siem.cigua.svc:8088/events"
		}
		_, err := SinkPublisher(sink, "cigua/test", envMap(tc.env), catalog.Default(), ocsf.Product{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want an error containing %q, got %v", name, tc.want, err)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error shows the secret: %v", name, err)
		}
	}
}

// The guard builds its sink publisher the same way: a header variable that
// is named but empty stops it at start.
func TestGuardSinkHeadersComeFromTheEnvironment(t *testing.T) {
	_, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true,
		Sink: "http://cigua-siem:8088/events", Getenv: envMap(map[string]string{SinkHeadersEnv: "Authorization=SIEM_AUTH"})})
	if err == nil || !strings.Contains(err.Error(), "SIEM_AUTH is not set") {
		t.Fatalf("want the unset variable named, got %v", err)
	}
}

// B128: an https sink with a private CA (the SIEM collector's certificate
// from cert-manager) is trusted through CIGUA_SINK_CA_FILE only: the chain
// and the host name are checked against that bundle, read again for each
// new connection so a rotated CA needs no restart.
func TestSinkPublisherTrustsOnlyTheSinkCA(t *testing.T) {
	pki, foreign := credtest.New(t), credtest.New(t)
	serve := func(cert, key string) *httptest.Server {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) }))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	// sinkURL names the server as localhost, the name its certificate carries.
	sinkURL := func(srv *httptest.Server) string {
		return "https://localhost:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:] + "/events"
	}
	good := serve(pki.DNSCert(t, "siem", "localhost"))
	wrongName := serve(pki.DNSCert(t, "other", "cigua-siem.cigua.svc"))
	ca := filepath.Join(t.TempDir(), "ca.crt")
	trust := func(bundle string) {
		b, err := os.ReadFile(bundle)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ca, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	trust(pki.Bundle)
	finding := domain.Finding{ID: "f1", DetectionID: "CG-PI-001", Severity: domain.SeverityHigh}
	publisher := func(srv *httptest.Server, env map[string]string) *events.CloudEvents {
		p, err := SinkPublisher(sinkURL(srv), "cigua/test", envMap(env), catalog.Default(), ocsf.Product{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	withCA := map[string]string{SinkCAEnv: ca}

	p := publisher(good, withCA)
	if err := p.Publish(context.Background(), finding); err != nil {
		t.Fatalf("the sink's CA is trusted: %v", err)
	}
	if err := publisher(good, nil).Publish(context.Background(), finding); err == nil {
		t.Error("without the CA file a private CA was trusted")
	}
	if err := publisher(wrongName, withCA).Publish(context.Background(), finding); err == nil {
		t.Error("a certificate for another host name was accepted")
	}
	trust(foreign.Bundle) // the CA in the mounted Secret changes
	p.Client.CloseIdleConnections()
	if err := p.Publish(context.Background(), finding); err == nil {
		t.Error("a new connection still trusted the old CA")
	}
	trust(pki.Bundle)
	p.Client.CloseIdleConnections()
	if err := p.Publish(context.Background(), finding); err != nil {
		t.Errorf("the CA in the file again: %v", err)
	}
	for name, tc := range map[string]struct{ sink, ca string }{
		"missing file": {sinkURL(good), filepath.Join(t.TempDir(), "none.crt")},
		"no PEM":       {sinkURL(good), os.Args[0]},
		"http sink":    {"http://cigua-siem.cigua.svc:8088/events", ca},
	} {
		if _, err := SinkPublisher(tc.sink, "cigua/test", envMap(map[string]string{SinkCAEnv: tc.ca}), catalog.Default(), ocsf.Product{}); err == nil || !strings.Contains(err.Error(), SinkCAEnv) {
			t.Errorf("%s: want an error naming %s at start, got %v", name, SinkCAEnv, err)
		}
	}
}
