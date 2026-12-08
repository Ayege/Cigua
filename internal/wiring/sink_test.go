package wiring

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	url := func(srv *httptest.Server) string { return srv.URL + "/events" }
	got := publishTo(t, url, map[string]string{SinkHeadersEnv: " Authorization = SIEM_AUTH ", "SIEM_AUTH": "Bearer t0ken"})
	if got != "Bearer t0ken" {
		t.Fatalf("Authorization = %q, want the value of SIEM_AUTH", got)
	}
	withUser := func(srv *httptest.Server) string {
		return strings.Replace(srv.URL, "://", "://cigua:t0ken@", 1) + "/events"
	}
	if got := publishTo(t, withUser, nil); got != "Basic Y2lndWE6dDBrZW4=" {
		t.Fatalf("URL credentials: Authorization = %q, want Basic cigua:t0ken", got)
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
