package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

const (
	guardID     = "spiffe://acme/ns/cigua/sa/guard"
	brokerID    = "spiffe://acme/ns/cigua/sa/broker"
	subjectSVID = "eyJhbGciOiJFUzI1NiJ9.c3ViamVjdC1zdmlk.c2ln"
)

// fixture starts the broker API over real mTLS and returns clients for the
// guard and for an agent.
type fixture struct {
	srv          *httptest.Server
	guard, agent *http.Client
	logs         *bytes.Buffer
	audit        *fakes.Auditor
	source       *fakes.Broker
	s            *server
	reg          *prometheus.Registry
}

// counter reads one series of a counter vector by its result label.
func counter(t *testing.T, reg *prometheus.Registry, name, result string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == result {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pki := credtest.New(t)
	sc, sk := pki.SVID(t, "broker", brokerID)
	gc, gk := pki.SVID(t, "guard", guardID)
	ac, ak := pki.SVID(t, "agent", "spiffe://acme/ns/apps/sa/agent")
	f := &fixture{logs: &bytes.Buffer{}, audit: &fakes.Auditor{}, source: &fakes.Broker{Clock: fakesClock{}}}
	mint := &app.MintCredential{Sources: map[string]ports.CredentialBroker{"api.example": f.source}, Auditor: f.audit, Clock: fakesClock{},
		Grant: func(_ context.Context, r ports.MintRequest) error {
			if r.Tool == "forbidden" {
				return errors.New("tool not granted")
			}
			return nil
		}, RatePerMinute: 5}
	f.reg = prometheus.NewRegistry()
	f.s = newServer(mint, []string{guardID}, slog.New(slog.NewJSONHandler(f.logs, nil)), f.reg)
	tlsCfg, err := credentials.ServerTLS(credentials.TLSFiles{Cert: sc, Key: sk, Bundle: pki.Bundle}, []string{guardID})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewUnstartedServer(f.s.handler())
	f.srv.TLS = tlsCfg
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	client := func(cert, key string) *http.Client {
		cfg, err := credentials.ClientTLS(credentials.TLSFiles{Cert: cert, Key: key, Bundle: pki.Bundle}, []string{brokerID})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	}
	f.guard, f.agent = client(gc, gk), client(ac, ak)
	return f
}

type fakesClock struct{}

func (fakesClock) Now() time.Time { return time.Unix(2_000_000_000, 0) }

func (f *fixture) mint(t *testing.T, c *http.Client, body string) (int, credentials.MintResponseJSON) {
	t.Helper()
	resp, err := c.Post(f.srv.URL+"/v1/mint", "application/json", strings.NewReader(body))
	if err != nil {
		return 0, credentials.MintResponseJSON{Error: err.Error()}
	}
	defer resp.Body.Close()
	var out credentials.MintResponseJSON
	b, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(b, &out)
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("credential responses must not be cached")
	}
	return resp.StatusCode, out
}

func body(tool, task string) string {
	b, _ := json.Marshal(credentials.MintRequestJSON{Agent: "spiffe://acme/ns/apps/sa/agent", Audience: "api.example", Tool: tool, Task: task, TTLSeconds: 300, SubjectToken: subjectSVID})
	return string(b)
}

func TestBrokerIssuesToTheGuard(t *testing.T) {
	f := newFixture(t)
	code, out := f.mint(t, f.guard, body("lookup", "t1"))
	if code != 200 || out.Header != "Authorization" || !strings.HasPrefix(out.Value, "Bearer tok-") || out.Audience != "api.example" {
		t.Fatalf("%d %+v", code, out)
	}
	if want := (fakesClock{}).Now().Add(5 * time.Minute); !out.ExpiresAt.Equal(want) {
		t.Fatalf("expiry %v, want %v", out.ExpiresAt, want)
	}
	if len(f.audit.Records) != 1 || f.audit.Records[0].Action != "credential.mint" {
		t.Fatalf("audit: %+v", f.audit.Records)
	}
	// Secrets never reach the logs.
	logs := f.logs.String()
	if strings.Contains(logs, out.Value) || strings.Contains(logs, "tok-") || strings.Contains(logs, subjectSVID) {
		t.Fatalf("logs leak a secret:\n%s", logs)
	}
	if !strings.Contains(logs, "credential issued") || !strings.Contains(logs, guardID) {
		t.Fatalf("issuance must be logged with the caller:\n%s", logs)
	}
	if got := counter(t, f.reg, "cigua_broker_mints_total", "issued"); got != 1 {
		t.Fatalf("metric issued = %v", got)
	}
}

func TestBrokerRefusesAgentsAndOtherCallers(t *testing.T) {
	f := newFixture(t)
	if code, out := f.mint(t, f.agent, body("lookup", "t1")); code == 200 || out.Value != "" {
		t.Fatalf("an agent SVID must never obtain a credential: %d %+v", code, out)
	}
	if f.source.Calls != 0 {
		t.Fatal("refused callers must not reach the source")
	}
	// Defense in depth: the handler checks the caller even if TLS lets it in.
	rec := httptest.NewRecorder()
	f.s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/mint", strings.NewReader(body("lookup", "t1"))))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("plain HTTP request: %d", rec.Code)
	}
}

func TestBrokerErrorMapping(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name, body string
		want       int
	}{
		{"no grant", body("forbidden", "t"), http.StatusForbidden},
		{"unknown audience", `{"agent":"spiffe://acme/a","audience":"other.example"}`, http.StatusForbidden},
		{"agent not a SPIFFE id", `{"agent":"bob","audience":"api.example"}`, http.StatusBadRequest},
		{"unknown field", `{"agent":"spiffe://acme/a","audience":"api.example","secret":"x"}`, http.StatusBadRequest},
		{"malformed", `{`, http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if code, out := f.mint(t, f.guard, c.body); code != c.want || out.Value != "" {
				t.Fatalf("%d %+v, want %d", code, out, c.want)
			}
		})
	}
	for i := range 5 {
		f.mint(t, f.guard, body("lookup", "task-"+string(rune('a'+i))))
	}
	if code, _ := f.mint(t, f.guard, body("lookup", "task-z")); code != http.StatusTooManyRequests {
		t.Fatalf("rate limit: %d", code)
	}
	f.source.Err = errors.New("sts down")
	if code, _ := f.mint(t, f.guard, `{"agent":"spiffe://acme/b","audience":"api.example","task":"x"}`); code != http.StatusBadGateway {
		t.Fatalf("source error: %d", code)
	}
	f.source.Err = nil
	f.audit.Err = errors.New("disk full")
	if code, _ := f.mint(t, f.guard, `{"agent":"spiffe://acme/c","audience":"api.example","task":"y"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure: %d", code)
	}
}

// TestBrokerLogsCapRequestValues (B174): the tool and task names travel from
// the agent's request through the guard; the audience is the guard's, but
// the broker does not trust it to be short. Each is capped in the log line
// (domain.CapField: 253 bytes and "…"), and an audience the broker does not
// know is counted under "unknown", so a caller cannot add metric series.
func TestBrokerLogsCapRequestValues(t *testing.T) {
	f := newFixture(t)
	long := func(c string) string { return strings.Repeat(c, 5000) + "\n{\"level\":\"INFO\",\"msg\":\"forged\"}" }
	capped := func(c string) string { return strings.Repeat(c, 253) + "…" }
	for _, aud := range []string{"api.example", long("a")} {
		b, _ := json.Marshal(credentials.MintRequestJSON{Agent: "spiffe://acme/ns/apps/sa/agent", Audience: aud, Tool: long("t"), Task: long("k")})
		f.logs.Reset()
		f.mint(t, f.guard, string(b))
		var rec map[string]any
		if err := json.Unmarshal(f.logs.Bytes(), &rec); err != nil {
			t.Fatalf("one JSON log line: %q: %v", f.logs.String(), err)
		}
		want := map[string]string{"tool": capped("t"), "task": capped("k"), "audience": aud}
		if aud != "api.example" {
			want["audience"] = capped("a")
		}
		for k, v := range want {
			if rec[k] != v {
				t.Errorf("audience %.12q: %s = %.40q (%d bytes)", aud, k, rec[k], len(fmt.Sprint(rec[k])))
			}
		}
	}
	mfs, _ := f.reg.Gather()
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "audience" && l.GetValue() != "api.example" && l.GetValue() != "unknown" {
					t.Errorf("metric audience label %.40q", l.GetValue())
				}
			}
		}
	}
}

// The guard-side client and the broker agree on the wire format.
func TestGuardClientAgainstBroker(t *testing.T) {
	f := newFixture(t)
	cl := &credentials.Client{Endpoint: f.srv.URL, HTTPClient: f.guard}
	c, err := cl.Mint(context.Background(), ports.MintRequest{Agent: "spiffe://acme/ns/apps/sa/agent", Audience: "api.example", Tool: "lookup", Task: "t9", TTL: time.Minute, SubjectToken: subjectSVID})
	if err != nil || c.Header != "Authorization" || c.Value == "" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := cl.Mint(context.Background(), ports.MintRequest{Agent: "spiffe://acme/x", Audience: "api.example", Tool: "forbidden"}); !errors.Is(err, credentials.ErrBrokerDenied) {
		t.Fatalf("denial: %v", err)
	}
}

func TestRunValidatesOptions(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := run(context.Background(), log, options{}); err == nil || !strings.Contains(err.Error(), "allowed-callers") {
		t.Fatalf("no callers: %v", err)
	}
	if err := run(context.Background(), log, options{callers: []string{guardID}, config: "/nonexistent"}); err == nil {
		t.Fatal("missing config must fail")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "broker.yaml")
	_ = os.WriteFile(cfg, []byte("sources: []\n"), 0o600)
	if err := run(context.Background(), log, options{callers: []string{guardID}, config: cfg, audit: filepath.Join(dir, "a"), tls: credentials.TLSFiles{Cert: "/nonexistent"}}); err == nil {
		t.Fatal("missing SVID must fail")
	}
	if got := splitList(" a, ,b "); len(got) != 2 || got[1] != "b" {
		t.Fatalf("splitList %v", got)
	}
	if needsKube(credentials.Config{}) || !needsKube(credentials.Config{Sources: []credentials.Source{{Type: "kubernetesSecret"}}}) {
		t.Fatal("needsKube")
	}
}
