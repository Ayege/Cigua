package scanapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestClient(t *testing.T) {
	var gotAuth, gotReason, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		switch {
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"approvals":[{"id":"a1","status":"pending","agent":"spiffe://x/a","server":"billing","tool":"refund","arguments":{"amount":480}}]}`))
		case strings.HasSuffix(r.URL.Path, "/approve"):
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			gotReason = in["reason"]
			_, _ = w.Write([]byte(`{"id":"a1","status":"approved","approver":"console"}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"this API key cannot decide approvals"}`))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Token: "k"}
	as, err := c.Approvals(context.Background(), domain.ApprovalPending)
	if err != nil || len(as) != 1 || as[0].Tool != "refund" || gotAuth != "Bearer k" {
		t.Fatalf("list: %v %+v %q", err, as, gotAuth)
	}
	a, err := c.Decide(context.Background(), "a1", true, "ok")
	if err != nil || a.Status != domain.ApprovalApproved || gotReason != "ok" || gotPath != "/v1/approvals/a1/approve" {
		t.Fatalf("approve: %v %+v %q %q", err, a, gotReason, gotPath)
	}
	if _, err := c.Decide(context.Background(), "a1", false, ""); err == nil || !strings.Contains(err.Error(), "cannot decide") {
		t.Fatalf("server error must surface: %v", err)
	}
}

func TestAlertsAndSuppressions(t *testing.T) {
	alerting := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !alerting:
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/v1/alerts":
			_, _ = w.Write([]byte(`{"rules":[{"name":"pi-burst","view":"prompt-injection","threshold":5,"window":"10m0s","severity":"high","channels":["slack"],"last_fired":"2026-12-01T10:00:00Z"}]}`))
		case r.URL.Path == "/v1/suppressions":
			_, _ = w.Write([]byte(`{"suppressions":[{"id":"s1","collection":"findings","query":"agent:x","reason":"test","by":"amy","expires":"2026-12-03T00:00:00Z","active":true}]}`))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	rs, err := c.Alerts(context.Background())
	if err != nil || len(rs) != 1 || rs[0].Threshold != 5 || rs[0].LastFired.IsZero() || rs[0].Channels[0] != "slack" {
		t.Fatalf("alerts: %v %+v", err, rs)
	}
	ss, err := c.Suppressions(context.Background())
	if err != nil || len(ss) != 1 || !ss[0].Active || ss[0].By != "amy" || ss[0].Expires.IsZero() {
		t.Fatalf("suppressions: %v %+v", err, ss)
	}
	alerting = false
	if _, err := c.Alerts(context.Background()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a 404 must wrap ErrNotFound: %v", err)
	}
}

// statusReply is a guard's GET /v1/status answer.
const statusReply = `{"version":"1.0.0","extproc":{"mtls":true,"gateway_id_set":true,"trust_gateway_headers":false},
"identity":{"identity_header_set":false,"session_header_set":false,"session_keys_loaded":false},
"policy":{"allow_unsigned":false,"bundles":[]},"plugins":{"tls":true,"identities_pinned":true},
"state":"kubernetes","flow_store":"jetstream","default_profile":"strict","reasoning_bind":true,"a2a_bind":true,
"require_agent_policy":false,"response_inspection":true,"broker_enabled":false}`

func TestStatus(t *testing.T) {
	var auth, path string
	reply, code := statusReply, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		w.WriteHeader(code)
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL + "/", Token: "k"}
	st, err := c.Status(context.Background())
	if err != nil || st.DefaultProfile != "strict" || !st.Extproc.Mtls || st.FlowStore != "jetstream" || auth != "Bearer k" || path != "/v1/status" {
		t.Fatalf("status: %v %+v %q %q", err, st, auth, path)
	}
	// An answer that is not a guard's status is an error, never a status of
	// zero values: a caller would read those as settings.
	for name, bad := range map[string]struct {
		body string
		code int
	}{
		"empty object":       {`{}`, 200},
		"another server":     {`{"status":"ready"}`, 200},
		"not JSON":           {`<html>sign in</html>`, 200},
		"no default profile": {strings.Replace(statusReply, `"default_profile":"strict"`, `"default_profile":""`, 1), 200},
		"refused":            {`{"error":"the deployment status needs a query key"}`, 401},
		"older guard":        {`404 page not found`, 404},
		"outage":             {``, 503},
	} {
		reply, code = bad.body, bad.code
		if st, err := c.Status(context.Background()); err == nil || st != nil {
			t.Errorf("%s: %+v, %v, want an error and no status", name, st, err)
		} else if strings.Contains(err.Error(), "Bearer") {
			t.Errorf("%s: the error names the key header: %v", name, err)
		}
	}
}

// No call follows a redirect: the key goes to the configured API only, and
// only that API answers for the guard.
func TestNoRedirectCarriesTheKey(t *testing.T) {
	var reached []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = append(reached, r.URL.Path+" "+r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(statusReply))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	for _, hc := range []*http.Client{nil, {}} {
		c := &Client{BaseURL: srv.URL, Token: "secret-key", HTTP: hc}
		if _, err := c.Status(context.Background()); err == nil {
			t.Error("a redirected status must be an error")
		}
		if _, err := c.Approvals(context.Background(), ""); err == nil {
			t.Error("a redirected listing must be an error")
		}
		if _, err := c.Decide(context.Background(), "a1", true, "ok"); err == nil {
			t.Error("a redirected decision must be an error")
		}
		if len(reached) != 0 {
			t.Fatalf("a redirect was followed: %v", reached)
		}
		if hc != nil && hc.CheckRedirect != nil {
			t.Error("the caller's HTTP client was changed")
		}
	}
}

// TestKeyNeverLeavesInClearText: the key goes over https, or over http to a
// loopback host; http to another host needs AllowInsecureHTTP, and no error
// repeats a credential the URL holds.
func TestKeyNeverLeavesInClearText(t *testing.T) {
	ctx := context.Background()
	for _, base := range []string{"http://guard.example:8080", "ftp://guard.example", "http://user:secretpw@guard.example", "://bad", "http://127.0.0.1:1/\x7f"} {
		c := &Client{BaseURL: base, Token: "k"}
		_, _, err := c.Raw(ctx, http.MethodGet, "/v1/approvals", nil, nil)
		if err == nil {
			t.Fatalf("%q: a request was sent", base)
		}
		if strings.Contains(err.Error(), "secretpw") {
			t.Fatalf("%q: the error repeats the credential: %v", base, err)
		}
		if _, err := c.Status(ctx); err == nil {
			t.Fatalf("%q: the status was asked", base)
		}
	}
	// The explicit exception passes the URL check: what fails is the dial.
	c := &Client{BaseURL: "http://guard.invalid:8080", Token: "k", AllowInsecureHTTP: true}
	if _, err := c.base(); err != nil {
		t.Fatalf("AllowInsecureHTTP: %v", err)
	}
}

// TestAnswerLargerThanTheCapIsAnError: a long answer is refused whole, never
// cut and used.
func TestAnswerLargerThanTheCapIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 100)))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL + "/"}
	if b, _, err := c.RawLimit(context.Background(), http.MethodGet, "/x", nil, nil, 100); err != nil || len(b) != 100 {
		t.Fatalf("an answer of the cap's size: %d bytes, %v", len(b), err)
	}
	if _, _, err := c.RawLimit(context.Background(), http.MethodGet, "/x", nil, nil, 99); err == nil || !strings.Contains(err.Error(), "larger than 99") {
		t.Fatalf("an answer over the cap: %v", err)
	}
}
