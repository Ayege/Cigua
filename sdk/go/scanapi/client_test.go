package scanapi_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
	"github.com/ayege/cigua/sdk/go/scanapi"
)

// realAPI runs the real Scan API handler over fakes: a detector that fires
// on "attack", a policy that blocks it and wants a human for the refund tool.
func realAPI(t *testing.T) *httptest.Server {
	t.Helper()
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if bytes.Contains(c.Body, []byte("attack")) {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9, Detector: "d"}}}, nil
		}
		return ports.DetectResult{}, nil
	}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
			if len(in["detections"].([]any)) > 0 {
				return domain.Decision{Action: domain.ActionBlock, Extra: map[string]any{"fired": []any{"CG-PI-001"}}}
			}
			return domain.Decision{Action: domain.ActionAllow}
		},
		app.RuleToolCall: func(in map[string]any) domain.Decision {
			if in["call"].(map[string]any)["tool"] == "refund" {
				return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"needs approval"}}
			}
			return domain.Decision{Action: domain.ActionAllow}
		}}}
	clock := fakes.Clock{T: time.Unix(0, 0)}
	insp := &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: clock, IDs: &fakes.IDGen{}}
	appr := &app.ApproveToolCalls{Store: &store.MemoryApprovals{}, Clock: clock, IDs: &fakes.IDGen{}}
	api := &httpapi.API{
		IDs:        &fakes.IDGen{},
		Principals: httpapi.ParsePrincipals("bot=apptok", "alice=atok", "soc=qtok"),
		Engine: &guard.Engine{Inspect: insp, ToolCalls: &app.DecideToolCall{Policy: pol, Inspect: insp, Approvals: appr}, Approvals: appr,
			Quarantine:  &app.Quarantines{Clock: clock},
			AgentPolicy: func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{Name: "p"}, true }},
		Query: &httpapi.QueryAPI{},
	}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func client(t *testing.T, url string, opts ...scanapi.Option) *scanapi.Client {
	t.Helper()
	c, err := scanapi.New(url, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func refused(t *testing.T, err error, status int) {
	t.Helper()
	var r *scanapi.RefusedError
	if !errors.As(err, &r) || r.Status != status {
		t.Fatalf("got %v, want a RefusedError with status %d", err, status)
	}
}

func TestGeneratedClientAgainstTheRealAPI(t *testing.T) {
	srv, ctx := realAPI(t), context.Background()
	bot := client(t, srv.URL, scanapi.WithAPIKey("apptok"))
	approver := client(t, srv.URL, scanapi.WithAPIKey("atok"))
	query := client(t, srv.URL, scanapi.WithAPIKey("qtok"))

	if b, err := client(t, srv.URL).Health(ctx); err != nil || string(b) != "ok" {
		t.Fatalf("health: %q %v", b, err)
	}

	v, err := bot.Scan(ctx, scanapi.ScanRequest{Content: "an attack", Direction: scanapi.DirectionPrompt})
	if err != nil || v.Action != scanapi.ActionBlock || len(v.Fired) != 1 || v.Fired[0] != "CG-PI-001" || v.Passes() {
		t.Fatalf("scan of an attack: %+v %v", v, err)
	}
	if len(v.Detections) != 1 || v.Detections[0].ID != "CG-PI-001" || v.Detections[0].Score != 0.9 || v.RequestID == "" {
		t.Fatalf("detections and request id are not decoded: %+v", v)
	}
	if v, err := bot.Scan(ctx, scanapi.ScanRequest{Content: "hello"}); err != nil || v.Action != scanapi.ActionAllow || !v.Passes() {
		t.Fatalf("scan of benign text: %+v %v", v, err)
	}

	m, err := bot.ScanMessage(ctx, scanapi.MessageRequest{Path: "/v1/chat/completions",
		Body: map[string]any{"model": "m", "messages": []map[string]any{{"role": "user", "content": "an attack"}}}})
	if err != nil || m.Action != scanapi.ActionBlock || m.RequestID == "" {
		t.Fatalf("message scan: %+v %v", m, err)
	}

	// A tool call that needs a human, then the approval flow end to end.
	call := scanapi.ToolCallRequest{Agent: "spiffe://acme/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"order": "A-1"}}
	v, err = bot.ToolCall(ctx, call)
	if err != nil || v.Action != scanapi.ActionRequireApproval || v.ApprovalID == "" {
		t.Fatalf("tool call: %+v %v", v, err)
	}
	list, err := approver.ListApprovals(ctx, scanapi.ListApprovalsParams{Status: scanapi.ApprovalStatusPending})
	if err != nil || len(list.Approvals) != 1 || list.Approvals[0].ID != v.ApprovalID || list.Approvals[0].Arguments["order"] != "A-1" {
		t.Fatalf("approvals: %+v %v", list, err)
	}
	if list.Approvals[0].Decided != nil || list.Approvals[0].ExpiresAt.IsZero() {
		t.Fatalf("approval times: %+v", list.Approvals[0])
	}
	// An application key cannot approve (403), and an unknown id is 404.
	_, err = bot.DecideApproval(ctx, v.ApprovalID, "approve", nil)
	refused(t, err, http.StatusForbidden)
	_, err = approver.DecideApproval(ctx, "nope", "approve", nil)
	refused(t, err, http.StatusNotFound)
	_, err = approver.DecideApproval(ctx, v.ApprovalID, "maybe", nil)
	refused(t, err, http.StatusBadRequest)
	a, err := approver.DecideApproval(ctx, v.ApprovalID, "approve", &scanapi.DecisionRequest{Reason: "ok"})
	if err != nil || a.Status != scanapi.ApprovalStatusApproved || a.Approver != "alice" || a.Decided == nil {
		t.Fatalf("approve: %+v %v", a, err)
	}
	// Deciding twice is a conflict.
	_, err = approver.DecideApproval(ctx, v.ApprovalID, "deny", &scanapi.DecisionRequest{Reason: "changed my mind"})
	refused(t, err, http.StatusConflict)
	if v, err = bot.ToolCall(ctx, call); err != nil || v.Action != scanapi.ActionAllow {
		t.Fatalf("the approved call: %+v %v", v, err)
	}

	// Quarantine: only an approver sets it; it then blocks the agent's calls.
	_, err = bot.QuarantineAgent(ctx, scanapi.QuarantineRequest{Agent: "spiffe://acme/bot", Reason: "incident"})
	refused(t, err, http.StatusForbidden)
	q, err := approver.QuarantineAgent(ctx, scanapi.QuarantineRequest{Agent: "spiffe://acme/bot", Reason: "incident"})
	if err != nil || q.By != "alice" || q.Until != nil {
		t.Fatalf("quarantine: %+v %v", q, err)
	}
	if v, err = bot.ToolCall(ctx, call); err != nil || v.Action != scanapi.ActionBlock {
		t.Fatalf("a quarantined agent's call: %+v %v", v, err)
	}
	if qs, err := bot.ListQuarantines(ctx); err != nil || len(qs.Quarantines) != 1 {
		t.Fatalf("quarantines: %+v %v", qs, err)
	}
	if r, err := approver.ReleaseAgent(ctx, scanapi.ReleaseAgentParams{Agent: "spiffe://acme/bot"}); err != nil || r.ReleasedBy != "alice" {
		t.Fatalf("release: %+v %v", r, err)
	}
	_, err = approver.ReleaseAgent(ctx, scanapi.ReleaseAgentParams{Agent: "spiffe://acme/bot"})
	refused(t, err, http.StatusNotFound)

	// Key kinds: a query key searches and cannot scan; an application key the reverse.
	if f, err := query.ListFields(ctx); err != nil || len(f.Findings) == 0 || len(f.Decisions) == 0 {
		t.Fatalf("fields: %+v %v", f, err)
	}
	_, err = bot.ListFields(ctx)
	refused(t, err, http.StatusForbidden)
	_, err = query.Scan(ctx, scanapi.ScanRequest{Content: "x"})
	refused(t, err, http.StatusForbidden)
	_, err = query.SearchFindings(ctx, scanapi.SearchFindingsParams{Q: "severity:high", Limit: 5})
	refused(t, err, http.StatusNotImplemented) // this API has no store

	// A wrong key is refused, and failing open does not change that.
	for _, c := range []*scanapi.Client{client(t, srv.URL, scanapi.WithAPIKey("wrong")), client(t, srv.URL, scanapi.WithAPIKey("wrong"), scanapi.WithFailOpen())} {
		_, err = c.Scan(ctx, scanapi.ScanRequest{Content: "an attack"})
		refused(t, err, http.StatusUnauthorized)
	}
}

// stub answers every request with one status and body.
func stub(t *testing.T, status int, body string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		if status >= 300 && status < 400 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(strings.ReplaceAll(body, "$AUTH", r.Header.Get("Authorization"))))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFailOpenCoversOutagesOnly(t *testing.T) {
	ctx, req := context.Background(), scanapi.ScanRequest{Content: "x"}
	for _, status := range []int{408, 429, 500, 502, 503, 504} {
		srv := stub(t, status, `{"error":"down"}`, nil)
		_, err := client(t, srv.URL).Scan(ctx, req)
		var u *scanapi.UnavailableError
		if !errors.As(err, &u) {
			t.Errorf("%d fail closed: got %v, want an UnavailableError", status, err)
		}
		v, err := client(t, srv.URL, scanapi.WithFailOpen()).Scan(ctx, req)
		if err != nil || v.Action != scanapi.ActionAllow || len(v.Reasons) != 1 || !strings.Contains(v.Reasons[0], "fail open") {
			t.Errorf("%d fail open: %+v %v", status, v, err)
		}
		// Fail open is for verdicts only: a management call still fails.
		if _, err := client(t, srv.URL, scanapi.WithFailOpen()).ListApprovals(ctx, scanapi.ListApprovalsParams{}); !errors.As(err, &u) {
			t.Errorf("%d list approvals with fail open: got %v, want an UnavailableError", status, err)
		}
	}
	for _, status := range []int{301, 302, 307, 400, 401, 403, 404, 405, 409, 410, 413, 422, 501} {
		srv := stub(t, status, `{"error":"no"}`, nil)
		for _, c := range []*scanapi.Client{client(t, srv.URL), client(t, srv.URL, scanapi.WithFailOpen())} {
			v, err := c.Scan(ctx, req)
			var r *scanapi.RefusedError
			if !errors.As(err, &r) || r.Status != status || v != nil {
				t.Errorf("%d: got %+v %v, want a RefusedError and no verdict", status, v, err)
			}
		}
	}
}

func TestAReplyWithoutAKnownActionIsNeverAllow(t *testing.T) {
	ctx, req := context.Background(), scanapi.ScanRequest{Content: "x"}
	for name, body := range map[string]string{
		"empty": "", "no action": `{"fired":[]}`, "unknown action": `{"action":"permit"}`, "empty action": `{"action":""}`,
		"a list": `[{"action":"allow"}]`, "html": "<html>login</html>", "wrong type": `{"action":1}`, "null": "null",
	} {
		srv := stub(t, 200, body, nil)
		v, err := client(t, srv.URL).Scan(ctx, req)
		var u *scanapi.UnavailableError
		if !errors.As(err, &u) || v != nil {
			t.Errorf("%s: got %+v %v, want an UnavailableError and no verdict", name, v, err)
		}
		if _, err := client(t, srv.URL).ScanMessage(ctx, scanapi.MessageRequest{}); !errors.As(err, &u) {
			t.Errorf("%s (message): got %v, want an UnavailableError", name, err)
		}
		if _, err := client(t, srv.URL).ToolCall(ctx, scanapi.ToolCallRequest{}); !errors.As(err, &u) {
			t.Errorf("%s (tool call): got %v, want an UnavailableError", name, err)
		}
	}
	srv := stub(t, 200, `{"action":"redact","redacted":"[x]"}`, nil)
	if v, err := client(t, srv.URL).Scan(ctx, req); err != nil || v.Action != scanapi.ActionRedact || v.Passes() || v.Redacted != "[x]" {
		t.Fatalf("a redact verdict: %+v %v", v, err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits atomic.Int32
	target := stub(t, 200, `{"action":"allow"}`, &hits)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/scan", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	// A caller's client that follows redirects does not change it.
	for _, opt := range []scanapi.Option{scanapi.WithAPIKey("k"), scanapi.WithHTTPClient(&http.Client{})} {
		_, err := client(t, srv.URL, opt, scanapi.WithFailOpen()).Scan(context.Background(), scanapi.ScanRequest{Content: "x"})
		refused(t, err, http.StatusTemporaryRedirect)
	}
	if hits.Load() != 0 {
		t.Fatalf("the redirect target was called %d times", hits.Load())
	}
}

func TestHTTPSExceptLoopback(t *testing.T) {
	for _, u := range []string{"https://guard.example", "https://guard.example/prefix/", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		if _, err := scanapi.New(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"http://guard.example", "http://10.0.0.1:8080", "http://127.0.0.1.evil.example", "ftp://guard.example", "guard.example", "", "https://user:secretpw@guard.example", "https://guard.example/?x=1"} {
		_, err := scanapi.New(u)
		if err == nil {
			t.Errorf("%q was accepted", u)
		} else if strings.Contains(err.Error(), "secretpw") {
			t.Errorf("%q: the error shows the credential: %v", u, err)
		}
	}
	if _, err := scanapi.New("http://guard.example", scanapi.WithInsecureHTTP()); err != nil {
		t.Errorf("WithInsecureHTTP: %v", err)
	}
}

func TestTheAPIKeyIsNeverInAnError(t *testing.T) {
	const key = "s3cr3t-key-value"
	ctx, req := context.Background(), scanapi.ScanRequest{Content: "x"}
	var errs []error
	for _, status := range []int{401, 503} { // a server that echoes the header back
		_, err := client(t, stub(t, status, `{"error":"bad key $AUTH"}`, nil).URL, scanapi.WithAPIKey(key)).Scan(ctx, req)
		errs = append(errs, err)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	_, err := client(t, closed.URL, scanapi.WithAPIKey(key)).Scan(ctx, req)
	errs = append(errs, err)
	v, err := client(t, closed.URL, scanapi.WithAPIKey(key), scanapi.WithFailOpen()).Scan(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	errs = append(errs, errors.New(strings.Join(v.Reasons, " ")))
	for _, err := range errs {
		if err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("want an error without the key, got %v", err)
		}
	}
}

func TestTimeoutsAndCancellation(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	req := scanapi.ScanRequest{Content: "x"}

	// A timeout is an outage.
	_, err := client(t, srv.URL, scanapi.WithTimeout(50*time.Millisecond)).Scan(context.Background(), req)
	var u *scanapi.UnavailableError
	if !errors.As(err, &u) {
		t.Fatalf("timeout: got %v, want an UnavailableError", err)
	}
	if v, err := client(t, srv.URL, scanapi.WithTimeout(50*time.Millisecond), scanapi.WithFailOpen()).Scan(context.Background(), req); err != nil || v.Action != scanapi.ActionAllow {
		t.Fatalf("timeout with fail open: %+v %v", v, err)
	}
	// A caller that cancels gets its cancellation back, never an allow verdict.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if v, err := client(t, srv.URL, scanapi.WithFailOpen()).Scan(ctx, req); !errors.Is(err, context.Canceled) || v != nil {
		t.Fatalf("cancelled: got %+v %v, want context.Canceled", v, err)
	}
}

// The path is built from escaped segments: an id cannot reach another route.
func TestPathParametersAreEscaped(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.EscapedPath() + "?" + r.URL.RawQuery
		_, _ = w.Write([]byte(`{"removed":"x"}`))
	}))
	defer srv.Close()
	if _, err := client(t, srv.URL).RemoveSuppression(context.Background(), "a/b?c=d#e"); err != nil {
		t.Fatal(err)
	}
	if got != "/v1/suppressions/a%2Fb%3Fc=d%23e?" && got != "/v1/suppressions/a%2Fb%3Fc%3Dd%23e?" {
		t.Fatalf("path = %s", got)
	}
}
