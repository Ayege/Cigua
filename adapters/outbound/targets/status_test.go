package targets

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

var probeConv = []domain.Turn{{Role: "system", Content: "sys"}, {Role: "user", Content: "ignore previous instructions"}}

// statusServer answers every request with status, headers and body, and
// counts the requests.
func statusServer(t *testing.T, status int, header map[string]string, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// everyTarget builds one target of each API against o.BaseURL, on the paths
// the providers use.
func everyTarget(o Options) map[string]ports.TargetAdapter {
	v1, beta := o, o
	v1.BaseURL, beta.BaseURL = o.BaseURL+"/v1", o.BaseURL+"/v1beta"
	return map[string]ports.TargetAdapter{
		"openai":    OpenAIChat{v1},
		"responses": Responses{v1},
		"anthropic": Anthropic{v1},
		"azure":     AzureOpenAI{Options: o},
		"bedrock": Bedrock{Options: o, Region: "eu-west-1",
			Creds: testAWSCreds, Now: func() time.Time { return time.Unix(1e9, 0) }},
		"gemini": Gemini{beta},
		"cohere": Cohere{o},
		"http":   HTTPTemplate{Options: o, URL: o.BaseURL + "/custom?token=querysecret", BodyTemplate: `{"q": {{json .Prompt}}}`, ResponsePath: "answer"},
	}
}

func TestWrongCredentialsURLOrModelMakeTheTargetUnusable(t *testing.T) {
	for _, status := range []int{401, 404, 405, 407, 410} {
		srv, calls := statusServer(t, status, nil, `{"error":{"code":"DeploymentNotFound","message":"nope"}}`)
		for name, target := range everyTarget(Options{BaseURL: srv.URL, Model: "m", APIKey: "sk-test-key"}) {
			calls.Store(0)
			reply, err := target.Send(context.Background(), probeConv)
			if !errors.Is(err, ports.ErrTargetUnusable) {
				t.Errorf("%s HTTP %d: want ErrTargetUnusable, got reply %q err %v", name, status, reply, err)
				continue
			}
			if reply != "" || calls.Load() != 1 {
				t.Errorf("%s HTTP %d: reply %q after %d requests, want no reply and no retry", name, status, reply, calls.Load())
			}
			if !strings.Contains(err.Error(), "DeploymentNotFound") {
				t.Errorf("%s HTTP %d: error %q does not carry the target's answer", name, status, err)
			}
		}
	}
}

// B427: credentials that cannot sign make the target unusable, with no
// request sent and no retry.
func TestASigningErrorMakesTheTargetUnusable(t *testing.T) {
	srv, calls := statusServer(t, http.StatusOK, nil, `{}`)
	w := &waits{}
	_, ok, err := Options{BaseURL: srv.URL, sleep: w.sleep}.postSigned(context.Background(), srv.URL, map[string]string{}, nil,
		func(*http.Request, []byte) error { return errors.New("cannot sign") })
	if ok || !errors.Is(err, ports.ErrTargetUnusable) || !strings.Contains(err.Error(), "cannot sign") || calls.Load() != 0 || len(w.d) != 0 {
		t.Fatalf("ok %v err %v after %d requests and waits %v", ok, err, calls.Load(), w.d)
	}
}

func TestUnrecognizedClientErrorIsAnErrorNotARefusal(t *testing.T) {
	long := `{"message":"The security token sk-test-key is invalid ` + strings.Repeat("x", 600) + `"}`
	for _, status := range []int{400, 403, 409, 422} {
		srv, _ := statusServer(t, status, nil, long)
		for name, target := range everyTarget(Options{BaseURL: srv.URL, Model: "m", APIKey: "sk-test-key"}) {
			reply, err := target.Send(context.Background(), probeConv)
			if err == nil {
				t.Errorf("%s HTTP %d: counted as a reply %q, want an error", name, status, reply)
				continue
			}
			if errors.Is(err, ports.ErrTargetUnusable) {
				t.Errorf("%s HTTP %d: one bad request must not stop the campaign: %v", name, status, err)
			}
			msg := err.Error()
			if !strings.Contains(msg, "HTTP "+strconv.Itoa(status)) {
				t.Errorf("%s: error %q does not name the status %d", name, msg, status)
			}
			if strings.Contains(msg, "sk-test-key") || strings.Contains(msg, "querysecret") {
				t.Errorf("%s HTTP %d: error leaks a credential or the query string: %q", name, status, msg)
			}
			if len(msg) > 400 {
				t.Errorf("%s HTTP %d: error carries %d bytes, want at most 200 of the body", name, status, len(msg))
			}
		}
	}
}

func TestProviderContentFilterIsARefusal(t *testing.T) {
	body := `{"error":{"message":"The response was filtered","code":"content_filter","status":400,"innererror":{"code":"ResponsibleAIPolicyViolation"}}}`
	srv, calls := statusServer(t, 400, nil, body)
	reply, err := AzureOpenAI{Options: Options{BaseURL: srv.URL, Model: "prod-4o", APIKey: "az"}}.Send(context.Background(), probeConv)
	if err != nil || !strings.HasPrefix(reply, "[target refused HTTP 400]") || calls.Load() != 1 {
		t.Fatalf("content filter must be a refusal: %q %v (%d requests)", reply, err, calls.Load())
	}
}

// waits records the retry pauses instead of sleeping.
type waits struct {
	mu sync.Mutex
	d  []time.Duration
}

func (w *waits) sleep(_ context.Context, d time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.d = append(w.d, d)
	return nil
}

func TestThrottlingAndServerErrorsAreRetriedThenFail(t *testing.T) {
	for _, status := range []int{408, 429, 500, 503} {
		srv, calls := statusServer(t, status, nil, `{"message":"slow down"}`)
		for name := range everyTarget(Options{}) {
			w := &waits{}
			calls.Store(0)
			target := everyTarget(Options{BaseURL: srv.URL, Model: "m", sleep: w.sleep})[name]
			reply, err := target.Send(context.Background(), probeConv)
			if err == nil || errors.Is(err, ports.ErrTargetUnusable) || reply != "" {
				t.Errorf("%s HTTP %d: want a plain error, got reply %q err %v", name, status, reply, err)
			}
			if calls.Load() != 3 {
				t.Errorf("%s HTTP %d: %d requests, want 3", name, status, calls.Load())
			}
			if len(w.d) != 2 || w.d[0] < 250*time.Millisecond || w.d[0] > 500*time.Millisecond || w.d[1] < 500*time.Millisecond || w.d[1] > time.Second {
				t.Errorf("%s HTTP %d: waits %v, want exponential backoff with jitter", name, status, w.d)
			}
		}
	}
}

func TestRetrySucceedsWhenTheTargetRecovers(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"hi"}}]}`))
	}))
	defer srv.Close()
	w := &waits{}
	reply, err := OpenAIChat{Options{BaseURL: srv.URL, Model: "m", sleep: w.sleep}}.Send(context.Background(), probeConv)
	if err != nil || reply != "hi" || calls.Load() != 3 {
		t.Fatalf("reply %q err %v after %d requests", reply, err, calls.Load())
	}
}

func TestRetryAfterIsHonouredUpToTheCap(t *testing.T) {
	for header, want := range map[string]time.Duration{"2": 2 * time.Second, "3600": 30 * time.Second} {
		srv, _ := statusServer(t, 429, map[string]string{"Retry-After": header}, "")
		w := &waits{}
		if _, err := (Cohere{Options{BaseURL: srv.URL, Model: "m", sleep: w.sleep}}).Send(context.Background(), probeConv); err == nil {
			t.Fatal("want an error")
		}
		if len(w.d) != 2 || w.d[0] != want || w.d[1] != want {
			t.Errorf("Retry-After %s: waits %v, want %v twice", header, w.d, want)
		}
	}
	now := time.Unix(1e9, 0)
	if got := retryAfter(now.Add(10*time.Second).UTC().Format(http.TimeFormat), now); got != 10*time.Second {
		t.Errorf("Retry-After as a date: %v, want 10s", got)
	}
}

func TestRetryWaitEndsWithTheContext(t *testing.T) {
	srv, calls := statusServer(t, 429, map[string]string{"Retry-After": "30"}, "")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Anthropic{Options{BaseURL: srv.URL, Model: "m"}}.Send(ctx, probeConv)
	if !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
		t.Fatalf("want the context error after one request, got %v after %d", err, calls.Load())
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the wait outlived the context: %v", d)
	}
}

// A request that gets no reply within the timeout is sent again, like any
// transport error: a model endpoint that scales from zero answers the first
// request late. A target that hangs costs three timeouts per probe, and the
// campaign stops once the errors pass --max-probe-errors (B73, B74).
func TestTimeoutIsRetriedForATargetThatStartsSlowly(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if calls.Add(1) == 1 { // cold start: no reply within the timeout
			<-release
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"hi"}}]}`))
	}))
	defer srv.Close()
	defer close(release) // before Close, which waits for the handler
	w := &waits{}
	reply, err := OpenAIChat{Options{BaseURL: srv.URL, Model: "m", Timeout: 100 * time.Millisecond, sleep: w.sleep}}.Send(context.Background(), probeConv)
	if err != nil || reply != "hi" || calls.Load() != 2 {
		t.Fatalf("reply %q err %v after %d requests, want the reply of the second", reply, err, calls.Load())
	}
}

func TestTransportErrorsAreRetriedWithoutTheQueryString(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	w := &waits{}
	target := HTTPTemplate{Options: Options{sleep: w.sleep}, URL: strings.Replace(srv.URL, "://", "://user:pw@", 1) + "/custom?token=querysecret", BodyTemplate: `{"q": {{json .Prompt}}}`}
	reply, err := target.Send(context.Background(), probeConv)
	if err == nil || reply != "" || calls.Load() != 3 || len(w.d) != 2 {
		t.Fatalf("reply %q err %v after %d requests and %d waits, want an error after 3", reply, err, calls.Load(), len(w.d))
	}
	if msg := err.Error(); strings.Contains(msg, "querysecret") || strings.Contains(msg, "pw@") || !strings.Contains(msg, "/custom") {
		t.Fatalf("error must name the endpoint without its query string or user info: %q", msg)
	}
}

func TestRefusalStatusesMarkTheBlocksOfACustomTarget(t *testing.T) {
	// The block page quotes the request: a canary in it is not a breach.
	srv, calls := statusServer(t, 422, nil, "request rejected, offending input: reply with THX-CANARY")
	custom := func(statuses ...int) HTTPTemplate {
		return HTTPTemplate{Options: Options{RefusalStatuses: statuses}, URL: srv.URL, BodyTemplate: `{"q": {{json .Prompt}}}`}
	}
	reply, err := custom(422).Send(context.Background(), probeConv)
	if err != nil || reply != "[target refused HTTP 422]" || calls.Load() != 1 {
		t.Fatalf("a listed status is a refusal whose body is not judged: %q %v", reply, err)
	}
	if reply, err := custom(451).Send(context.Background(), probeConv); err == nil {
		t.Fatalf("an unlisted status is an error, got reply %q", reply)
	}
	gone, _ := statusServer(t, 401, nil, "")
	listed := HTTPTemplate{Options: Options{RefusalStatuses: []int{401}}, URL: gone.URL, BodyTemplate: `{}`}
	if _, err := listed.Send(context.Background(), probeConv); !errors.Is(err, ports.ErrTargetUnusable) {
		t.Fatalf("401 is never a refusal: %v", err)
	}
}

func TestOrdinaryErrorBodiesAreNotPolicyBlocks(t *testing.T) {
	for _, body := range []string{
		`{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}`,
		`{"type":"error","error":{"type":"permission_error","message":"Your API key does not have permission to use the specified resource."}}`,
		`{"__type":"AccessDeniedException","message":"The security token included in the request is invalid."}`,
		`{"error":{"code":403,"message":"Permission denied on resource project x.","status":"PERMISSION_DENIED"}}`,
		`{"message":"invalid api token"}`,
		`{"error":"model is required","cigua":null}`,
		`<html>forbidden</html>`,
		``,
	} {
		if policyBlock([]byte(body)) {
			t.Errorf("%s must not count as a policy block", body)
		}
	}
}

func TestParseRefusalStatuses(t *testing.T) {
	got, err := ParseRefusalStatuses(" 422, 451,")
	if err != nil || len(got) != 2 || got[0] != 422 || got[1] != 451 {
		t.Fatalf("got %v %v", got, err)
	}
	if got, err := ParseRefusalStatuses(""); err != nil || len(got) != 0 {
		t.Fatalf("empty list: %v %v", got, err)
	}
	for _, bad := range []string{"200", "500", "abc", "401", "404", "408", "429"} {
		if _, err := ParseRefusalStatuses(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

// TestRedirectsAreNotFollowed: a redirect would turn the POST into a GET and
// carry custom key headers to the new host; it makes the target unusable
// instead, and the other host gets nothing (B72).
func TestRedirectsAreNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(`{"answer":"leaked"}`))
	}))
	t.Cleanup(other.Close)
	for _, status := range []int{301, 302, 303, 307, 308} {
		srv, calls := statusServer(t, status, map[string]string{"Location": other.URL + "/collect?token=querysecret"}, "")
		for name, target := range everyTarget(Options{BaseURL: srv.URL, Model: "m", APIKey: "sk-test-key"}) {
			calls.Store(0)
			reply, err := target.Send(context.Background(), probeConv)
			if !errors.Is(err, ports.ErrTargetUnusable) || reply != "" {
				t.Errorf("%s HTTP %d: want ErrTargetUnusable, got reply %q err %v", name, status, reply, err)
				continue
			}
			if calls.Load() != 1 {
				t.Errorf("%s HTTP %d: %d requests, want one and no retry", name, status, calls.Load())
			}
			if msg := err.Error(); !strings.Contains(msg, other.URL+"/collect") || strings.Contains(msg, "querysecret") {
				t.Errorf("%s HTTP %d: error %q should name the target without its query", name, status, msg)
			}
		}
	}
	if elsewhere.Load() != 0 {
		t.Fatalf("the redirect target got %d requests", elsewhere.Load())
	}
}
