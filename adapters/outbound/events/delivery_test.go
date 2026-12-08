package events

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// sleeps records the waits between attempts instead of sleeping.
type sleeps struct {
	mu sync.Mutex
	d  []time.Duration
}

func (s *sleeps) sleep(_ context.Context, d time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d = append(s.d, d)
	return nil
}

func deliveryError(t *testing.T, err error) *domain.AlertDeliveryError {
	t.Helper()
	var de *domain.AlertDeliveryError
	if !errors.As(err, &de) {
		t.Fatalf("want a delivery error, got %v", err)
	}
	return de
}

// A redirect to a login page that answers 200 is not a delivery.
func TestAlertDeliveryDoesNotFollowRedirects(t *testing.T) {
	var login atomic.Int32
	redirect := func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) }
	mux := http.NewServeMux()
	mux.HandleFunc("/teams", redirect)
	mux.HandleFunc("/jira/rest/api/2/issue", redirect)
	mux.HandleFunc("/jira/rest/api/2/search/jql", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"issues": []}`)) })
	mux.HandleFunc("/login", func(http.ResponseWriter, *http.Request) { login.Add(1) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	n := &AlertChannels{Channels: map[string]AlertChannel{
		"teams": {Type: ChannelTeams, URL: srv.URL + "/teams"},
		"jira":  {Type: ChannelJira, URL: srv.URL + "/jira", Project: "SEC"},
	}}
	for name := range n.Channels {
		err := n.Notify(context.Background(), name, testAlert)
		if err == nil || !strings.Contains(err.Error(), "302") || deliveryError(t, err).Unknown {
			t.Errorf("%s: a redirect is a refused delivery, got %v", name, err)
		}
	}
	if login.Load() != 0 {
		t.Fatalf("the redirect was followed %d times", login.Load())
	}
}

// ticketService is a fake Jira, GitHub and ServiceNow. A create files the
// ticket under the ticket key in its body, then reply answers it (nil:
// 201); a lookup answers from the filed keys unless lookup takes it. GitHub
// lists every filed issue labelled cigua, with its key in the body.
type ticketService struct {
	reply  func(http.ResponseWriter, *http.Request)
	lookup func(http.ResponseWriter, *http.Request) bool

	mu      sync.Mutex
	keys    map[string]bool
	creates atomic.Int32
}

func (s *ticketService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			Body          string `json:"body"`           // github
			CorrelationID string `json:"correlation_id"` // servicenow
			Fields        struct {
				Labels []string `json:"labels"`
			} `json:"fields"` // jira
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		if s.keys == nil {
			s.keys = map[string]bool{}
		}
		keys := append(body.Fields.Labels, body.CorrelationID)
		for _, m := range githubMarker.FindAllStringSubmatch(body.Body, -1) {
			keys = append(keys, m[1])
		}
		for _, k := range keys {
			if strings.HasPrefix(k, "cigua-alert-") {
				s.keys[k] = true
			}
		}
		s.mu.Unlock()
		s.creates.Add(1)
		if s.reply != nil {
			s.reply(w, r)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return
	}
	if s.lookup != nil && s.lookup(w, r) {
		return
	}
	q := r.URL.Query()
	filed := func(k string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.keys[k] }
	var reply any
	switch {
	case strings.Contains(r.URL.Path, "/rest/api/2/search"):
		key, issues := strings.TrimSuffix(strings.TrimPrefix(q.Get("jql"), `labels = "`), `"`), []any{}
		if filed(key) {
			issues = append(issues, map[string]any{"key": "SEC-1", "fields": map[string]any{"labels": []string{"cigua", key}}})
		}
		reply = map[string]any{"issues": issues}
	case strings.HasSuffix(r.URL.Path, "/issues"):
		issues := []any{}
		s.mu.Lock()
		for key := range s.keys {
			if q.Get("labels") == "cigua" {
				issues = append(issues, map[string]any{"number": 1, "labels": []map[string]string{{"name": "cigua"}}, "body": "Dedup key\n\n<!-- " + key + " -->"})
			}
		}
		s.mu.Unlock()
		reply = issues
	default:
		key, result := strings.TrimPrefix(q.Get("sysparm_query"), "correlation_id="), []any{}
		if filed(key) {
			result = append(result, map[string]string{"sys_id": "abc", "correlation_id": key})
		}
		reply = map[string]any{"result": result}
	}
	_ = json.NewEncoder(w).Encode(reply)
}

// ticketChannels are the three ticket channels at srv.
func ticketChannels(srv string) map[string]AlertChannel {
	hdr := map[string]string{"Authorization": "Basic x"}
	return map[string]AlertChannel{
		"jira":       {Type: ChannelJira, URL: srv + "/jira", Project: "SEC", Headers: hdr},
		"github":     {Type: ChannelGitHub, URL: srv + "/repos/o/r/issues", Repo: "o/r", Headers: hdr},
		"servicenow": {Type: ChannelServiceNow, URL: srv + "/snow", Headers: hdr},
	}
}

// A ticket create whose outcome is unknown (504, timeout) is not repeated
// within the call, and the next call looks the ticket up before it creates:
// the retry finds the ticket instead of opening a second one (B45).
func TestTicketCreateWithUnknownOutcomeIsLookedUpBeforeARetry(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	for mode, reply := range map[string]func(http.ResponseWriter, *http.Request){
		"504": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGatewayTimeout) },
		"hang": func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		},
	} {
		for name, ch := range ticketChannels("") {
			svc := &ticketService{reply: reply}
			srv := httptest.NewServer(svc)
			ch.URL = srv.URL + ch.URL
			n := &AlertChannels{Channels: map[string]AlertChannel{name: ch}, Timeout: 200 * time.Millisecond, sleep: (&sleeps{}).sleep}
			err := n.Notify(context.Background(), name, testAlert)
			if err == nil || svc.creates.Load() != 1 || deliveryError(t, err).Unknown {
				t.Errorf("%s %s: want one create and a retryable error, got %d creates, %v", mode, name, svc.creates.Load(), err)
			}
			if err := n.Notify(context.Background(), name, testAlert); err != nil || svc.creates.Load() != 1 {
				t.Errorf("%s %s: the retry finds the ticket: %d creates, %v", mode, name, svc.creates.Load(), err)
			}
			srv.Close()
		}
	}
}

// A ticket is created only after a lookup that worked and found nothing
// carrying the key. Jira Data Center, which has no search/jql, is searched
// at search.
func TestTicketLookupDecidesTheCreate(t *testing.T) {
	answer := func(code int, body string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			if code == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "120")
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
			return true
		}
	}
	// A service that ignored the filter lists a ticket without the key.
	unrelated := func(w http.ResponseWriter, r *http.Request) bool {
		reply := `{"issues": [{"fields": {"labels": ["cigua"]}}], "result": [{"correlation_id": "other"}]}`
		if strings.HasSuffix(r.URL.Path, "/issues") {
			reply = `[{"labels": [{"name": "cigua"}]}]`
		}
		_, _ = w.Write([]byte(reply))
		return true
	}
	for name, tc := range map[string]struct {
		lookup  func(http.ResponseWriter, *http.Request) bool
		creates int32
		err     string
	}{
		"nothing filed":  {nil, 1, ""},
		"filter ignored": {unrelated, 1, ""},
		"lookup refused": {answer(http.StatusForbidden, ""), 0, "ticket lookup"},
		"lookup is HTML": {answer(http.StatusOK, "<html>login</html>"), 0, "cannot be read"},
		"lookup 404":     {answer(http.StatusNotFound, ""), 0, "HTTP 404"},
		"rate limited":   {answer(http.StatusTooManyRequests, ""), 0, "HTTP 429"},
	} {
		for ch, c := range ticketChannels("") {
			svc := &ticketService{lookup: tc.lookup}
			srv := httptest.NewServer(svc)
			c.URL = srv.URL + c.URL
			err := (&AlertChannels{Channels: map[string]AlertChannel{ch: c}, sleep: (&sleeps{}).sleep}).Notify(context.Background(), ch, testAlert)
			if svc.creates.Load() != tc.creates || tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Errorf("%s %s: %d creates, %v", name, ch, svc.creates.Load(), err)
			} else if name == "rate limited" && deliveryError(t, err).RetryAfter != 2*time.Minute {
				t.Errorf("%s %s: the wait the lookup was asked for goes back to the evaluator: %v", name, ch, err)
			}
			srv.Close()
		}
	}

	var searched []string
	svc := &ticketService{lookup: func(w http.ResponseWriter, r *http.Request) bool {
		searched = append(searched, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/search/jql") {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		return false
	}}
	srv := httptest.NewServer(svc)
	defer srv.Close()
	n := &AlertChannels{Channels: map[string]AlertChannel{"jira": {Type: ChannelJira, URL: srv.URL + "/jira/rest/api/2/issue", Project: "SEC"}}}
	for range 2 {
		if err := n.Notify(context.Background(), "jira", testAlert); err != nil {
			t.Fatal(err)
		}
	}
	if svc.creates.Load() != 1 || len(searched) != 4 || searched[1] != "/jira/rest/api/2/search" {
		t.Fatalf("Data Center: one create, found again at search: %d creates, %v", svc.creates.Load(), searched)
	}
}

// A create that certainly never reached the service is retried, and so is a
// 5xx on a channel that deduplicates by key.
func TestDeliveryRetriesWhatIsSafeToRepeat(t *testing.T) {
	var dials atomic.Int32
	down := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet { // the ticket lookup finds nothing
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"issues": []}`)), Header: http.Header{}}, nil
		}
		dials.Add(1)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	})}
	s := &sleeps{}
	n := &AlertChannels{Client: down, sleep: s.sleep, Channels: map[string]AlertChannel{
		"jira": {Type: ChannelJira, URL: "https://jira.example.com", Project: "SEC"}}}
	err := n.Notify(context.Background(), "jira", testAlert)
	if err == nil || dials.Load() != 3 || deliveryError(t, err).Unknown {
		t.Fatalf("a refused connection is retried and known not to be delivered: %d attempts, %v", dials.Load(), err)
	}
	// No wait follows the last attempt.
	if len(s.d) != 2 || s.d[0] != 200*time.Millisecond || s.d[1] != 400*time.Millisecond {
		t.Fatalf("want a wait between attempts only: %v", s.d)
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	n = &AlertChannels{sleep: s.sleep, Channels: map[string]AlertChannel{"og": {Type: ChannelOpsgenie, URL: srv.URL, RoutingKey: "k"}}}
	if err := n.Notify(context.Background(), "og", testAlert); err != nil || calls.Load() != 3 {
		t.Fatalf("opsgenie deduplicates by alias, so a 502 is retried: %d calls, %v", calls.Load(), err)
	}
}

// Within one notification a request that may have been processed (a 5xx, a
// timeout) is sent again only to a receiver that deduplicates by key. Slack
// and Teams would show the message twice, so they are sent once and the
// evaluator retries them later; a request that certainly never arrived is
// repeated on every channel (B103).
func TestOnlyDeduplicatingReceiversAreRepeatedAfterAnUnknownOutcome(t *testing.T) {
	refused := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	})}
	for _, tc := range []struct {
		typ          string
		after5xx     int32 // requests when the first two get 502
		afterRefusal int32 // requests when no connection is made
	}{
		{ChannelWebhook, 3, 3},
		{ChannelCloudEvents, 3, 3},
		{ChannelPagerDuty, 3, 3},
		{ChannelOpsgenie, 3, 3},
		{ChannelSlack, 1, 3},
		{ChannelTeams, 1, 3},
	} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) < 3 {
				w.WriteHeader(http.StatusBadGateway)
			}
		}))
		ch := map[string]AlertChannel{"ch": {Type: tc.typ, URL: srv.URL, RoutingKey: "k"}}
		err := (&AlertChannels{Channels: ch, sleep: (&sleeps{}).sleep}).Notify(context.Background(), "ch", testAlert)
		srv.Close()
		if calls.Load() != tc.after5xx || (err == nil) != (tc.after5xx == 3) {
			t.Errorf("%s after a 502: %d requests, %v", tc.typ, calls.Load(), err)
		}
		if err != nil && deliveryError(t, err).Unknown {
			t.Errorf("%s: the evaluator retries a 502 later, so it is not an unknown outcome", tc.typ)
		}
		var dials atomic.Int32
		down := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			dials.Add(1)
			return refused.Transport.RoundTrip(r)
		})}
		_ = (&AlertChannels{Client: down, Channels: ch, sleep: (&sleeps{}).sleep}).Notify(context.Background(), "ch", testAlert)
		if dials.Load() != tc.afterRefusal {
			t.Errorf("%s when no connection is made: %d attempts", tc.typ, dials.Load())
		}
	}
}

// Rate-limit replies are waited out as asked: 429 and GitHub's 403. A wait
// longer than one notification may take goes back to the caller.
func TestDeliveryHonoursRateLimits(t *testing.T) {
	var calls atomic.Int32
	reply := func(http.ResponseWriter) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { // the ticket lookup finds nothing
			_, _ = w.Write([]byte("[]"))
			return
		}
		if calls.Add(1) == 1 {
			reply(w)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	gh := map[string]AlertChannel{"gh": {Type: ChannelGitHub, URL: srv.URL + "/repos/o/r/issues", Repo: "o/r"}}
	for name, tc := range map[string]struct {
		reply func(http.ResponseWriter)
		calls int32
		wait  time.Duration // between the attempts (0: no retry)
		after time.Duration // RetryAfter of the error
	}{
		"429 with Retry-After": {func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
		}, 2, 3 * time.Second, 0},
		"403 secondary rate limit": {func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusForbidden)
		}, 2, 2 * time.Second, 0},
		"403 primary rate limit": {func(w http.ResponseWriter) {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
		}, 2, 200 * time.Millisecond, 0},
		"403 forbidden": {func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }, 1, 0, 0},
		"Retry-After beyond the bound": {func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusForbidden)
		}, 1, 0, 2 * time.Minute},
	} {
		calls.Store(0)
		reply = tc.reply
		s := &sleeps{}
		err := (&AlertChannels{Channels: gh, sleep: s.sleep}).Notify(context.Background(), "gh", testAlert)
		if calls.Load() != tc.calls || (err == nil) != (tc.calls == 2) {
			t.Errorf("%s: %d calls, %v", name, calls.Load(), err)
			continue
		}
		if tc.wait > 0 && (len(s.d) != 1 || s.d[0] != tc.wait) || tc.wait == 0 && len(s.d) != 0 {
			t.Errorf("%s: waits %v, want %v", name, s.d, tc.wait)
		}
		if err != nil {
			if de := deliveryError(t, err); de.RetryAfter != tc.after || de.Unknown {
				t.Errorf("%s: %+v", name, de)
			}
		}
	}
}

func TestRetryAfterForms(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for name, tc := range map[string]struct {
		h    http.Header
		want time.Duration
	}{
		"seconds":    {http.Header{"Retry-After": {"30"}}, 30 * time.Second},
		"date":       {http.Header{"Retry-After": {now.Add(time.Minute).UTC().Format(http.TimeFormat)}}, time.Minute},
		"past date":  {http.Header{"Retry-After": {now.Add(-time.Minute).UTC().Format(http.TimeFormat)}}, 0},
		"reset":      {http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {strconv.FormatInt(now.Add(90*time.Second).Unix(), 10)}}, 90 * time.Second},
		"quota left": {http.Header{"X-Ratelimit-Remaining": {"7"}, "X-Ratelimit-Reset": {strconv.FormatInt(now.Add(90*time.Second).Unix(), 10)}}, 0},
		"garbage":    {http.Header{"Retry-After": {"soon"}}, 0},
		"none":       {http.Header{}, 0},
	} {
		if got := retryAfter(tc.h, now); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// One notification ends at its deadline however slow the channel is.
func TestOneNotificationIsBoundedByItsDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	n := &AlertChannels{Timeout: 50 * time.Millisecond, Channels: map[string]AlertChannel{"slack": {Type: ChannelSlack, URL: srv.URL}}}
	start := time.Now()
	err := n.Notify(context.Background(), "slack", testAlert)
	if took := time.Since(start); err == nil || took > 5*time.Second {
		t.Fatalf("want an error at the deadline, got %v after %s", err, took)
	}
}
