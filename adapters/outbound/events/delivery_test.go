package events

import (
	"context"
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

// A ticket create whose outcome is unknown (504, timeout) is not repeated:
// every repeat could be another ticket.
func TestTicketCreateIsNotRepeatedWhenItsOutcomeIsUnknown(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/504/", func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusGatewayTimeout)
	})
	mux.HandleFunc("/hang/", func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(release)
	hdr := map[string]string{"Authorization": "Basic x"}
	for _, mode := range []string{"/504", "/hang"} {
		for name, ch := range map[string]AlertChannel{
			"jira":       {Type: ChannelJira, URL: srv.URL + mode + "/jira", Project: "SEC", Headers: hdr},
			"github":     {Type: ChannelGitHub, URL: srv.URL + mode + "/repos/o/r/issues", Repo: "o/r", Headers: hdr},
			"servicenow": {Type: ChannelServiceNow, URL: srv.URL + mode + "/snow", Headers: hdr},
		} {
			calls.Store(0)
			s := &sleeps{}
			n := &AlertChannels{Channels: map[string]AlertChannel{name: ch}, Timeout: 100 * time.Millisecond, sleep: s.sleep}
			err := n.Notify(context.Background(), name, testAlert)
			if err == nil || calls.Load() != 1 {
				t.Fatalf("%s %s: want one request and an error, got %d requests, %v", mode, name, calls.Load(), err)
			}
			if !deliveryError(t, err).Unknown {
				t.Errorf("%s %s: the error must say the ticket may exist: %v", mode, name, err)
			}
		}
	}
}

// A create that certainly never reached the service is retried, and so is a
// 5xx on a channel that deduplicates by key.
func TestDeliveryRetriesWhatIsSafeToRepeat(t *testing.T) {
	var dials atomic.Int32
	down := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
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

// Rate-limit replies are waited out as asked: 429 and GitHub's 403. A wait
// longer than one notification may take goes back to the caller.
func TestDeliveryHonoursRateLimits(t *testing.T) {
	var calls atomic.Int32
	reply := func(http.ResponseWriter) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
