package targets

import (
	"context"
	"net/http"
	"time"
)

// Reply is one HTTP answer, as PostOnce returns it.
type Reply struct {
	Status int
	Body   []byte
	// RetryAfter is what the Retry-After header asks for, zero when absent.
	RetryAfter time.Duration
	// Location is the Location header of a redirect.
	Location string
}

// PostOnce sends one JSON request and returns the answer whatever its status,
// with no retry: a caller that pays for each attempt (the skill judge, whose
// requests are counted against a spending cap) decides itself whether to send
// it again. It is the same request that the targets send: no redirect is
// followed, so a credential in a header never goes to another host, the
// reply is read up to 8 MiB, and a transport error names the URL without its
// query string or user info. Headers of o are sent after extra.
func (o Options) PostOnce(ctx context.Context, url string, body []byte, extra map[string]string) (Reply, error) {
	r, err := o.send(ctx, o.client(), url, body, extra, nil)
	if err != nil {
		return Reply{}, transportError(err)
	}
	return Reply{Status: r.status, Body: r.body, RetryAfter: r.retryAfter, Location: r.location}, nil
}

// Retryable reports the statuses that mean the other side is busy or failed
// and the same request may succeed later: 408, 429 and every 5xx.
func Retryable(status int) bool { return retried(status) }

// Backoff is the wait before attempt n+1 (n counts from 1): exponential with
// jitter, the server's Retry-After when that is longer, never above 30
// seconds.
func Backoff(attempt int, retryAfter time.Duration) time.Duration {
	return backoff(attempt, retryAfter)
}

// Excerpt is at most 200 bytes of a reply body on one line, with the
// credentials of o (APIKey and the values of Headers) replaced by [redacted].
func (o Options) Excerpt(body []byte) string { return o.excerpt(body) }

// IsRedirect reports whether a status is a redirect.
func IsRedirect(status int) bool {
	return status >= http.StatusMultipleChoices && status < http.StatusBadRequest
}
