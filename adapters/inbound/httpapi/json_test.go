package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

type unreachableApprovals struct{ ports.ApprovalStore }

func (unreachableApprovals) List(context.Context, domain.ApprovalStatus) ([]domain.Approval, error) {
	return nil, errors.New("<store & co>")
}

// The bytes of a JSON reply: the status, the content type, encoding/json's
// escaping of HTML characters, a newline after the value and the error body.
func TestJSONReplyBytes(t *testing.T) {
	a, failing, _ := auditedAPI(t)
	a.Engine.Approvals.Store = unreachableApprovals{a.Engine.Approvals.Store}
	var seen map[string]string
	for _, c := range []struct {
		name, url, token string
		status           int
		retryAfter, body string
	}{
		{"not enabled", newAPI(t, &seen).URL, "", http.StatusNotImplemented, "", `{"error":"approvals are not enabled"}` + "\n"},
		{"store failure", failing.URL, "atok", http.StatusServiceUnavailable, "1", `{"error":"\u003cstore \u0026 co\u003e"}` + "\n"},
	} {
		req, err := http.NewRequest(http.MethodGet, c.url+"/v1/approvals", nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != c.status || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Retry-After") != c.retryAfter || string(b) != c.body {
			t.Errorf("%s: %d %v %q, want %d %q", c.name, resp.StatusCode, resp.Header, b, c.status, c.body)
		}
	}
}
