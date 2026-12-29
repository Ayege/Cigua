package console

import (
	"net/http"
	"testing"
)

// The bytes of a JSON reply: the status, the content type, encoding/json's
// escaping of HTML characters and a newline after the value.
func TestJSONReplyBytes(t *testing.T) {
	tok := "0123456789abcdef0123"
	s, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User", APITokens: []string{tok}})
	s.Probes = []Probe{{ID: "<a&b>", Turns: 1}}
	for _, c := range []struct {
		name, path, token string
		status            int
		body              string
	}{
		{"refused", "/api/v1/library", "wrong-token-0000000", http.StatusUnauthorized, `{"error":"unauthorized"}` + "\n"},
		{"list", "/api/v1/library", tok, http.StatusOK,
			`{"probes":[{"id":"\u003ca\u0026b\u003e","detection":"","category":"","source":"","turns":1}]}` + "\n"},
	} {
		w := do(h, "GET", c.path, nil, map[string]string{"Authorization": "Bearer " + c.token})
		if w.Code != c.status || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != c.body {
			t.Errorf("%s: %d %q %q, want %d %q", c.name, w.Code, w.Header().Get("Content-Type"), w.Body.String(), c.status, c.body)
		}
	}
}
