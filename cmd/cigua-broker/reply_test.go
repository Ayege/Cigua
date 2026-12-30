package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/credentials"
)

// The bytes of a mint reply: the status, the headers, encoding/json's
// escaping of HTML characters and a newline after the value.
func TestReplyBytes(t *testing.T) {
	w := httptest.NewRecorder()
	(&server{}).reply(w, http.StatusForbidden, credentials.MintResponseJSON{Error: "<no & grant>"})
	want := `{"id":"","audience":"","expires_at":"0001-01-01T00:00:00Z","error":"\u003cno \u0026 grant\u003e"}` + "\n"
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Body.String() != want {
		t.Errorf("%d %v %q, want %q", w.Code, w.Header(), w.Body.String(), want)
	}
}
