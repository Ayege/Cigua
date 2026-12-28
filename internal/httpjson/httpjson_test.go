package httpjson

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWrite(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
		body string
	}{
		{"HTML characters and line separators are escaped", map[string]string{"a": "<&>\u2028"}, `{"a":"\u003c\u0026\u003e\u2028"}` + "\n"},
		{"nil", nil, "null\n"},
		// The status is sent before the value is encoded.
		{"a value that cannot be encoded leaves no body", map[string]any{"a": make(chan int)}, ""},
	} {
		w := httptest.NewRecorder()
		w.Header().Set("Cache-Control", "no-store")
		Write(w, http.StatusTeapot, c.v)
		if w.Code != http.StatusTeapot || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Body.String() != c.body {
			t.Errorf("%s: %d %v %q, want %q", c.name, w.Code, w.Header(), w.Body.String(), c.body)
		}
	}
}
