// Package httpjson writes the JSON replies of the HTTP APIs.
package httpjson

import (
	"encoding/json"
	"net/http"
)

// Write answers code with v as application/json: encoding/json's defaults
// (HTML characters escaped) and a newline after the value. Headers set on w
// before are kept. The status is sent first, so a value that cannot be
// encoded leaves the body empty.
func Write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
