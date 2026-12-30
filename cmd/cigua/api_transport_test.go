package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAPICommandsRefuseClearTextAndRedirects: every command that sends a key
// to an API refuses http to a host that is not loopback, survives a URL that
// does not parse, and does not follow a redirect with the key.
func TestAPICommandsRefuseClearTextAndRedirects(t *testing.T) {
	keys := map[string]string{"CIGUA_APPROVER_KEY": "approver-key-value", "CIGUA_QUERY_KEY": "query-key-value"}
	commands := map[string][]string{
		"agent quarantine": {"agent", "quarantine", "--agent", "spiffe://x/a", "--reason", "r"},
		"agent release":    {"agent", "release", "--agent", "spiffe://x/a"},
		"agent grant":      {"agent", "grant", "--agent", "spiffe://x/a", "--tool", "s/t"},
		"approvals list":   {"approvals", "list"},
		"findings":         {"findings", "severity:high"},
		"suppressions":     {"suppressions", "list"},
		"feedback list":    {"feedback", "list"},
	}
	for name, args := range commands {
		for _, api := range []string{"http://guard.example:8080", "http://bad host/%zz", "://"} {
			code, out := runCLIEnv(t, keys, append(args, "--api", api)...)
			if code == 0 {
				t.Errorf("%s --api %q: exit 0:\n%s", name, api, out)
			}
			if strings.Contains(out, "key-value") {
				t.Errorf("%s --api %q: the output holds a key:\n%s", name, api, out)
			}
		}
		// A redirect to another host is not followed: the key stays here.
		var elsewhere int
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		if code, out := runCLIEnv(t, keys, append(args, "--api", srv.URL)...); code == 0 || elsewhere != 0 {
			t.Errorf("%s: a redirect was followed (exit %d, %d requests elsewhere):\n%s", name, code, elsewhere, out)
		}
		srv.Close()
		other.Close()
	}
	// The exception is explicit: with it the URL is accepted, and the call
	// then fails on the host, which does not exist.
	vars := map[string]string{"CIGUA_APPROVER_KEY": "approver-key-value", "CIGUA_ALLOW_INSECURE_HTTP": "1"}
	_, out := runCLIEnv(t, vars, "agent", "release", "--agent", "spiffe://x/a", "--api", "http://guard.invalid:8080")
	if strings.Contains(out, "only allowed to loopback") {
		t.Errorf("CIGUA_ALLOW_INSECURE_HTTP=1 did not lift the rule:\n%s", out)
	}
}

// TestGuardCallCapsTheAnswer: an answer without end fails the command.
func TestGuardCallCapsTheAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		chunk := []byte(strings.Repeat("a", 1<<20))
		for i := 0; i < 6; i++ {
			_, _ = w.Write(chunk)
		}
	}))
	defer srv.Close()
	code, out := runCLIEnv(t, nil, "agent", "release", "--agent", "spiffe://x/a", "--api", srv.URL)
	if code == 0 || !strings.Contains(out, "larger than") || len(out) > 4096 {
		t.Fatalf("exit %d, %d bytes of output", code, len(out))
	}
}
