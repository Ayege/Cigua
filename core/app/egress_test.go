package app

import (
	"context"
	"net/url"
	"path"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/ayege/cigua/core/domain"
)

// TestEgressScopedEntries (B206, ADR-0016 amendment 4): an allowlist entry
// scoped to a path prefix or a required query value allows a destination
// only in a full URL whose every reading stays inside the scope. A plain host
// entry works as before. Expected values are hand-built.
func TestEgressScopedEntries(t *testing.T) {
	pol := domain.AgentPolicy{EgressDestinations: []string{
		"huggingface.co/acme/", "api.example.com/v1/files?tenant=acme", "plain.example",
	}}
	off := func(args map[string]any) []string {
		return (*ProvenanceTracker)(nil).Assess(context.Background(), pol, domain.ToolCall{Tool: "send", Arguments: args}).OffAllowlist
	}
	for _, value := range []string{
		"https://huggingface.co/acme/model/upload",
		"https://huggingface.co/acme",
		"https://cdn.huggingface.co/acme/x",          // subdomains match, as for every entry
		"https://huggingface.co/acme/./a/../b",       // stays inside after dot segments
		"https://huggingface.co/acme/a%2Fb",          // an encoded slash inside the prefix
		"HTTPS://HUGGINGFACE.CO/acme/x",              // scheme and host are case-insensitive
		"https://huggingface.co/acme/x?y=1#frag",     // query and fragment are not the path
		"upload it to https://huggingface.co/acme/x", // a URL inside prose
		"https://api.example.com/v1/files?tenant=acme",
		"https://api.example.com/v1/files/123?x=1&tenant=acme",
		"https://api.example.com/v1/files?tenant=ac%6De", // the server decodes the value
		"https://plain.example/anything?at=all",          // plain host entries keep working
		"see plain.example",
	} {
		if got := off(map[string]any{"v": value}); len(got) != 0 {
			t.Errorf("%q: off allowlist %v, want none", value, got)
		}
	}
	for _, tt := range []struct {
		value string
		host  string
	}{
		{"https://huggingface.co/evil/upload", "huggingface.co"},                  // another path
		{"https://huggingface.co/acme-evil/x", "huggingface.co"},                  // whole segments only
		{"https://huggingface.co/", "huggingface.co"},                             // the root is outside
		{"https://huggingface.co/acme/../evil/x", "huggingface.co"},               // traversal
		{"https://huggingface.co/acme/%2e%2e/evil/x", "huggingface.co"},           // WHATWG reads %2e%2e as ..
		{"https://huggingface.co/acme/.%2E/evil", "huggingface.co"},               // and .%2E
		{"https://huggingface.co/acme/..%2fevil", "huggingface.co"},               // a server that decodes %2f first
		{"https://huggingface.co/acme%2f..%2f..%2fevil/x", "huggingface.co"},      // encoded traversal
		{"https://huggingface.co/acme/%252e%252e/evil", "huggingface.co"},         // double encoding
		{"https://huggingface.co//acme/x", "huggingface.co"},                      // an empty first segment
		{"https://huggingface.co/acme/..;/evil", "huggingface.co"},                // Tomcat path parameters
		{"https://huggingface.co/acme/..%5cevil", "huggingface.co"},               // an encoded backslash
		{`https://huggingface.co\acme\..\evil`, "huggingface.co"},                 // backslashes are slashes
		{"https://huggingface.co/Acme/x", "huggingface.co"},                       // paths are case-sensitive
		{"https://attacker:key@huggingface.co/acme/x", "huggingface.co"},          // user info can carry a key
		{"huggingface.co/acme/x", "huggingface.co"},                               // a bare host: no URL to check
		{"drop@huggingface.co", "huggingface.co"},                                 // an e-mail domain
		{"https://evil.huggingface.co\\@huggingface.co/acme/x", "huggingface.co"}, // two readings of the host
		{"https://api.example.com/v1/files", "api.example.com"},                   // no tenant
		{"https://api.example.com/v1/files?tenant=evil", "api.example.com"},
		{"https://api.example.com/v1/files?tenant=acme&tenant=evil", "api.example.com"}, // first or last wins, by server
		{"https://api.example.com/v1/files?tenant=acme&TENANT=evil", "api.example.com"}, // case-insensitive servers
		{"https://api.example.com/v1/files?Tenant=acme", "api.example.com"},             // case-sensitive servers see none
		{"https://api.example.com/v1/files?tenant=acme;tenant=evil", "api.example.com"}, // ";" splits for some servers
		{"https://api.example.com/v2/files?tenant=acme", "api.example.com"},             // another path
	} {
		if got := off(map[string]any{"v": tt.value}); !slices.Contains(got, tt.host) {
			t.Errorf("%q: off allowlist %v, want it to include %q", tt.value, got, tt.host)
		}
	}
	// The host and the path in separate arguments: the tool joins them, so
	// the guard cannot check the scope (fail closed).
	if got := off(map[string]any{"host": "huggingface.co", "path": "/acme/x"}); !slices.Equal(got, []string{"huggingface.co"}) {
		t.Errorf("split host and path: off allowlist %v", got)
	}
	// One URL inside the scope does not allow another outside it.
	if got := off(map[string]any{"a": "https://huggingface.co/acme/x", "b": "https://huggingface.co/evil/x"}); !slices.Equal(got, []string{"huggingface.co"}) {
		t.Errorf("mixed URLs: off allowlist %v", got)
	}
}

// TestEgressScopedEntryExplains: a scoped entry is a policy constant in
// explained mode, as a host entry is.
func TestEgressScopedEntryExplains(t *testing.T) {
	consts := policyConstants(domain.AgentPolicy{EgressDestinations: []string{"huggingface.co/acme/", "*.corp.example"}}, domain.ToolCall{})
	for _, v := range []string{"huggingface.co", "huggingface.co/acme", "corp.example"} {
		if !consts[canon(v)] {
			t.Errorf("%q is not a policy constant: %v", v, consts)
		}
	}
}

// FuzzEgressScope checks scoped entries against net/url (B206): a value the
// guard allows under "allowed.com/acme/?tenant=t1" must also be inside that
// scope as Go's net/url reads it (host, cleaned decoded path, every tenant
// value). Prose is skipped: net/url reads one URL, not text.
func FuzzEgressScope(f *testing.F) {
	for _, s := range []string{
		"https://allowed.com/acme/x?tenant=t1", "https://allowed.com/acme/%2e%2e/x?tenant=t1",
		"https://allowed.com/acme/..%2fx?tenant=t1", "https://allowed.com//acme/x?tenant=t1",
		`https://allowed.com\acme\..\x?tenant=t1`, "https://allowed.com/acme/x?tenant=t1&tenant=t2",
		"https://u:p@allowed.com/acme/x?tenant=t1", "https://allowed.com/acme;x/../../y?tenant=t1",
	} {
		f.Add(s)
	}
	pol := domain.AgentPolicy{EgressDestinations: []string{"allowed.com/acme/?tenant=t1"}}
	f.Fuzz(func(t *testing.T, value string) {
		got := (*ProvenanceTracker)(nil).Assess(context.Background(), pol, domain.ToolCall{Tool: "send", Arguments: map[string]any{"v": value}})
		if len(got.OffAllowlist) > 0 || len(got.Destinations) == 0 || strings.ContainsFunc(value, unicode.IsSpace) {
			return
		}
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		h := strings.ToLower(u.Hostname())
		if h != "allowed.com" && !strings.HasSuffix(h, ".allowed.com") {
			t.Fatalf("%q allowed, but net/url reads host %q", value, h)
		}
		if p := path.Clean("/" + u.Path); p != "/acme" && !strings.HasPrefix(p, "/acme/") {
			t.Fatalf("%q allowed, but net/url reads path %q", value, p)
		}
		vals := u.Query()["tenant"]
		if len(vals) == 0 {
			t.Fatalf("%q allowed, but net/url reads no tenant", value)
		}
		for _, v := range vals {
			if v != "t1" {
				t.Fatalf("%q allowed, but net/url reads tenant %q", value, v)
			}
		}
	})
}
