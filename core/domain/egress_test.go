package domain

import (
	"reflect"
	"testing"
)

// TestParseEgressDestination (B206): plain host entries read as before; a
// scoped entry keeps its path prefix and required query values; an entry
// that could be read two ways is refused. Expected values are hand-built.
func TestParseEgressDestination(t *testing.T) {
	ok := []struct {
		in   string
		want EgressDestination
	}{
		{"example.com", EgressDestination{Host: "example.com"}},
		{"*.Corp.Example", EgressDestination{Host: "corp.example"}},
		{" .example.com ", EgressDestination{Host: "example.com"}},
		{"api.example.com:443", EgressDestination{Host: "api.example.com:443"}}, // plain entries are not validated (unchanged)
		{"huggingface.co/acme/", EgressDestination{Host: "huggingface.co", Path: "/acme"}},
		{"HuggingFace.co/Acme/models", EgressDestination{Host: "huggingface.co", Path: "/Acme/models"}},
		{"*.example.com/v1", EgressDestination{Host: "example.com", Path: "/v1"}},
		{"api.example.com/v1/files?tenant=acme", EgressDestination{Host: "api.example.com", Path: "/v1/files", Query: map[string]string{"tenant": "acme"}}},
		{"api.example.com?org=a&project=b", EgressDestination{Host: "api.example.com", Query: map[string]string{"org": "a", "project": "b"}}},
		{"example.com/", EgressDestination{Host: "example.com"}}, // the root covers every path
	}
	for _, tt := range ok {
		got, err := ParseEgressDestination(tt.in)
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: got %+v, %v; want %+v", tt.in, got, err, tt.want)
		}
	}
	if d, _ := ParseEgressDestination("huggingface.co/acme"); !d.Scoped() {
		t.Error("an entry with a path is scoped")
	}
	if d, _ := ParseEgressDestination("huggingface.co"); d.Scoped() {
		t.Error("a host entry is not scoped")
	}
	for _, in := range []string{
		"https://huggingface.co/acme",      // a scheme
		"huggingface.co:443/acme",          // a port
		"user@huggingface.co/acme",         // user info
		"/acme",                            // no host
		"huggingface.co/acme#x",            // a fragment
		"huggingface.co/ac%6De",            // a percent escape
		`huggingface.co/acme\x`,            // a backslash
		"huggingface.co/acme;x",            // a path parameter
		"huggingface.co//acme",             // an empty segment
		"huggingface.co/acme/../x",         // a dot segment
		"huggingface.co/./acme",            // a dot segment
		"api.example.com/v1?tenant",        // no value
		"api.example.com/v1?=acme",         // no key
		"api.example.com/v1?t=a&t=b",       // a key twice
		"api.example.com/v1?tenant=a+b",    // "+" reads two ways
		"api.example.com/v1 ?tenant=acme",  // white space
		"api.example.com/v1?tenant=acme&x", // a pair without "="
	} {
		if d, err := ParseEgressDestination(in); err == nil {
			t.Errorf("%q: accepted as %+v, want an error", in, d)
		}
	}
}
