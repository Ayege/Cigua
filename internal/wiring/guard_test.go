package wiring

import "testing"

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/sa/bot", true},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/billing/sa/bot", false},
		{"*", "anything", true},
		{"spiffe://a.b/x", "spiffe://a.b/x", true},
		{"spiffe://a.b/x", "spiffe://aXb/x", false},
	} {
		if got := globMatch(c.p, c.s); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v", c.p, c.s, got)
		}
	}
}
