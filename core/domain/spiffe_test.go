package domain

import (
	"strings"
	"testing"
)

// The cases follow the SPIFFE ID standard (spiffe/spiffe
// standards/SPIFFE-ID.md, sections 2 to 2.3), B192.
func TestValidateSPIFFEID(t *testing.T) {
	long := "spiffe://td/" + strings.Repeat("a", 2048-len("spiffe://td/"))
	for _, c := range []struct {
		id string
		ok bool
	}{
		{"spiffe://acme.dev/ns/support/sa/bot", true},
		{"spiffe://acme.dev", true}, // the trust domain's own id: the path is optional
		{"spiffe://cluster.local/ns/a_b/sa/x-1.2", true},
		{"spiffe://acme.dev/A/Upper/Path", true}, // path segments may be upper case
		{"spiffe://acme.dev/..x/.y/z..", true},   // dots inside a segment are fine
		{long, true},
		{long + "a", false}, // over 2048 bytes
		{"spiffe://" + strings.Repeat("a", 255) + "/x", true},
		{"spiffe://" + strings.Repeat("a", 256) + "/x", false}, // trust domain over 255 bytes
		{"", false},
		{"spiffe://", false},      // no trust domain
		{"spiffe:///ns/a", false}, // no trust domain
		{"SPIFFE://acme.dev/a", false},
		{"Spiffe://acme.dev/a", false},
		{"spiffe://Acme.dev/a", false},  // trust domain must be lower case
		{"spiffe://acme.dev/a/", false}, // trailing slash
		{"spiffe://acme.dev/", false},   // trailing slash
		{"spiffe://acme.dev//a", false}, // empty segment
		{"spiffe://acme.dev/a/./b", false},
		{"spiffe://acme.dev/a/../b", false},
		{"spiffe://acme.dev/..", false},
		{"spiffe://acme.dev/.", false},
		{"spiffe://acme.dev/a%2Fb", false},  // percent-encoding
		{"spiffe://acme%2Edev/a", false},    // percent-encoding in the trust domain
		{"spiffe://acme.dev/a?x=1", false},  // query
		{"spiffe://acme.dev/a#frag", false}, // fragment
		{"spiffe://user@acme.dev/a", false}, // userinfo
		{"spiffe://acme.dev:443/a", false},  // port
		{"spiffe://acme.dev/a b", false},
		{"spiffe://acme.dev/a*", false}, // a glob is not an id
		{"https://acme.dev/a", false},
		{"acme.dev/a", false},
		{"spiffe://acme.dev/café", false}, // non-ASCII
	} {
		err := ValidateSPIFFEID(c.id)
		if (err == nil) != c.ok {
			t.Errorf("ValidateSPIFFEID(%q) = %v, want ok=%v", c.id, err, c.ok)
		}
		if ValidSPIFFEID(c.id) != c.ok {
			t.Errorf("ValidSPIFFEID(%q) != %v", c.id, c.ok)
		}
	}
}

func TestValidateSPIFFEPattern(t *testing.T) {
	for _, c := range []struct {
		p  string
		ok bool
	}{
		{"*", true},
		{"spiffe://*", true},
		{"spiffe://acme.dev/ns/support/*", true},
		{"spiffe://acme.dev/ns/sup*", true},
		{"spiffe://acme.dev*", true},
		{"spiffe://acme.dev/ns/support/sa/bot", true},
		{"spiffe://local/*", true},
		{"", false},
		{"**", false},
		{"spiffe://acme.dev/ns/*/sa/bot", false}, // a glob only at the end
		{"spiffe://*.dev/a", false},
		{"spiffe://acme.dev/a/**", false},
		{"spiffe://acme.dev//*", false},   // empty segment before the glob
		{"spiffe://acme.dev/../*", false}, // dot segment before the glob
		{"spiffe://Acme.dev/*", false},
		{"spiffe://acme.dev/a?/*", false},
		{"spiffe://acme.dev/[ab]*", false}, // Rego glob syntax is not accepted
		{"spiffe://acme.dev/{a,b}", false},
		{"spiffe://acme.dev/a/", false},
		{"bot-*", false},
		{"spiffe:/*", false},
	} {
		if err := ValidateSPIFFEPattern(c.p); (err == nil) != c.ok {
			t.Errorf("ValidateSPIFFEPattern(%q) = %v, want ok=%v", c.p, err, c.ok)
		}
	}
}

// TestValidateTrustDomainPattern (ADR-0048 amendment 3): a2a.delegates
// patterns stay within one trust domain.
func TestValidateTrustDomainPattern(t *testing.T) {
	for p, ok := range map[string]bool{
		"spiffe://acme.dev/ns/workers/*":      true,
		"spiffe://acme.dev/ns/work*":          true,
		"spiffe://acme.dev/*":                 true,
		"spiffe://acme.dev/ns/workers/sa/bot": true,
		"spiffe://acme.dev":                   true,
		"*":                                   false,
		"spiffe://*":                          false,
		"spiffe://acme.dev*":                  false,
		"spiffe://acme.dev/ns/*/sa/bot":       false, // not a pattern at all
	} {
		if err := ValidateTrustDomainPattern(p); (err == nil) != ok {
			t.Errorf("ValidateTrustDomainPattern(%q) = %v, want ok=%v", p, err, ok)
		}
	}
}

func TestAgentMatches(t *testing.T) {
	for _, c := range []struct {
		pattern, id string
		want        bool
	}{
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/sa/bot", true},
		{"spiffe://acme.dev/ns/support/sa/bot", "spiffe://acme.dev/ns/support/sa/bot", true},
		{"*", "spiffe://acme.dev/ns/a/sa/b", true},
		// An identity that is not a valid SPIFFE id matches no pattern, not
		// even "*" (B192).
		{"*", "", false},
		{"*", "bot", false},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/../admin/sa/x", false},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/./sa/x", false},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/sa/x/", false},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/%2e%2e/x", false},
		{"spiffe://acme.dev/ns/support/sa/bot", "SPIFFE://acme.dev/ns/support/sa/bot", false},
		{"spiffe://acme.dev/ns/support/sa/bot", "spiffe://ACME.dev/ns/support/sa/bot", false},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/billing/sa/x", false},
	} {
		if got := AgentMatches(c.pattern, c.id); got != c.want {
			t.Errorf("AgentMatches(%q, %q) = %v, want %v", c.pattern, c.id, got, c.want)
		}
	}
	if AgentMatchesAny(nil, "spiffe://acme.dev/a") {
		t.Error("no patterns must match nothing")
	}
	if !AgentMatchesAny([]string{"spiffe://other/*", "spiffe://acme.dev/*"}, "spiffe://acme.dev/a") {
		t.Error("second pattern should match")
	}
}

// B536: how far a pattern reaches, for the posture review.
func TestPatternScope(t *testing.T) {
	for _, tc := range []struct {
		p            string
		spans, whole bool
	}{
		{"*", true, false},
		{"spiffe://*", true, false},
		{"spiffe://acme*", true, false},
		{"spiffe://acme.dev/*", false, true},
		{"spiffe://acme.dev/ns/*", false, true}, // every namespace (B536 audit)
		{"spiffe://acme.dev/ns*", false, true},
		{"spiffe://acme.dev/n*", false, true},
		{"spiffe://acme.dev/ns/a*", false, false},
		{"spiffe://acme.dev/sa/*", false, false},
		{"spiffe://acme.dev/NS/*", false, false},
		{"**", true, false}, // built by hand: the first '*' decides, as GlobMatch reads it
		{"spi*", true, false},
		{"spiffe://*/ns/a/*", true, false},
		{"spiffe://acme.dev/*/sa/bot", false, true},
		{"spiffe://acme.dev/ns/work*", false, false},
		{"spiffe://acme.dev/ns/workers/sa/bot", false, false},
		{"spiffe://acme.dev", false, false},
		{"spiffe://acme.dev/", false, false},
		{"spiffe:///*", false, false},
		{"acme.dev/*", false, false},
		{"", false, false},
	} {
		if got := PatternSpansTrustDomains(tc.p); got != tc.spans {
			t.Errorf("PatternSpansTrustDomains(%q) = %v, want %v", tc.p, got, tc.spans)
		}
		if got := PatternIsWholeTrustDomain(tc.p); got != tc.whole {
			t.Errorf("PatternIsWholeTrustDomain(%q) = %v, want %v", tc.p, got, tc.whole)
		}
		// The helpers agree with the guard's match (AgentMatches) on the
		// patterns a delegate may hold: a whole one takes any namespace's id.
		if tc.whole && ValidateTrustDomainPattern(tc.p) == nil && !AgentMatches(tc.p, "spiffe://acme.dev/ns/zz/sa/x") {
			t.Errorf("%q is reported whole but does not match an id in another namespace", tc.p)
		}
	}
}
