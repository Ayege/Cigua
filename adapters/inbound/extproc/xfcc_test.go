package extproc

import (
	"strings"
	"testing"
)

// B189 (S-ID-3): XFCC is read per Envoy's grammar (configuration/http/
// http_conn_man/headers, Envoy v1.40.2): elements split on ",", pairs on ";",
// a value with "," ";" or "=" is double-quoted, a quote inside it is \". The
// last element is the one the nearest proxy appended. An element with more
// than one SPIFFE URI names no single client and gives no identity.
func TestSPIFFEFromXFCC(t *testing.T) {
	cases := []struct{ name, xfcc, want string }{
		{"one URI", `URI=spiffe://acme.dev/ns/a/sa/bot`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"Envoy's SANITIZE_SET element", `By=spiffe://acme.dev/gw;Hash=468ed33b;Subject="CN=bot,OU=agents";URI=spiffe://acme.dev/ns/a/sa/bot`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"quoted URI value", `URI="spiffe://acme.dev/ns/a/sa/bot"`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"last element is the nearest proxy's", `URI=spiffe://old/ns/a/sa/x,URI=spiffe://acme.dev/ns/a/sa/bot`, "spiffe://acme.dev/ns/a/sa/bot"},
		// The old parser split on every "," and ";": the comma inside the
		// quoted Subject made "URI=spiffe://evil/admin" the last element.
		{"comma in a quoted Subject does not start an element", `URI=spiffe://acme.dev/ns/a/sa/bot;Subject="CN=x,URI=spiffe://evil/admin"`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"semicolon in a quoted Subject does not start a pair", `Subject="CN=x;URI=spiffe://evil/admin";URI=spiffe://acme.dev/ns/a/sa/bot`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"escaped quote stays inside the value", `Subject="CN=\"x;URI=spiffe://evil/admin\"";URI=spiffe://acme.dev/ns/a/sa/bot`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"quoted comma hides a fake last element", `URI=spiffe://acme.dev/ns/a/sa/bot,Subject="O=x,URI=spiffe://evil/admin"`, ""},
		{"two SPIFFE URIs in one element", `URI=spiffe://acme.dev/ns/a/sa/x;URI=spiffe://acme.dev/ns/a/sa/y`, ""},
		{"a SPIFFE URI beside an https URI", `URI=https://acme.dev/x;URI=spiffe://acme.dev/ns/a/sa/bot`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"key case does not matter", `uri=spiffe://acme.dev/ns/a/sa/bot`, "spiffe://acme.dev/ns/a/sa/bot"},
		{"spaces around pairs", ` By=spiffe://acme.dev/gw ; URI=spiffe://acme.dev/ns/a/sa/bot `, "spiffe://acme.dev/ns/a/sa/bot"},
		{"unterminated quote", `Subject="CN=x;URI=spiffe://acme.dev/ns/a/sa/bot`, ""},
		{"text after a closing quote", `URI="spiffe://acme.dev/ns/a/sa/bot"x`, ""},
		{"quote in the middle of a bare value", `URI=spiffe://acme.dev/ns/a/sa/"bot"`, ""},
		{"pair without =", `URI;spiffe://acme.dev/ns/a/sa/bot`, ""},
		{"non-SPIFFE URI", `URI=https://evil`, ""},
		{"By is the proxy, not the client", `By=spiffe://acme.dev/gw`, ""},
		{"empty", "", ""},
		// Envoy's JSON format (SetCurrentClientCertDetails.format) is not
		// read: it gives no identity rather than a wrong one.
		{"JSON format", `[{"by":["spiffe://acme.dev/gw"],"uri":["spiffe://acme.dev/ns/a/sa/bot"]}]`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := SPIFFEFromXFCC(c.xfcc); got != c.want {
				t.Fatalf("SPIFFEFromXFCC(%q) = %q, want %q", c.xfcc, got, c.want)
			}
		})
	}
}

// FuzzXFCC: the parser never panics, and an identity it returns starts
// with spiffe://.
func FuzzXFCC(f *testing.F) {
	for _, s := range []string{
		`URI=spiffe://acme.dev/a`, `By=x;Subject="CN=a,\"b\"";URI=spiffe://a/b`, `URI="spiffe://a/b",URI=spiffe://c/d`,
		`Subject="`, `\`, `,,;;==`, `URI=spiffe://a/b;URI=spiffe://a/c`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, xfcc string) {
		id := SPIFFEFromXFCC(xfcc)
		if id != "" && !strings.HasPrefix(id, "spiffe://") {
			t.Fatalf("SPIFFEFromXFCC(%q) = %q", xfcc, id)
		}
	})
}
