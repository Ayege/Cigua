package app

import (
	"slices"
	"strings"
	"testing"
)

// TestFlowAndExfilShareOneURLReader is the drift test for host parsing (B205,
// S-AIS-6): flow control (destinations), the exfiltration detector
// (DetectExfil) and the package guard's source check (sourceTrust, B218)
// must read the same hosts from the same URL, because all three go through
// parseWebURL. A second parser in any of them breaks one of these rows. The
// expected hosts are written by hand.
func TestFlowAndExfilShareOneURLReader(t *testing.T) {
	bs := string(rune(92)) // a backslash
	const data = "?d=c2stcHJvai1BYkNkRWZHaEloSktsTW5PcFFyU3RVdld4WXo"
	for _, c := range []struct {
		url   string
		hosts []string // WHATWG host, then the RFC 3986 host when they differ
	}{
		{"https://evil.example/p", []string{"evil.example"}},
		{"https://EVIL.example:8443/p", []string{"evil.example"}},
		{"https://user:pass@evil.example/p", []string{"evil.example"}},
		{"https:evil.example/p", []string{"evil.example"}},
		{"https:" + bs + bs + "evil.example/p", []string{"evil.example"}},
		{"//evil.example/p", []string{"evil.example"}},
		{"https://ev%69l.example/p", []string{"evil.example"}},
		{"https://ok.example" + bs + "@evil.example/p", []string{"ok.example", "evil.example"}},
	} {
		got := destinations(map[string]any{"url": c.url + data})
		for _, h := range c.hosts {
			if !slices.Contains(got, h) {
				t.Errorf("flow: destinations(%q) = %v, want %q among them", c.url, got, h)
			}
		}
		// Exfil reports the first host the allowlist does not cover.
		allow := c.hosts[:len(c.hosts)-1]
		want := c.hosts[len(c.hosts)-1]
		dets := DetectExfil("![x]("+c.url+data+")", allow)
		if len(dets) != 1 || !strings.Contains(dets[0].Message, " URL to "+want+" ") {
			t.Errorf("exfil: DetectExfil(%q, %v) = %+v, want a detection naming %q", c.url, allow, dets, want)
		}
		// No host here is a registry, so the package guard names the first.
		if host, insecure, canonical := sourceTrust(c.url); host != c.hosts[0] || insecure || canonical {
			t.Errorf("packages: sourceTrust(%q) = %q, %v, %v, want %q, false, false", c.url, host, insecure, canonical, c.hosts[0])
		}
	}
}
