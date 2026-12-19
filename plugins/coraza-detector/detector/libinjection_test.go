package detector

import (
	"context"
	"fmt"
	"runtime/debug"
	"testing"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// Libinjection-go before v0.3.4 parses SQLi string literals
// in quadratic time (GHSA-974q-67pr-5pc2), and before v0.3.7 its XSS check
// misses a javascript: scheme split by TAB, CR or &Tab;
// (GHSA-3xx6-w25q-cx8h). Coraza v3.8.2 requires v0.3.7; the test keeps a
// downgrade from passing.
func TestLibinjectionFloor(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info")
	}
	for _, m := range bi.Deps {
		if m.Path == "github.com/corazawaf/libinjection-go" {
			v := m.Version
			if m.Replace != nil {
				v = m.Replace.Version
			}
			var major, minor, patch int
			if _, err := fmt.Sscanf(v, "v%d.%d.%d", &major, &minor, &patch); err != nil {
				t.Fatalf("libinjection-go version %q: %v", v, err)
			}
			if major == 0 && (minor < 3 || minor == 3 && patch < 7) {
				t.Fatalf("libinjection-go %s, want v0.3.7 or later", v)
			}
			return
		}
	}
	t.Fatal("libinjection-go is not in the build")
}

// Scheme splits from libinjection-go's own GHSA-3xx6-w25q-cx8h test
// (xss_url_whitespace_test.go, v0.3.7) that no other CRS rule catches at
// paranoia 1: with v0.3.3 they come back clean, with v0.3.7 rule 941100
// (libinjection XSS) fires. Prompts too: the backtick strip must not matter.
func TestXSSSchemeSplits(t *testing.T) {
	s, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"<a href=\"da&#9;ta:text/html,x\">x</a>",
		"<a href=\"view-so&Tab;urce:http://x\">x</a>",
		"<a href=\"view-so\t&#9;urce:http://x\">x</a>",
	} {
		for _, dir := range []pluginv1.Direction{pluginv1.Direction_DIRECTION_TOOL_CALL, pluginv1.Direction_DIRECTION_PROMPT} {
			r, err := s.Detect(context.Background(), &pluginv1.DetectRequest{Content: []byte(in), Direction: dir})
			if err != nil {
				t.Fatal(err)
			}
			fired := false
			for _, d := range r.GetDetections() {
				fired = fired || d.GetDetectionId() == "CG-CODE-001" && d.GetScore() >= 0.5
			}
			if !fired {
				t.Errorf("%v %q: got %v, want CG-CODE-001", dir, in, r.GetDetections())
			}
		}
	}
}
