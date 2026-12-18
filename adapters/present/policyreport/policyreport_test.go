package policyreport

import (
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// B617: a PolicyReport result says who found it: "cigua" for Cigua's own
// findings, the finding's import source for another tool's, so a Kyverno
// dashboard or a rule on source "cigua" does not take an imported finding for
// Cigua's. A source that only looks like an import is not one.
func TestRenderSource(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"own finding":                 {"inventory", "cigua"},
		"no source":                   {"", "cigua"},
		"imported kubescape":          {"import/kubescape", "import/kubescape"},
		"imported SARIF tool":         {"import/sarif/Bandit", "import/sarif/Bandit"},
		"a prefix that is not one":    {"imported/x", "cigua"},
		"upper case is not an import": {"IMPORT/kubescape", "cigua"},
	} {
		t.Run(name, func(t *testing.T) {
			f := domain.Finding{DetectionID: "CG-EXT-002", Source: tc.in, Severity: domain.SeverityHigh}
			out := Render([]domain.Finding{f}, time.Unix(0, 0))
			rs := out[0]["results"].([]any)
			if got := rs[0].(map[string]any)["source"]; got != tc.want {
				t.Errorf("source %q, want %q", got, tc.want)
			}
		})
	}
}
