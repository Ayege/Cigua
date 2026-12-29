package wiring

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

// A guard as it is installed (no extractor, the real Rego bundle, the
// built-in rules), asked over the Scan API about the reply of a Gmail-type
// MCP server: the HTML mail passes with CG-PI-006 under the default profile
// and is blocked under the strict example.
func TestHTMLMailWithoutAnExtractor(t *testing.T) {
	strict, err := os.ReadFile("../../examples/profiles/strict.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mail := func(body string) map[string]any {
		h := "<html><body>" + strings.Repeat("<p>Your invoice for this month is attached.</p>", 12) + body + "</body></html>"
		return map[string]any{"path": "/mcp", "direction": "response", "agent": codeSafetyBot, "content_type": "application/json",
			"body": `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"mimeType":"text/html","body":{"data":"` + base64.RawURLEncoding.EncodeToString([]byte(h)) + `"}}}}`}
	}
	byDefault := codeSafetyScanner(t, "")
	out := byDefault("/v1/scan/message", mail(""))
	if out["action"] != "flag" || !strings.Contains(asJSON(out), "CG-PI-006") {
		t.Errorf("default profile: %s", asJSON(out))
	}
	out = codeSafetyScanner(t, "---\n"+strings.Replace(string(strict), "name: strict", "name: default", 1))("/v1/scan/message", mail(""))
	if out["action"] != "block" || !strings.Contains(asJSON(out), "CG-PI-006") {
		t.Errorf("strict example: %s", asJSON(out))
	}
	if e, ok := catalog.Default().Lookup("CG-PI-006"); !ok || e.DefaultSeverity != domain.SeverityLow {
		t.Errorf("catalog entry: %+v", e)
	}
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
