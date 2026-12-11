package cyclonedx

import (
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// B272: Parse reads what Render writes, the tools list in both of its
// forms, and refuses a document that is not CycloneDX.
func TestParse(t *testing.T) {
	b, err := Render([]domain.Asset{{ID: "model-1", Kind: domain.AssetModel, Name: "m", Location: "m.pkl", Digest: "sha256:ab",
		Source: "files", Properties: map[string]string{"signed": "unknown"}}}, "subject", "1.0.0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bom, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	c := bom.Components[0]
	if bom.SpecVersion != SpecVersion || bom.Metadata.Tools.Components[0].Name != "cigua" || c.Type != "machine-learning-model" ||
		c.Property("cigua:location") != "m.pkl" || c.Property("missing") != "" || c.Hashes[0].Content != "ab" || c.ModelCard == nil {
		t.Fatalf("%+v", bom)
	}
	legacy, err := Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"tools":[{"vendor":"Cisco","name":"cisco-aibom","version":"1.0"}]}}`))
	if err != nil || legacy.Metadata.Tools.Components[0].Name != "cisco-aibom" || legacy.Metadata.Tools.Components[0].Group != "Cisco" {
		t.Fatalf("legacy tools: %v %+v", err, legacy.Metadata.Tools)
	}
	for _, bad := range []string{`{"bomFormat":"SPDX","specVersion":"2.3"}`, `{"bomFormat":"CycloneDX"}`, `[1]`, `{`} {
		if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "not a CycloneDX") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
