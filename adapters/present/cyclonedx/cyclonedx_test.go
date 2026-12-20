package cyclonedx

import (
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Parse reads what Render writes, the tools list in both of its
// forms, and refuses a document that is not CycloneDX.
func TestParse(t *testing.T) {
	b, err := Render([]domain.Asset{{ID: "model-1", Kind: domain.AssetModel, Name: "m", Location: "m.pkl", Digest: "sha256:ab",
		Source: "files", Properties: map[string]string{"signed": "unknown"}}}, "", "subject", "1.0.0", time.Now())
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

// A BOM of a discovery that left files unread says so in the two places a
// reader looks: the standard composition on its subject, and a property that
// names the files. Without unread files it makes no statement.
func TestRenderTypesANamedModelAsAModel(t *testing.T) {
	for named, want := range map[string]string{"true": TypeModel, "": TypeApplication} {
		b, err := Render([]domain.Asset{{ID: "e", Kind: domain.AssetEndpoint, Name: "gpt-4o", Properties: map[string]string{PropNamedModel: named}}}, "", "app", "1.0.0", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if bom, err := Parse(b); err != nil || len(bom.Components) != 1 || bom.Components[0].Type != want {
			t.Errorf("named_model %q: %v\n%s", named, err, b)
		}
	}
}

func TestRenderSaysWhatWasNotRead(t *testing.T) {
	for _, notRead := range []string{"", "source code files (2)"} {
		b, err := Render(nil, notRead, "app", "1.0.0", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		bom, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if notRead == "" {
			if bom.Compositions != nil || bom.Metadata.Properties != nil {
				t.Errorf("a statement about completeness with nothing unread:\n%s", b)
			}
			continue
		}
		if len(bom.Compositions) != 1 || bom.Compositions[0].Aggregate != "unknown" ||
			len(bom.Compositions[0].Assemblies) != 1 || bom.Compositions[0].Assemblies[0] != bom.Metadata.Component.BOMRef {
			t.Errorf("compositions %+v, want the subject's completeness unknown", bom.Compositions)
		}
		if p := bom.Metadata.Properties; len(p) != 1 || p[0].Name != PropNotRead || p[0].Value != notRead {
			t.Errorf("metadata properties %+v", p)
		}
	}
}
