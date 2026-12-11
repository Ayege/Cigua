package registries

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

var _ ports.InventorySource = (*HFProvenance)(nil)

// hfProvInfo is a model-info reply with the provenance fields, shaped after
// GET /api/models/{id}/revision/{rev} as huggingface_hub's ModelInfo reads
// it (hf_api.py: author, gated is false, "auto" or "manual", lastModified).
func hfProvInfo(author, gated, lastModified string, siblings ...string) string {
	return fmt.Sprintf(`{"_id":"x","id":"acme/model","author":%q,"gated":%s,"lastModified":%q,"private":false,"disabled":false,"sha":%q,"siblings":[%s]}`,
		author, gated, lastModified, hfCommit, strings.Join(siblings, ","))
}

func TestHFProvenance(t *testing.T) {
	weights := hfLFS("pytorch_model.bin", "W", sha("W"))
	for _, c := range []struct {
		name    string
		info    string
		ref     string
		trusted []string
		want    map[string]string
	}{
		{
			name: "ungated pickle from an unknown author",
			info: hfProvInfo("someone", "false", "2026-11-02T10:00:00.000Z", weights, hfPlain("config.json", "{}"), hfPlain("README.md", "hi")),
			ref:  "hf://acme/model",
			want: map[string]string{"author": "someone", "author_trusted": "false", "gated": "false",
				"last_modified": "2026-11-02T10:00:00Z", "pickle_files": "1"},
		},
		{
			name:    "gated safetensors from a trusted author, matched without case",
			info:    hfProvInfo("acme", `"manual"`, "2026-12-01T00:00:00Z", hfLFS("model.safetensors", "W", sha("W"))),
			ref:     "hf://acme/model",
			trusted: []string{"other", "ACME"},
			want: map[string]string{"author": "acme", "author_trusted": "true", "gated": "manual",
				"last_modified": "2026-12-01T00:00:00Z", "pickle_files": "0"},
		},
		{
			// An odd reply is recorded as unknown, which the posture rule reads
			// as not gated and not trusted: it never makes a model look safer.
			name:    "unreadable gating, author and date",
			info:    hfProvInfo("../acme", `true`, "yesterday", hfPlain("m.pkl", "x"), hfPlain("sub/w.pt", "x")),
			ref:     "hf://acme/model",
			trusted: []string{"../acme"},
			want:    map[string]string{"author_trusted": "false", "gated": "unknown", "pickle_files": "2"},
		},
		{
			name: "missing gating",
			info: `{"sha":"` + hfCommit + `","author":"acme","siblings":[]}`,
			ref:  "hf://acme/model",
			want: map[string]string{"author": "acme", "author_trusted": "false", "gated": "unknown", "pickle_files": "0"},
		},
		{
			name: "a path counts the files under it",
			info: hfProvInfo("acme", `"auto"`, "2026-12-01T00:00:00Z", weights, hfPlain("onnx/model.onnx", "x"), hfPlain("onnx/extra.pkl", "x")),
			ref:  "hf://acme/model@v1/onnx",
			want: map[string]string{"author": "acme", "author_trusted": "false", "gated": "auto",
				"last_modified": "2026-12-01T00:00:00Z", "pickle_files": "1"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			fake := &hfFake{info: c.info}
			srv := fake.server(t)
			p := &HFProvenance{HuggingFace: HuggingFace{Endpoint: srv.URL, Options: testOpts(t)}, Models: []string{c.ref}, TrustedAuthors: c.trusted}
			assets, err := p.Discover(context.Background())
			if err != nil || len(assets) != 1 {
				t.Fatalf("Discover = %v, %v", assets, err)
			}
			a := assets[0]
			ref, _ := ParseHFRef(c.ref)
			if a.Kind != domain.AssetModel || a.Name != "acme/model" || a.Location != ref.String() {
				t.Errorf("asset = %+v", a)
			}
			want := map[string]string{"hub": "huggingface", "revision": hfCommit, "signed": "false"}
			maps.Copy(want, c.want)
			if !maps.Equal(a.Properties, want) {
				t.Errorf("properties = %v\nwant         %v", a.Properties, want)
			}
		})
	}
}

// Discover lists every model it could read and names the ones it could not;
// it sends the token to the Hub and downloads no file.
func TestHFProvenanceDiscover(t *testing.T) {
	fake := &hfFake{info: hfProvInfo("acme", "false", "2026-12-01T00:00:00Z")}
	srv := fake.server(t)
	p := &HFProvenance{
		HuggingFace: HuggingFace{Endpoint: srv.URL, TokenEnv: "HF_TOKEN", Getenv: env("HF_TOKEN", secretToken), Options: testOpts(t)},
		Models:      []string{"hf://acme/model", "hf://acme/gone", "not-a-reference", "hf://acme/model@" + strings.Repeat("f", 40)},
	}
	assets, err := p.Discover(context.Background())
	if len(assets) != 1 || assets[0].Location != "hf://acme/model@main" {
		t.Errorf("assets = %+v", assets)
	}
	if err == nil {
		t.Fatal("no error for the models that could not be read")
	}
	for _, want := range []string{"acme/gone", "404", ErrBadReference.Error(), ErrDigestMismatch.Error()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
	assertNoSecret(t, err)
	for _, path := range fake.paths {
		if !strings.HasPrefix(path, "/api/models/") {
			t.Errorf("a file was requested: %s", path)
		}
	}
	for _, a := range fake.sawAuth {
		if a != bearer+secretToken {
			t.Errorf("Hub request without the token: %q", a)
		}
	}
}

func TestNewHFProvenanceUsesTheRegistryConfig(t *testing.T) {
	p := NewHFProvenance(Config{HFEndpoint: "https://hub.example", HFTokenEnv: "HF_TOKEN"}, []string{"hf://a/b"}, []string{"a"})
	if p.Endpoint != "https://hub.example" || p.TokenEnv != "HF_TOKEN" || p.Getenv == nil || p.Name() != "huggingface" {
		t.Errorf("HFProvenance = %+v", p)
	}
}
