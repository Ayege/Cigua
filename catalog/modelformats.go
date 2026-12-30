package catalog

import (
	_ "embed"
	"fmt"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

//go:embed model-formats.yaml
var modelFormatsYAML []byte

// ModelFormats returns the AI file formats a scan can report as not read
// (catalog/model-formats.yaml).
func ModelFormats() []domain.ModelFormat {
	fs, err := ParseModelFormats(modelFormatsYAML)
	if err != nil {
		panic(err) // embedded file; TestModelFormats guards it
	}
	return fs
}

// ParseModelFormats parses a model formats file.
func ParseModelFormats(b []byte) ([]domain.ModelFormat, error) {
	var f struct {
		Formats []struct {
			Name       string   `json:"name"`
			Extensions []string `json:"extensions"`
			Dirs       []string `json:"dirs"`
			Shared     bool     `json:"shared"`
		} `json:"formats"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("model formats: %w", err)
	}
	seen := map[string]string{}
	out := make([]domain.ModelFormat, 0, len(f.Formats))
	for _, x := range f.Formats {
		if x.Name == "" || len(x.Extensions)+len(x.Dirs) == 0 {
			return nil, fmt.Errorf("model formats: %q needs a name and an extension", x.Name)
		}
		// A name that two formats share would be listed under the first.
		for _, list := range []struct {
			kind string
			exts []string
		}{{"file", x.Extensions}, {"dir", x.Dirs}} {
			if len(list.exts) > 0 {
				if err := domain.ValidateClaims([]domain.ReadClaim{{Extensions: list.exts}}); err != nil {
					return nil, fmt.Errorf("model formats: %s: %w", x.Name, err)
				}
			}
			for _, e := range list.exts {
				if prev, dup := seen[list.kind+e]; dup {
					return nil, fmt.Errorf("model formats: %s %s is in %s and in %s", list.kind, e, prev, x.Name)
				}
				seen[list.kind+e] = x.Name
			}
		}
		out = append(out, domain.ModelFormat{Name: x.Name, Extensions: x.Extensions, Dirs: x.Dirs, Shared: x.Shared})
	}
	return out, nil
}
