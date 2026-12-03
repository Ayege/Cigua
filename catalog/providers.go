package catalog

import (
	_ "embed"
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

//go:embed providers.yaml
var providersYAML []byte

// Provider is one LLM provider in catalog/providers.yaml (ADR-0037).
type Provider struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Format  string   `json:"format"`
	Paths   []string `json:"paths"`
	Auth    string   `json:"auth"`
	Redteam string   `json:"redteam,omitempty"`
	BaseURL string   `json:"baseURL,omitempty"`
}

var (
	providerAuth    = map[string]bool{"bearer": true, "x-api-key": true, "api-key": true, "x-goog-api-key": true, "sigv4": true, "none": true}
	providerRedteam = map[string]bool{"": true, "openai": true, "responses": true, "anthropic": true, "azure": true, "bedrock": true, "gemini": true, "cohere": true}
	// ProviderFormats are the guard wire formats a provider may name.
	ProviderFormats = map[string]bool{"openai.chat": true, "openresponses": true, "anthropic.messages": true,
		"bedrock.converse": true, "bedrock.invoke": true, "gemini": true, "cohere": true, "embeddings": true, "json": true}
)

// Providers returns the provider catalog (catalog/providers.yaml).
func Providers() []Provider {
	p, err := ParseProviders(providersYAML)
	if err != nil {
		panic(err)
	}
	return p
}

// ParseProviders parses and validates a providers file.
func ParseProviders(b []byte) ([]Provider, error) {
	var f struct {
		Providers []Provider `json:"providers"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("providers: %w", err)
	}
	seen := map[string]bool{}
	for _, p := range f.Providers {
		switch {
		case p.ID == "" || p.Name == "":
			return nil, fmt.Errorf("providers: id and name are required")
		case seen[p.ID]:
			return nil, fmt.Errorf("providers: duplicate id %q", p.ID)
		case !ProviderFormats[p.Format]:
			return nil, fmt.Errorf("providers: %s: unknown format %q", p.ID, p.Format)
		case !providerAuth[p.Auth]:
			return nil, fmt.Errorf("providers: %s: unknown auth %q", p.ID, p.Auth)
		case !providerRedteam[p.Redteam]:
			return nil, fmt.Errorf("providers: %s: unknown redteam api %q", p.ID, p.Redteam)
		}
		for _, pat := range p.Paths {
			if pat != strings.ToLower(pat) || !strings.HasPrefix(pat, "*") {
				return nil, fmt.Errorf("providers: %s: path pattern %q must be lower case and start with *", p.ID, pat)
			}
		}
		seen[p.ID] = true
	}
	return f.Providers, nil
}

// MatchPath reports whether a lower-cased path matches pattern, where *
// matches any run of characters (including /).
func MatchPath(pattern, path string) bool {
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(path, parts[0]) {
		return false
	}
	path = path[len(parts[0]):]
	last := len(parts) - 1
	for i := 1; i < last; i++ {
		j := strings.Index(path, parts[i])
		if j < 0 {
			return false
		}
		path = path[j+len(parts[i]):]
	}
	if last == 0 {
		return path == ""
	}
	return strings.HasSuffix(path, parts[last])
}
