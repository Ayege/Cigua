package catalog

import (
	_ "embed"
	"fmt"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

//go:embed views.yaml
var viewsYAML []byte

// Views returns the shipped saved views (catalog/views.yaml).
func Views() []domain.View {
	v, err := ParseViews(viewsYAML)
	if err != nil {
		panic(err)
	}
	return v
}

// ParseViews parses a views file (also used for user views in a ConfigMap).
func ParseViews(b []byte) ([]domain.View, error) {
	var f struct {
		Views []struct {
			Name        string   `json:"name"`
			Collection  string   `json:"collection"`
			Query       string   `json:"query"`
			Columns     []string `json:"columns"`
			Description string   `json:"description"`
		} `json:"views"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("views: %w", err)
	}
	seen := map[string]bool{}
	out := make([]domain.View, 0, len(f.Views))
	for _, v := range f.Views {
		if v.Name == "" || seen[v.Name] {
			return nil, fmt.Errorf("views: missing or duplicate name %q", v.Name)
		}
		if v.Collection != "findings" && v.Collection != "decisions" {
			return nil, fmt.Errorf("views: %s: collection must be findings or decisions", v.Name)
		}
		seen[v.Name] = true
		out = append(out, domain.View{Name: v.Name, Collection: v.Collection, Query: v.Query, Columns: v.Columns, Description: v.Description})
	}
	return out, nil
}

// View returns one shipped view by name.
func View(name string) (domain.View, bool) {
	for _, v := range Views() {
		if v.Name == name {
			return v, true
		}
	}
	return domain.View{}, false
}
