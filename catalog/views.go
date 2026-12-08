package catalog

import (
	_ "embed"
	"fmt"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/app"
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

// CheckView reports whether v's query parses against its collection's field
// registry and every column is a registry field.
func CheckView(v domain.View, cat *domain.Catalog) error {
	var err error
	var has func(string) bool
	if v.Collection == "findings" {
		ff := app.FindingFields(cat)
		_, err = ff.Parse(v.Query, time.Now())
		has = func(n string) bool { _, ok := ff.Lookup(n); return ok }
	} else {
		df := app.DecisionFields()
		_, err = df.Parse(v.Query, time.Now())
		has = func(n string) bool { _, ok := df.Lookup(n); return ok }
	}
	if err != nil {
		return fmt.Errorf("view %s: %w", v.Name, err)
	}
	for _, c := range v.Columns {
		if !has(c) {
			return fmt.Errorf("view %s: unknown column %q (cigua %s --fields lists them)", v.Name, c, v.Collection)
		}
	}
	return nil
}

// MergeViews returns the shipped views followed by the user views in b (a
// views file in the catalog/views.yaml format). A user view may not reuse a
// shipped name: a shipped view means the same query on every surface, in
// alert rules and in `cigua findings --view`. Every user view must parse
// and name real columns (CheckView).
func MergeViews(b []byte, cat *domain.Catalog) ([]domain.View, error) {
	shipped := Views()
	user, err := ParseViews(b)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, v := range shipped {
		names[v.Name] = true
	}
	for _, v := range user {
		if names[v.Name] {
			return nil, fmt.Errorf("views: %q is a shipped view (catalog/views.yaml); give the user view another name", v.Name)
		}
		if err := CheckView(v, cat); err != nil {
			return nil, fmt.Errorf("views: %w", err)
		}
	}
	return append(shipped, user...), nil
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
