package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// crdDir holds the CRDs controller-gen writes from api/ (make crds).
const crdDir = "deploy/helm/cigua/crds"

// schema is the part of an OpenAPI v3 schema the field reference shows.
type schema struct {
	Description          string             `json:"description"`
	Type                 string             `json:"type"`
	Format               string             `json:"format"`
	Properties           map[string]*schema `json:"properties"`
	Items                *schema            `json:"items"`
	AdditionalProperties *schema            `json:"additionalProperties"`
	Required             []string           `json:"required"`
	Enum                 []any              `json:"enum"`
	Default              any                `json:"default"`
	Pattern              string             `json:"pattern"`
	Minimum              *float64           `json:"minimum"`
	Maximum              *float64           `json:"maximum"`
	MinLength            *int64             `json:"minLength"`
	MaxLength            *int64             `json:"maxLength"`
	MinItems             *int64             `json:"minItems"`
	MaxItems             *int64             `json:"maxItems"`
	MaxProperties        *int64             `json:"maxProperties"`
	IntOrString          bool               `json:"x-kubernetes-int-or-string"`
	PreserveUnknown      bool               `json:"x-kubernetes-preserve-unknown-fields"`
	ListType             string             `json:"x-kubernetes-list-type"`
	Validations          []struct {
		Rule    string `json:"rule"`
		Message string `json:"message"`
	} `json:"x-kubernetes-validations"`
}

type crd struct {
	Spec struct {
		Group string `json:"group"`
		Names struct {
			Kind       string   `json:"kind"`
			Plural     string   `json:"plural"`
			ShortNames []string `json:"shortNames"`
		} `json:"names"`
		Scope    string `json:"scope"`
		Versions []struct {
			Name       string `json:"name"`
			Served     bool   `json:"served"`
			Storage    bool   `json:"storage"`
			Deprecated bool   `json:"deprecated"`
			Schema     struct {
				OpenAPIV3Schema *schema `json:"openAPIV3Schema"`
			} `json:"schema"`
		} `json:"versions"`
	} `json:"spec"`
}

func loadCRDs(root string) ([]crd, error) {
	paths, err := filepath.Glob(filepath.Join(root, crdDir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	var out []crd
	for _, p := range paths {
		raw, err := os.ReadFile(p) // #nosec G304 -- files of the repository
		if err != nil {
			return nil, err
		}
		var c crd
		if err := yaml.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no CRDs in %s", crdDir)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Spec.Names.Kind) < strings.ToLower(out[j].Spec.Names.Kind)
	})
	return out, nil
}

// typeName describes a schema's type in words: "[]string", "map[string]integer".
func typeName(s *schema) string {
	switch {
	case s.IntOrString:
		return "int or string"
	case s.Type == "array" && s.Items != nil:
		return "[]" + typeName(s.Items)
	case s.Type == "object" && s.AdditionalProperties != nil:
		return "map[string]" + typeName(s.AdditionalProperties)
	case s.Type == "" && s.PreserveUnknown:
		return "any"
	case s.Format != "":
		return s.Type + " (" + s.Format + ")"
	}
	return s.Type
}

func jsonText(v any) string {
	b, _ := json.Marshal(v) // values decoded from YAML always marshal
	return string(b)
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// constraints renders the validation of one field for its table cell.
func constraints(s *schema) string {
	var out []string
	if len(s.Enum) > 0 {
		vals := make([]string, len(s.Enum))
		for i, v := range s.Enum {
			vals[i] = code(jsonText(v))
		}
		out = append(out, "one of "+strings.Join(vals, ", "))
	}
	if s.Default != nil {
		out = append(out, "default "+code(jsonText(s.Default)))
	}
	bound := func(name string, v *int64) {
		if v != nil {
			out = append(out, fmt.Sprintf("%s %d", name, *v))
		}
	}
	if s.Minimum != nil {
		out = append(out, "minimum "+num(*s.Minimum))
	}
	if s.Maximum != nil {
		out = append(out, "maximum "+num(*s.Maximum))
	}
	bound("min length", s.MinLength)
	bound("max length", s.MaxLength)
	bound("min items", s.MinItems)
	bound("max items", s.MaxItems)
	bound("max properties", s.MaxProperties)
	if s.ListType == "set" {
		out = append(out, "unique items")
	}
	if s.Pattern != "" {
		out = append(out, "pattern "+code(s.Pattern))
	}
	for _, v := range s.Validations {
		out = append(out, "rule "+code(v.Rule)+": "+cell(v.Message))
	}
	return strings.Join(out, "; ")
}

// fieldRow is the table row of one field.
func fieldRow(path string, s *schema, required bool) []string {
	req := ""
	if required {
		req = "yes"
	}
	return []string{code(path), code(typeName(s)), req, cell(s.Description), constraints(s)}
}

// fields walks s depth first and adds one row per field, in name order.
// An array's item fields follow it as path[].field; a map's values as
// path.<key>.field.
func fields(path string, s *schema, rows *[][]string) {
	names := make([]string, 0, len(s.Properties))
	for n := range s.Properties {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		*rows = append(*rows, fieldRow(path+"."+n, s.Properties[n], slices.Contains(s.Required, n)))
		fields(path+"."+n, s.Properties[n], rows)
	}
	switch {
	case s.Items != nil:
		fields(path+"[]", s.Items, rows)
	case s.AdditionalProperties != nil:
		fields(path+".<key>", s.AdditionalProperties, rows)
	}
}

func crdPage(root string) ([]byte, error) {
	crds, err := loadCRDs(root)
	if err != nil {
		return nil, err
	}
	b := page("Custom resources", "the CRDs in "+link(crdDir)+" (written by `make crds` from "+link("api/")+")",
		"Every field of every Cigua custom resource, with its type and the validation the API server "+
			"enforces. Each kind shows the version it is stored in; the other versions it serves have "+
			"the same schema ([compatibility](../compatibility.md)).")
	rows := make([][]string, 0, len(crds))
	for _, c := range crds {
		n := c.Spec.Names
		rows = append(rows, []string{fmt.Sprintf("[%s](#%s)", n.Kind, strings.ToLower(n.Kind)), code(n.Plural),
			code(strings.Join(n.ShortNames, ", ")), c.Spec.Scope})
	}
	table(b, []string{"Kind", "Plural", "Short names", "Scope"}, rows)
	for _, c := range crds {
		fmt.Fprintf(b, "\n## %s\n\n", c.Spec.Names.Kind)
		var stored *schema
		var versions []string
		for _, v := range c.Spec.Versions {
			if !v.Served {
				continue
			}
			label := code(c.Spec.Group + "/" + v.Name)
			switch {
			case v.Storage:
				label += " (stored)"
				stored = v.Schema.OpenAPIV3Schema
			case v.Deprecated:
				label += " (deprecated)"
			}
			versions = append(versions, label)
		}
		if stored == nil {
			return nil, fmt.Errorf("%s: no served storage version", c.Spec.Names.Kind)
		}
		fmt.Fprintf(b, "%s\n\nVersions: %s.\n\n", cell(stored.Description), strings.Join(versions, ", "))
		var fieldRows [][]string
		for _, top := range []string{"spec", "status"} {
			if s := stored.Properties[top]; s != nil {
				fieldRows = append(fieldRows, fieldRow(top, s, slices.Contains(stored.Required, top)))
				fields(top, s, &fieldRows)
			}
		}
		table(b, []string{"Field", "Type", "Required", "Description", "Validation"}, fieldRows)
	}
	return []byte(b.String()), nil
}
