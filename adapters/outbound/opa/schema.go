package opa

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/policies"
)

// InputSchemas are the rule inputs with a typed contract: the name of their
// schema (policies/schemas/<name>.json, schema.<name> in a METADATA
// annotation) and the Go type the use case builds. The committed schema is
// generated from the type (TestSchemasMatchTypes); the Rego bundle is
// type-checked against it at load.
var InputSchemas = map[string]reflect.Type{
	"runtime_input":      reflect.TypeFor[app.RuntimeInput](),
	"tool_call_input":    reflect.TypeFor[app.ToolCallInput](),
	"admission_input":    reflect.TypeFor[app.AdmissionInput](),
	"ci_gate_input":      reflect.TypeFor[app.CIGateInput](),
	"redteam_gate_input": reflect.TypeFor[app.RedTeamGateInput](),
	"bench_gate_input":   reflect.TypeFor[app.BenchGateInput](),
	"posture_input":      reflect.TypeFor[app.PostureInput](),
}

// GenerateSchema returns the JSON Schema of a Go type: structs are closed
// objects of their JSON fields (required unless omitempty), maps are
// objects, slices arrays.
func GenerateSchema(name string, t reflect.Type) map[string]any {
	s := schemaOf(t)
	s["$schema"] = "http://json-schema.org/draft-07/schema#"
	s["title"] = name
	s["description"] = fmt.Sprintf("Generated from %s by adapters/outbound/opa.GenerateSchema; do not edit.", t)
	return s
}

func schemaOf(t reflect.Type) map[string]any {
	switch t.Kind() {
	case reflect.Pointer:
		return schemaOf(t.Elem())
	case reflect.Struct:
		props := map[string]any{}
		required := []string{}
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			props[name] = schemaOf(f.Type)
			if !strings.Contains(opts, "omitempty") {
				required = append(required, name)
			}
		}
		sort.Strings(required)
		return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
	case reflect.Map:
		if t.Elem().Kind() == reflect.Interface {
			return map[string]any{"type": "object"}
		}
		return map[string]any{"type": "object", "additionalProperties": schemaOf(t.Elem())}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": schemaOf(t.Elem())}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	}
	return map[string]any{} // any value
}

// MarshalSchema is the committed form of a schema.
func MarshalSchema(s map[string]any) ([]byte, error) {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// loadSchemas reads policies/schemas into a schema set.
func loadSchemas() (*ast.SchemaSet, error) {
	ss := ast.NewSchemaSet()
	entries, err := fs.ReadDir(policies.Bundle, "schemas")
	if err != nil {
		return nil, fmt.Errorf("policy schemas: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := policies.Bundle.ReadFile(path.Join("schemas", e.Name()))
		if err != nil {
			return nil, err
		}
		var raw any
		if err := json.Unmarshal(b, &raw); err != nil {
			return nil, fmt.Errorf("policy schema %s: %w", e.Name(), err)
		}
		ss.Put(ast.MustParseRef("schema."+strings.TrimSuffix(e.Name(), ".json")), raw)
	}
	return ss, nil
}
