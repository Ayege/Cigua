package main

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// The model the emitters write from. It holds the subset of OpenAPI that
// api/openapi.yaml uses; anything else is an error, never a silent skip.

// Kinds of a Type.
const (
	kString  = "string"
	kInteger = "integer"
	kNumber  = "number"
	kBoolean = "boolean"
	kTime    = "time" // string, format date-time
	kArray   = "array"
	kMap     = "map" // object with additionalProperties
	kRef     = "ref"
	kAny     = "any"
)

// Type is the type of a property, parameter or array element.
type Type struct {
	Kind     string
	Ref      string   // kRef: the schema name
	Elem     *Type    // kArray, kMap
	Enum     []string // kString with inline values
	Nullable bool
}

// Kinds of a named Schema.
const (
	sEnum   = "enum"
	sObject = "object"
	sMap    = "map"
)

// Schema is one entry of components.schemas.
type Schema struct {
	Name, Doc string
	Kind      string
	Enum      []string
	Props     []Prop // required first, in the order of `required`; then by name
	Elem      *Type  // sMap
	// Verdict marks a security decision (x-cigua-verdict): clients refuse a
	// reply whose required enum properties are not known values, and build
	// the fail-open reply from it.
	Verdict bool
}

// Prop is a property of an object schema.
type Prop struct {
	Name, Doc string
	Type      Type
	Required  bool
}

// Param is a path or query parameter.
type Param struct {
	Name, Doc string
	Type      Type
	Required  bool
}

// Op is one operation.
type Op struct {
	ID, Method, Path, Doc string
	PathParams, Query     []Param
	Body                  string // request schema name; "" for none
	BodyRequired          bool
	Reply                 string // reply schema name; "" for a raw (non-JSON) reply
	Verdict               bool
}

// Spec is the parsed description.
type Spec struct {
	Schemas        []Schema // by name
	Ops            []Op     // by path, then method
	ApproverHeader string
	byName         map[string]*Schema
}

func (s *Spec) schema(name string) *Schema { return s.byName[name] }

type obj = map[string]any

func child(o obj, key string) obj {
	c, _ := o[key].(obj)
	return c
}

func text(o obj, key string) string {
	s, _ := o[key].(string)
	return strings.Join(strings.Fields(s), " ")
}

func stringsOf(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

func keys(o obj) []string {
	out := make([]string, 0, len(o))
	for k := range o {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// reserved are the schema names that would collide in a generated client.
var reserved = map[string]bool{"Record": true, "Client": true, "CiguaClient": true, "Transport": true, "Call": true,
	"ClientOptions": true, "Option": true, "Any": true, "Literal": true, "TypedDict": true, "Promise": true,
	"UnavailableError": true, "RefusedError": true}

var schemaName = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)

const refPrefix = "#/components/schemas/"

type parser struct {
	doc     obj
	schemas obj
}

func parse(raw []byte) (*Spec, error) {
	var doc obj
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	p := &parser{doc: doc, schemas: child(child(doc, "components"), "schemas")}
	spec := &Spec{byName: map[string]*Schema{}}
	for _, name := range keys(p.schemas) {
		if reserved[name] || !schemaName.MatchString(name) {
			return nil, fmt.Errorf("schema %s: the name is taken by a client or a language, or is not an UpperCamel identifier", name)
		}
		s, err := p.schema(name)
		if err != nil {
			return nil, fmt.Errorf("schema %s: %w", name, err)
		}
		spec.Schemas = append(spec.Schemas, s)
	}
	for i := range spec.Schemas {
		spec.byName[spec.Schemas[i].Name] = &spec.Schemas[i]
	}
	for _, s := range spec.Schemas {
		if s.Verdict {
			if err := checkVerdict(spec, s); err != nil {
				return nil, fmt.Errorf("schema %s: %w", s.Name, err)
			}
		}
	}
	paths := child(doc, "paths")
	ids := map[string]bool{}
	for _, path := range keys(paths) {
		for _, method := range []string{"get", "post", "put", "patch", "delete"} {
			o := child(child(paths, path), method)
			if o == nil {
				continue
			}
			op, err := p.op(spec, path, method, o)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", strings.ToUpper(method), path, err)
			}
			if ids[op.ID] {
				return nil, fmt.Errorf("operationId %q is used twice", op.ID)
			}
			ids[op.ID] = true
			spec.Ops = append(spec.Ops, op)
		}
	}
	var headers []string
	schemes := child(child(doc, "components"), "securitySchemes")
	for _, name := range keys(schemes) {
		if s := child(schemes, name); s["type"] == "apiKey" && s["in"] == "header" {
			headers = append(headers, text(s, "name"))
		}
	}
	if len(headers) != 1 {
		return nil, fmt.Errorf("want one apiKey header scheme (the approver name), got %v", headers)
	}
	spec.ApproverHeader = headers[0]
	return spec, nil
}

// checkVerdict makes sure the fail-open reply {action: allow, reasons: [..]}
// can be built from the schema.
func checkVerdict(spec *Spec, s Schema) error {
	var action, reasons bool
	for _, p := range s.Props {
		switch p.Name {
		case "action":
			e := spec.schema(p.Type.Ref)
			action = p.Required && e != nil && e.Kind == sEnum && contains(e.Enum, "allow")
		case "reasons":
			reasons = p.Type.Kind == kArray && p.Type.Elem.Kind == kString
		}
	}
	if !action || !reasons {
		return fmt.Errorf("x-cigua-verdict needs a required `action` (an enum with allow) and `reasons` (strings)")
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (p *parser) schema(name string) (Schema, error) {
	o := child(p.schemas, name)
	s := Schema{Name: name, Doc: text(o, "description")}
	s.Verdict, _ = o["x-cigua-verdict"].(bool)
	switch o["type"] {
	case "string":
		s.Kind, s.Enum = sEnum, stringsOf(o["enum"])
		if len(s.Enum) == 0 {
			return s, fmt.Errorf("a named string schema must be an enum")
		}
	case "object":
		props := child(o, "properties")
		if props == nil {
			s.Kind = sMap
			t, err := p.typ(obj{"type": "object", "additionalProperties": o["additionalProperties"]})
			if err != nil {
				return s, err
			}
			s.Elem = t.Elem
			return s, nil
		}
		s.Kind = sObject
		required := stringsOf(o["required"])
		for _, r := range required {
			if props[r] == nil {
				return s, fmt.Errorf("required property %q is not defined", r)
			}
		}
		for _, n := range append(required, keys(props)...) {
			req := contains(required, n)
			if len(s.Props) >= len(required) && req {
				continue // already added from `required`
			}
			t, err := p.typ(child(props, n))
			if err != nil {
				return s, fmt.Errorf("property %s: %w", n, err)
			}
			s.Props = append(s.Props, Prop{Name: n, Doc: text(child(props, n), "description"), Type: t, Required: req})
		}
	default:
		return s, fmt.Errorf("unsupported type %v (want an object or a string enum)", o["type"])
	}
	return s, nil
}

func (p *parser) typ(o obj) (Type, error) {
	if ref, ok := o["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, refPrefix)
		if name == ref || p.schemas[name] == nil {
			return Type{}, fmt.Errorf("unknown $ref %q", ref)
		}
		return Type{Kind: kRef, Ref: name}, nil
	}
	var t Type
	kind, _ := o["type"].(string)
	if list, ok := o["type"].([]any); ok {
		for _, x := range stringsOf(list) {
			if x == "null" {
				t.Nullable = true
			} else {
				kind = x
			}
		}
	}
	switch kind {
	case "":
		t.Kind = kAny
	case "string":
		t.Kind, t.Enum = kString, stringsOf(o["enum"])
		if o["format"] == "date-time" {
			t.Kind = kTime
		}
	case "integer", "number", "boolean":
		t.Kind = kind
	case "array":
		elem, err := p.typ(child(o, "items"))
		if err != nil {
			return t, err
		}
		t.Kind, t.Elem = kArray, &elem
	case "object":
		if o["properties"] != nil {
			return t, fmt.Errorf("an inline object with properties: name it in components.schemas")
		}
		elem := Type{Kind: kAny}
		if ap, ok := o["additionalProperties"].(obj); ok {
			var err error
			if elem, err = p.typ(ap); err != nil {
				return t, err
			}
		}
		t.Kind, t.Elem = kMap, &elem
	default:
		return t, fmt.Errorf("unsupported type %q", kind)
	}
	return t, nil
}

var pathParam = regexp.MustCompile(`\{([^}]+)\}`)

func (p *parser) op(spec *Spec, path, method string, o obj) (Op, error) {
	op := Op{ID: text(o, "operationId"), Method: strings.ToUpper(method), Path: path, Doc: text(o, "summary")}
	if op.ID == "" {
		return op, fmt.Errorf("no operationId")
	}
	params := map[string]Param{}
	list, _ := o["parameters"].([]any)
	for _, raw := range list {
		po, _ := raw.(obj)
		if ref, ok := po["$ref"].(string); ok {
			po = child(child(child(p.doc, "components"), "parameters"), strings.TrimPrefix(ref, "#/components/parameters/"))
			if po == nil {
				return op, fmt.Errorf("unknown parameter $ref %q", ref)
			}
		}
		t, err := p.typ(child(po, "schema"))
		if err != nil {
			return op, fmt.Errorf("parameter %v: %w", po["name"], err)
		}
		if t.Kind == kRef && spec.schema(t.Ref).Kind != sEnum || t.Kind == kArray || t.Kind == kMap || t.Kind == kAny {
			return op, fmt.Errorf("parameter %v: only strings, enums, integers and booleans are supported", po["name"])
		}
		prm := Param{Name: text(po, "name"), Doc: text(po, "description"), Type: t}
		prm.Required, _ = po["required"].(bool)
		switch po["in"] {
		case "path":
			params[prm.Name] = prm
		case "query":
			op.Query = append(op.Query, prm)
		default:
			return op, fmt.Errorf("parameter %s: in %v is not supported", prm.Name, po["in"])
		}
	}
	for _, m := range pathParam.FindAllStringSubmatch(path, -1) {
		prm, ok := params[m[1]]
		if !ok {
			return op, fmt.Errorf("path parameter %s is not declared", m[1])
		}
		op.PathParams = append(op.PathParams, prm)
	}
	if len(op.PathParams) != len(params) {
		return op, fmt.Errorf("a declared path parameter is not in the path")
	}
	if rb := child(o, "requestBody"); rb != nil {
		t, err := p.typ(child(child(child(rb, "content"), "application/json"), "schema"))
		if err != nil || t.Kind != kRef || spec.schema(t.Ref).Kind != sObject {
			return op, fmt.Errorf("the request body must be application/json with a $ref to an object schema")
		}
		op.Body = t.Ref
		op.BodyRequired, _ = rb["required"].(bool)
	}
	var ok []string
	responses := child(o, "responses")
	for _, code := range keys(responses) {
		n, err := strconv.Atoi(code)
		if err != nil || http.StatusText(n) == "" {
			return op, fmt.Errorf("response %q is not an HTTP status", code)
		}
		if n >= 200 && n < 300 {
			ok = append(ok, code)
		}
	}
	if len(ok) != 1 {
		return op, fmt.Errorf("want exactly one 2xx response, got %v", ok)
	}
	content := child(child(responses, ok[0]), "content")
	if js := child(content, "application/json"); js != nil && len(content) == 1 {
		t, err := p.typ(child(js, "schema"))
		if err != nil || t.Kind != kRef || spec.schema(t.Ref).Kind != sObject {
			return op, fmt.Errorf("a JSON reply must be a $ref to an object schema")
		}
		op.Reply, op.Verdict = t.Ref, spec.schema(t.Ref).Verdict
	}
	return op, nil
}

// words splits a name into lower-case words: request_id, reviewedAt,
// false-positive, TOOL_CALL, X-Cigua-Approver.
func words(name string) []string {
	var out []string
	for _, part := range regexp.MustCompile(`[^A-Za-z0-9]+`).Split(name, -1) {
		if part == "" {
			continue
		}
		if strings.ToUpper(part) == part {
			out = append(out, strings.ToLower(part))
			continue
		}
		for _, w := range regexp.MustCompile(`[A-Z]?[a-z0-9]+|[A-Z]+`).FindAllString(part, -1) {
			out = append(out, strings.ToLower(w))
		}
	}
	return out
}

// snake is name in snake_case.
func snake(name string) string { return strings.Join(words(name), "_") }
