package oscal

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"

	schema "github.com/thureon/thureon/contracts/oscal"
)

// Validate checks an OSCAL assessment-results document against the vendored
// NIST JSON schema (contracts/oscal). It implements the JSON Schema
// draft-07 keywords that schema uses ($ref, type, properties, required,
// additionalProperties, items, minItems, enum, anyOf, allOf, pattern,
// minimum); `format` is an annotation and is not asserted, as in draft-07's
// default. It returns the violations, at most 50.
func Validate(doc []byte) ([]string, error) {
	s, err := compiled()
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		return nil, err
	}
	var errs []string
	s.check(s.root, v, "$", &errs)
	return errs, nil
}

type compiledSchema struct {
	root     map[string]any
	defs     map[string]any
	patterns map[string]*regexp.Regexp
}

var (
	once    sync.Once
	cached  *compiledSchema
	loadErr error
)

func compiled() (*compiledSchema, error) {
	once.Do(func() {
		if !schema.Intact() {
			loadErr = errors.New("oscal: vendored schema does not match its pinned digest")
			return
		}
		var root map[string]any
		if loadErr = json.Unmarshal(schema.AssessmentResultsSchema, &root); loadErr != nil {
			return
		}
		defs, _ := root["definitions"].(map[string]any)
		cached = &compiledSchema{root: root, defs: defs, patterns: map[string]*regexp.Regexp{}}
	})
	return cached, loadErr
}

func (s *compiledSchema) pattern(p string) (*regexp.Regexp, error) {
	if re, ok := s.patterns[p]; ok {
		return re, nil
	}
	re, err := regexp.Compile(p) // RE2 supports the \p{L}/\p{N} classes OSCAL uses
	if err != nil {
		return nil, err
	}
	s.patterns[p] = re
	return re, nil
}

func (s *compiledSchema) add(errs *[]string, path, msg string) {
	if len(*errs) < 50 {
		*errs = append(*errs, path+": "+msg)
	}
}

func (s *compiledSchema) check(node map[string]any, v any, path string, errs *[]string) {
	if ref, ok := node["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/definitions/")
		def, ok := s.defs[name].(map[string]any)
		if !ok {
			s.add(errs, path, "unresolvable $ref "+ref)
			return
		}
		s.check(def, v, path, errs)
	}
	if t, ok := node["type"].(string); ok && !isType(v, t) {
		s.add(errs, path, fmt.Sprintf("want %s", t))
		return
	}
	if en, ok := node["enum"].([]any); ok {
		found := false
		for _, e := range en {
			if e == v {
				found = true
			}
		}
		if !found {
			s.add(errs, path, fmt.Sprintf("value %v not in %v", v, en))
		}
	}
	if all, ok := node["allOf"].([]any); ok {
		for _, sub := range all {
			if m, ok := sub.(map[string]any); ok {
				s.check(m, v, path, errs)
			}
		}
	}
	if alts, ok := node["anyOf"].([]any); ok {
		matched := false
		for _, sub := range alts {
			if m, ok := sub.(map[string]any); ok {
				var e []string
				s.check(m, v, path, &e)
				if len(e) == 0 {
					matched = true
					break
				}
			}
		}
		if !matched {
			s.add(errs, path, "matches none of anyOf")
		}
	}
	if p, ok := node["pattern"].(string); ok {
		if str, ok := v.(string); ok {
			re, err := s.pattern(p)
			if err != nil {
				s.add(errs, path, "bad schema pattern: "+err.Error())
			} else if !re.MatchString(str) {
				s.add(errs, path, fmt.Sprintf("%q does not match %s", truncate(str), truncate(p)))
			}
		}
	}
	if min, ok := node["minimum"].(float64); ok {
		if n, ok := v.(float64); ok && n < min {
			s.add(errs, path, fmt.Sprintf("%v is below the minimum %v", n, min))
		}
	}
	switch x := v.(type) {
	case map[string]any:
		props, _ := node["properties"].(map[string]any)
		if req, ok := node["required"].([]any); ok {
			for _, r := range req {
				if _, ok := x[r.(string)]; !ok {
					s.add(errs, path, fmt.Sprintf("missing required property %q", r))
				}
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if sub, ok := props[k].(map[string]any); ok {
				s.check(sub, x[k], path+"."+k, errs)
			} else if ap, ok := node["additionalProperties"].(bool); ok && !ap {
				s.add(errs, path, fmt.Sprintf("unexpected property %q", k))
			}
		}
	case []any:
		if min, ok := node["minItems"].(float64); ok && float64(len(x)) < min {
			s.add(errs, path, fmt.Sprintf("needs at least %v items", min))
		}
		if items, ok := node["items"].(map[string]any); ok {
			for i, e := range x {
				s.check(items, e, fmt.Sprintf("%s[%d]", path, i), errs)
			}
		}
	}
}

func isType(v any, t string) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "number":
		_, ok := v.(float64)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f)
	case "null":
		return v == nil
	}
	return true
}

func truncate(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}
