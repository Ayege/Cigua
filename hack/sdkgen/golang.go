package main

import (
	"bytes"
	"fmt"
	"go/format"
	"strconv"
	"strings"
)

// initialisms are the words Go writes in capitals.
var initialisms = map[string]string{"id": "ID", "ttl": "TTL", "fpr": "FPR", "url": "URL", "api": "API", "ms": "MS"}

// goName is an exported Go identifier for a spec name.
func goName(name string) string {
	var b strings.Builder
	for _, w := range words(name) {
		if up, ok := initialisms[w]; ok {
			b.WriteString(up)
			continue
		}
		b.WriteString(strings.ToUpper(w[:1]) + w[1:])
	}
	return b.String()
}

// goLocal is an unexported Go identifier for a parameter.
func goLocal(name string) string {
	n := goName(name)
	if up, ok := initialisms[strings.ToLower(n)]; ok && up == n {
		return strings.ToLower(n)
	}
	return strings.ToLower(n[:1]) + n[1:]
}

func goDoc(b *bytes.Buffer, indent, name, doc string) {
	if doc == "" {
		return
	}
	if name != "" {
		doc = name + ": " + doc
	}
	fmt.Fprintf(b, "%s// %s\n", indent, doc)
}

// goType is the Go type of t; optional object references and times are
// pointers so that they can be left out.
func goType(spec *Spec, t Type, required bool) string {
	switch t.Kind {
	case kString:
		return "string"
	case kInteger:
		return "int64"
	case kNumber:
		return "float64"
	case kBoolean:
		return "bool"
	case kTime:
		if required {
			return "time.Time"
		}
		return "*time.Time"
	case kArray:
		return "[]" + goType(spec, *t.Elem, true)
	case kMap:
		return "map[string]" + goType(spec, *t.Elem, true)
	case kRef:
		if spec.schema(t.Ref).Kind == sObject && !required {
			return "*" + t.Ref
		}
		return t.Ref
	}
	return "any"
}

func emitGo(spec *Spec) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "// approverHeader names the approver on an API without keys.\nconst approverHeader = %q\n\n", spec.ApproverHeader)
	for _, s := range spec.Schemas {
		goDoc(&b, "", s.Name, s.Doc)
		switch s.Kind {
		case sEnum:
			fmt.Fprintf(&b, "type %s string\n\n// Values of %s.\nconst (\n", s.Name, s.Name)
			var cases []string
			for _, v := range s.Enum {
				fmt.Fprintf(&b, "%s%s %s = %q\n", s.Name, goName(v), s.Name, v)
				cases = append(cases, s.Name+goName(v))
			}
			fmt.Fprintf(&b, ")\n\n// Valid reports whether e is a value the API defines.\nfunc (e %s) Valid() bool {\nswitch e {\ncase %s:\nreturn true\n}\nreturn false\n}\n\n",
				s.Name, strings.Join(cases, ", "))
		case sMap:
			fmt.Fprintf(&b, "type %s map[string]%s\n\n", s.Name, goType(spec, *s.Elem, true))
		case sObject:
			fmt.Fprintf(&b, "type %s struct {\n", s.Name)
			for _, p := range s.Props {
				goDoc(&b, "", "", p.Doc)
				tag := p.Name
				if !p.Required {
					tag += ",omitempty"
				}
				fmt.Fprintf(&b, "%s %s `json:%q`\n", goName(p.Name), goType(spec, p.Type, p.Required), tag)
			}
			b.WriteString("}\n\n")
			if s.Verdict {
				emitGoVerdict(&b, spec, s)
			}
		}
	}
	for _, op := range spec.Ops {
		emitGoOp(&b, spec, op)
	}
	body := b.String()
	var out bytes.Buffer
	out.WriteString("// " + header + "\n\npackage scanapi\n\nimport (\n\"context\"\n")
	for _, use := range [][2]string{{"fmt", "fmt."}, {"net/url", "url."}, {"strconv", "strconv."}, {"time", "time.Time"}} {
		if strings.Contains(body, use[1]) {
			fmt.Fprintf(&out, "%q\n", use[0])
		}
	}
	out.WriteString(")\n\n" + body)
	src, err := format.Source(out.Bytes())
	if err != nil {
		return nil, fmt.Errorf("generated Go does not parse: %w", err)
	}
	return src, nil
}

// emitGoVerdict writes the two methods client.go needs from a verdict type.
func emitGoVerdict(b *bytes.Buffer, spec *Spec, s Schema) {
	fmt.Fprintf(b, "// checkVerdict refuses a reply that is not a verdict.\nfunc (v *%s) checkVerdict() error {\n", s.Name)
	for _, p := range s.Props {
		if p.Required && p.Type.Kind == kRef && spec.schema(p.Type.Ref).Kind == sEnum {
			fmt.Fprintf(b, "if !v.%s.Valid() {\nreturn fmt.Errorf(\"the reply has no known %s: %%q\", string(v.%s))\n}\n", goName(p.Name), p.Name, goName(p.Name))
		}
	}
	fmt.Fprintf(b, "return nil\n}\n\n// failOpen makes v the allow verdict of a client that fails open.\nfunc (v *%s) failOpen(reason string) {\n*v = %s{Action: ActionAllow, Reasons: []string{reason}}\n}\n\n", s.Name, s.Name)
}

func emitGoOp(b *bytes.Buffer, spec *Spec, op Op) {
	name := goName(op.ID)
	if len(op.Query) > 0 {
		fmt.Fprintf(b, "// %sParams are the query parameters of %s.\ntype %sParams struct {\n", name, name, name)
		for _, q := range op.Query {
			doc := q.Doc
			if q.Required {
				doc = strings.TrimSpace("Required. " + doc)
			}
			goDoc(b, "", "", doc)
			fmt.Fprintf(b, "%s %s\n", goName(q.Name), goType(spec, q.Type, true))
		}
		b.WriteString("}\n\n")
	}
	args := []string{"ctx context.Context"}
	path := strconv.Quote(op.Path)
	for _, p := range op.PathParams {
		args = append(args, goLocal(p.Name)+" string")
		path = strings.ReplaceAll(path, "{"+p.Name+"}", `" + url.PathEscape(`+goLocal(p.Name)+`) + "`)
	}
	path = strings.TrimSuffix(path, ` + ""`)
	if len(op.Query) > 0 {
		args = append(args, "params "+name+"Params")
	}
	if op.Body != "" && op.BodyRequired {
		args = append(args, "body "+op.Body)
	} else if op.Body != "" {
		args = append(args, "body *"+op.Body)
	}
	result, zero := "[]byte", "nil"
	if op.Reply != "" {
		result = "*" + op.Reply
	}
	fmt.Fprintf(b, "// %s: %s\n//\n//\t%s %s\n", name, strings.TrimSuffix(op.Doc, "."), op.Method, op.Path)
	fmt.Fprintf(b, "func (c *Client) %s(%s) (%s, error) {\n", name, strings.Join(args, ", "), result)
	raw := ""
	if op.Reply == "" {
		raw = ", raw: true"
	}
	fmt.Fprintf(b, "in := call{method: %q, path: %s%s}\n", op.Method, path, raw)
	if len(op.Query) > 0 {
		b.WriteString("in.query = url.Values{}\n")
		for _, q := range op.Query {
			f := "params." + goName(q.Name)
			switch q.Type.Kind {
			case kInteger:
				fmt.Fprintf(b, "if %s != 0 {\nin.query.Set(%q, strconv.FormatInt(%s, 10))\n}\n", f, q.Name, f)
			case kBoolean:
				fmt.Fprintf(b, "if %s {\nin.query.Set(%q, \"true\")\n}\n", f, q.Name)
			case kRef:
				fmt.Fprintf(b, "if %s != \"\" {\nin.query.Set(%q, string(%s))\n}\n", f, q.Name, f)
			default:
				fmt.Fprintf(b, "if %s != \"\" {\nin.query.Set(%q, %s)\n}\n", f, q.Name, f)
			}
		}
	}
	if op.Body != "" && op.BodyRequired {
		b.WriteString("in.body = body\n")
	} else if op.Body != "" {
		b.WriteString("if body != nil {\nin.body = body\n}\n")
	}
	if op.Reply == "" {
		b.WriteString("var out []byte\n")
		fmt.Fprintf(b, "if err := c.do(ctx, in, &out); err != nil {\nreturn %s, err\n}\nreturn out, nil\n}\n\n", zero)
		return
	}
	fmt.Fprintf(b, "var out %s\n", op.Reply)
	fmt.Fprintf(b, "if err := c.do(ctx, in, &out); err != nil {\nreturn %s, err\n}\nreturn &out, nil\n}\n\n", zero)
}
