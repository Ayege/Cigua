package main

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var tsIdent = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

func tsKey(name string) string {
	if tsIdent.MatchString(name) {
		return name
	}
	return strconv.Quote(name)
}

func tsUnion(values []string) string {
	q := make([]string, len(values))
	for i, v := range values {
		q[i] = strconv.Quote(v)
	}
	return strings.Join(q, " | ")
}

func tsType(t Type) string {
	var s string
	switch t.Kind {
	case kString:
		s = "string"
		if len(t.Enum) > 0 {
			s = tsUnion(t.Enum)
		}
	case kTime:
		s = "string"
	case kInteger, kNumber:
		s = "number"
	case kBoolean:
		s = "boolean"
	case kArray:
		elem := tsType(*t.Elem)
		if strings.Contains(elem, " ") {
			elem = "(" + elem + ")"
		}
		s = elem + "[]"
	case kMap:
		s = "Record<string, " + tsType(*t.Elem) + ">"
	case kRef:
		s = t.Ref
	default:
		s = "unknown"
	}
	if t.Nullable {
		s += " | null"
	}
	return s
}

func tsDoc(b *bytes.Buffer, indent, doc string) {
	if doc != "" {
		fmt.Fprintf(b, "%s/** %s */\n", indent, strings.ReplaceAll(doc, "*/", "* /"))
	}
}

func emitTS(spec *Spec) []byte {
	var b bytes.Buffer
	b.WriteString("// " + header + "\n\n")
	b.WriteString("import { type Call, type ClientOptions, Transport, segment } from \"./runtime.js\";\n\n")
	for _, s := range spec.Schemas {
		tsDoc(&b, "", s.Doc)
		switch s.Kind {
		case sEnum:
			fmt.Fprintf(&b, "export type %s = %s;\n", s.Name, tsUnion(s.Enum))
			fmt.Fprintf(&b, "export const %sValues = [%s] as const;\n\n", s.Name, strings.ReplaceAll(tsUnion(s.Enum), " | ", ", "))
		case sMap:
			fmt.Fprintf(&b, "export type %s = Record<string, %s>;\n\n", s.Name, tsType(*s.Elem))
		case sObject:
			fmt.Fprintf(&b, "export interface %s {\n", s.Name)
			for _, p := range s.Props {
				tsDoc(&b, "  ", p.Doc)
				opt := "?"
				if p.Required {
					opt = ""
				}
				fmt.Fprintf(&b, "  %s%s: %s;\n", tsKey(p.Name), opt, tsType(p.Type))
			}
			b.WriteString("}\n\n")
		}
	}
	b.WriteString("/** The Scan API, one method per operation. */\nexport class CiguaClient extends Transport {\n")
	fmt.Fprintf(&b, "  protected override approverHeader = %q;\n\n", spec.ApproverHeader)
	b.WriteString("  constructor(baseUrl: string, options: ClientOptions = {}) {\n    super(baseUrl, options);\n  }\n")
	for _, op := range spec.Ops {
		var args []string
		path := op.Path
		for _, p := range op.PathParams {
			args = append(args, fmt.Sprintf("%s: %s", p.Name, tsType(p.Type)))
			path = strings.ReplaceAll(path, "{"+p.Name+"}", "${segment("+p.Name+")}")
		}
		call := []string{fmt.Sprintf("method: %q", op.Method), "path: `" + path + "`"}
		if op.Body != "" && op.BodyRequired {
			args = append(args, "body: "+op.Body)
			call = append(call, "body")
		}
		if len(op.Query) > 0 {
			var fields []string
			optional := "?"
			for _, q := range op.Query {
				opt := "?"
				if q.Required {
					opt, optional = "", ""
				}
				fields = append(fields, fmt.Sprintf("%s%s: %s", tsKey(q.Name), opt, tsType(q.Type)))
			}
			arg := fmt.Sprintf("params%s: { %s }", optional, strings.Join(fields, "; "))
			if optional == "?" {
				arg = fmt.Sprintf("params: { %s } = {}", strings.Join(fields, "; "))
			}
			args = append(args, arg)
			call = append(call, "query: params")
		}
		if op.Body != "" && !op.BodyRequired {
			args = append(args, "body?: "+op.Body)
			call = append(call, "body")
		}
		result := "string"
		if op.Reply == "" {
			call = append(call, "raw: true")
		} else {
			result = op.Reply
		}
		if op.Verdict {
			var checks []string
			for _, p := range spec.schema(op.Reply).Props {
				if p.Required && p.Type.Kind == kRef && spec.schema(p.Type.Ref).Kind == sEnum {
					checks = append(checks, fmt.Sprintf("%s: %sValues", tsKey(p.Name), p.Type.Ref))
				}
			}
			call = append(call, "verdict: { "+strings.Join(checks, ", ")+" }")
		}
		fmt.Fprintf(&b, "\n  /** %s `%s %s` */\n", op.Doc, op.Method, op.Path)
		fmt.Fprintf(&b, "  %s(%s): Promise<%s> {\n", op.ID, strings.Join(args, ", "), result)
		fmt.Fprintf(&b, "    const call: Call = { %s };\n    return this.request<%s>(call);\n  }\n", strings.Join(call, ", "), result)
	}
	b.WriteString("}\n")
	return b.Bytes()
}
