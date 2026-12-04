package main

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

func pyLiteral(values []string) string {
	q := make([]string, len(values))
	for i, v := range values {
		q[i] = strconv.Quote(v)
	}
	return "Literal[" + strings.Join(q, ", ") + "]"
}

func pyType(t Type) string {
	var s string
	switch t.Kind {
	case kString:
		s = "str"
		if len(t.Enum) > 0 {
			s = pyLiteral(t.Enum)
		}
	case kTime:
		s = "str"
	case kInteger:
		s = "int"
	case kNumber:
		s = "float"
	case kBoolean:
		s = "bool"
	case kArray:
		s = "list[" + pyType(*t.Elem) + "]"
	case kMap:
		s = "dict[str, " + pyType(*t.Elem) + "]"
	case kRef:
		s = t.Ref
	default:
		s = "Any"
	}
	if t.Nullable {
		s += " | None"
	}
	return s
}

// pyDoc writes doc as comment lines (a TypedDict body takes no docstring
// between fields).
func pyDoc(b *bytes.Buffer, indent, doc string) {
	if doc != "" {
		fmt.Fprintf(b, "%s# %s\n", indent, doc)
	}
}

func pyProps(b *bytes.Buffer, props []Prop) {
	for _, p := range props {
		pyDoc(b, "    ", p.Doc)
		fmt.Fprintf(b, "    %s: %s\n", p.Name, pyType(p.Type))
	}
}

func emitPython(spec *Spec) []byte {
	var b bytes.Buffer
	b.WriteString("# " + header + "\n")
	b.WriteString(`"""Types and client of the Cigua Scan API, generated from the OpenAPI description.

Use it through cigua_sdk.scanapi. Requests and replies are plain dicts, typed
as TypedDicts; the transport (cigua_sdk._transport) is standard library only.
"""

from __future__ import annotations

from typing import Any, Literal, TypedDict

from ._transport import Transport, segment

`)
	fmt.Fprintf(&b, "APPROVER_HEADER = %q\n", spec.ApproverHeader)
	for _, s := range spec.Schemas {
		if s.Kind != sEnum {
			continue
		}
		b.WriteString("\n")
		pyDoc(&b, "", s.Doc)
		fmt.Fprintf(&b, "%s = %s\n", s.Name, pyLiteral(s.Enum))
		values := strings.TrimSuffix(strings.TrimPrefix(pyLiteral(s.Enum), "Literal["), "]")
		if len(s.Enum) == 1 {
			values += "," // a one-element tuple
		}
		fmt.Fprintf(&b, "%s_VALUES: tuple[str, ...] = (%s)\n", strings.ToUpper(snake(s.Name)), values)
	}
	for _, s := range spec.Schemas {
		if s.Kind != sObject {
			continue
		}
		var required, optional []Prop
		for _, p := range s.Props {
			if p.Required {
				required = append(required, p)
			} else {
				optional = append(optional, p)
			}
		}
		b.WriteString("\n\n")
		base := "TypedDict"
		if len(required) > 0 && len(optional) > 0 {
			base = "_" + s.Name + "Required"
			fmt.Fprintf(&b, "class %s(TypedDict):\n", base)
			pyProps(&b, required)
			b.WriteString("\n\n")
		}
		switch {
		case len(optional) > 0:
			fmt.Fprintf(&b, "class %s(%s, total=False):\n", s.Name, base)
		default:
			fmt.Fprintf(&b, "class %s(TypedDict):\n", s.Name)
		}
		if s.Doc != "" {
			fmt.Fprintf(&b, "    \"\"\"%s\"\"\"\n\n", strings.ReplaceAll(s.Doc, `"""`, `'''`))
		}
		switch {
		case len(optional) > 0:
			pyProps(&b, optional)
		case len(required) > 0:
			pyProps(&b, required)
		default:
			b.WriteString("    pass\n")
		}
	}
	b.WriteString("\n")
	for _, s := range spec.Schemas {
		if s.Kind == sMap {
			b.WriteString("\n")
			pyDoc(&b, "", s.Doc)
			fmt.Fprintf(&b, "%s = dict[str, %s]\n", s.Name, pyType(*s.Elem))
		}
	}
	b.WriteString("\n\nclass Client(Transport):\n    \"\"\"The Scan API, one method per operation.\"\"\"\n\n    approver_header = APPROVER_HEADER\n")
	for _, op := range spec.Ops {
		args := []string{"self"}
		path := op.Path
		for _, p := range op.PathParams {
			args = append(args, fmt.Sprintf("%s: %s", snake(p.Name), pyType(p.Type)))
			path = strings.ReplaceAll(path, "{"+p.Name+"}", "{segment("+snake(p.Name)+")}")
		}
		pathExpr := strconv.Quote(path)
		if len(op.PathParams) > 0 {
			pathExpr = "f" + pathExpr
		}
		call := []string{strconv.Quote(op.Method), pathExpr}
		if op.Body != "" && op.BodyRequired {
			args = append(args, "body: "+op.Body)
			call = append(call, "body=body")
		} else if op.Body != "" {
			args = append(args, "body: "+op.Body+" | None = None")
			call = append(call, "body=body")
		}
		if len(op.Query) > 0 {
			args = append(args, "*")
			var items []string
			for _, required := range []bool{true, false} {
				for _, q := range op.Query {
					if q.Required != required {
						continue
					}
					arg := fmt.Sprintf("%s: %s", snake(q.Name), pyType(q.Type))
					if !q.Required {
						arg += " | None = None"
					}
					args = append(args, arg)
				}
			}
			for _, q := range op.Query {
				items = append(items, fmt.Sprintf("%q: %s", q.Name, snake(q.Name)))
			}
			call = append(call, "query={"+strings.Join(items, ", ")+"}")
		}
		result := "bytes"
		if op.Reply == "" {
			call = append(call, "raw=True")
		} else {
			result = op.Reply
		}
		if op.Verdict {
			var checks []string
			for _, p := range spec.schema(op.Reply).Props {
				if p.Required && p.Type.Kind == kRef && spec.schema(p.Type.Ref).Kind == sEnum {
					checks = append(checks, fmt.Sprintf("%q: %s_VALUES", p.Name, strings.ToUpper(snake(p.Type.Ref))))
				}
			}
			call = append(call, "verdict={"+strings.Join(checks, ", ")+"}")
		}
		fmt.Fprintf(&b, "\n    def %s(%s) -> %s:\n", snake(op.ID), strings.Join(args, ", "), result)
		fmt.Fprintf(&b, "        \"\"\"%s\n\n        %s %s\n        \"\"\"\n", strings.ReplaceAll(op.Doc, `"""`, `'''`), op.Method, op.Path)
		fmt.Fprintf(&b, "        return self._request(%s)\n", strings.Join(call, ", "))
	}
	return b.Bytes()
}
