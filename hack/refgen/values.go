package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

const valuesFile = "deploy/helm/cigua/values.yaml"

// valueDoc is one key of values.yaml and the comments that describe it.
type valueDoc struct {
	Path    string // dotted, as for helm --set
	Indent  int
	Section bool // a block mapping: its keys follow as their own entries
	// Doc holds the comment lines above the key, then its line comment.
	// "" separates paragraphs; a line that starts with a space is
	// commented-out YAML (an example).
	Doc []string
}

var reKey = regexp.MustCompile(`^( *)([A-Za-z0-9_-]+):(?: +(.*))?$`)

// splitComment cuts a line comment off a value, outside quotes.
func splitComment(v string) (value, comment string) {
	var quote byte
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || v[i-1] == ' '):
			return strings.TrimSpace(v[:i]), strings.TrimSpace(v[i+1:])
		}
	}
	return strings.TrimSpace(v), ""
}

// nextLine returns the next line after i that is neither blank nor a
// comment, and its indentation.
func nextLine(lines []string, i int) (string, int) {
	for ; i < len(lines); i++ {
		t := strings.TrimLeft(lines[i], " ")
		if t != "" && !strings.HasPrefix(t, "#") {
			return t, len(lines[i]) - len(t)
		}
	}
	return "", 0
}

// scanValues reads the keys of values.yaml with their comments. It reads
// lines because sigs.k8s.io/yaml drops comments, and the parsers that keep
// them are not on the maturity-gate allowlist (go.yaml.in/yaml/v3) or are
// deprecated aliases of one (sigs.k8s.io/yaml/goyaml.v3); checkCoverage
// holds the scan to the parsed values. A comment block describes the key
// below it; commented-out YAML right under a key, before any prose, is that
// key's example. Only block mappings are walked: a flow value or a block
// sequence is one entry. Any other line is an error, so a construct the
// scanner does not know fails the generator.
func scanValues(src string) ([]valueDoc, error) {
	lines := strings.Split(src, "\n")
	var out []valueDoc
	var open []int    // indexes in out of the enclosing sections
	var doc []string  // comment lines waiting for their key
	examplesFor := -1 // index in out of the key the next example lines belong to
	seqIndent := -1   // inside the block sequence of a key at this indentation
	for n, line := range lines {
		t := strings.TrimLeft(line, " ")
		indent := len(line) - len(t)
		if seqIndent >= 0 {
			if t == "" || indent > seqIndent || indent == seqIndent && (strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "#")) {
				continue
			}
			seqIndent = -1
		}
		switch {
		case t == "":
			doc, examplesFor = nil, -1
		case strings.HasPrefix(t, "#"):
			c := strings.TrimPrefix(strings.TrimPrefix(t, "#"), " ")
			if examplesFor >= 0 && len(doc) == 0 && strings.HasPrefix(c, " ") {
				out[examplesFor].Doc = append(out[examplesFor].Doc, c)
				continue
			}
			examplesFor = -1
			doc = append(doc, c)
		default:
			m := reKey.FindStringSubmatch(line)
			if m == nil {
				return nil, fmt.Errorf("%s:%d: cannot read %q", valuesFile, n+1, line)
			}
			for len(open) > 0 && out[open[len(open)-1]].Indent >= indent {
				open = open[:len(open)-1]
			}
			d := valueDoc{Path: m[2], Indent: indent, Doc: doc}
			if len(open) > 0 {
				d.Path = out[open[len(open)-1]].Path + "." + m[2]
			}
			value, comment := splitComment(m[3])
			if comment != "" {
				if len(d.Doc) > 0 {
					d.Doc = append(d.Doc, "")
				}
				d.Doc = append(d.Doc, comment)
			}
			if value == "" {
				next, nextIndent := nextLine(lines, n+1)
				switch {
				case strings.HasPrefix(next, "- ") && nextIndent >= indent:
					seqIndent = nextIndent
				case nextIndent > indent:
					d.Section = true
					open = append(open, len(out))
				}
			}
			doc, examplesFor = nil, len(out)
			out = append(out, d)
		}
	}
	return out, nil
}

func jsonText(v any) string {
	b, _ := json.Marshal(v) // values decoded from YAML always marshal
	return string(b)
}

func lookup(values map[string]any, path string) (any, bool) {
	var cur any = values
	for _, k := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// checkCoverage fails when a scanned key is not in the parsed values, or a
// parsed key was not scanned: the page must list every value.
func checkCoverage(docs []valueDoc, values map[string]any) error {
	scanned := map[string]valueDoc{}
	for _, d := range docs {
		if _, ok := lookup(values, d.Path); !ok {
			return fmt.Errorf("%s: scanned key %s is not in the parsed values", valuesFile, d.Path)
		}
		scanned[d.Path] = d
	}
	var walk func(prefix string, m map[string]any) error
	walk = func(prefix string, m map[string]any) error {
		for k, v := range m {
			p := strings.TrimPrefix(prefix+"."+k, ".")
			d, ok := scanned[p]
			if !ok {
				return fmt.Errorf("%s: key %s was not scanned", valuesFile, p)
			}
			if sub, isMap := v.(map[string]any); isMap && d.Section {
				if err := walk(p, sub); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk("", values)
}

// docCell renders comment lines: prose as text, examples as code, one
// paragraph or example per line of the cell.
func docCell(lines []string) string {
	var parts, prose, example []string
	flush := func() {
		if len(prose) > 0 {
			parts = append(parts, cell(strings.Join(prose, " ")))
		}
		if len(example) > 0 {
			parts = append(parts, exampleCode(example))
		}
		prose, example = nil, nil
	}
	for _, l := range lines {
		switch {
		case l == "":
			flush()
		case strings.HasPrefix(l, " "):
			if len(prose) > 0 {
				flush()
			}
			example = append(example, l)
		default:
			if len(example) > 0 {
				flush()
			}
			prose = append(prose, l)
		}
	}
	flush()
	return strings.Join(parts, "<br>")
}

// exampleCode renders YAML lines as one code element, with the common
// indentation removed and the rest kept.
func exampleCode(lines []string) string {
	common := -1
	for _, l := range lines {
		if n := len(l) - len(strings.TrimLeft(l, " ")); common < 0 || n < common {
			common = n
		}
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		l = l[common:]
		t := strings.TrimLeft(l, " ")
		out[i] = strings.Repeat("&nbsp;", len(l)-len(t)) + codeEntities.Replace(t)
	}
	return "<code>" + strings.Join(out, "<br>") + "</code>"
}

func valuesPage(root string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(root, valuesFile))
	if err != nil {
		return nil, err
	}
	docs, err := scanValues(string(raw))
	if err != nil {
		return nil, err
	}
	var values map[string]any
	if err := yaml.Unmarshal(raw, &values); err != nil {
		return nil, fmt.Errorf("%s: %w", valuesFile, err)
	}
	if err := checkCoverage(docs, values); err != nil {
		return nil, err
	}
	b := page("Helm values", link(valuesFile)+" (its values and comments)",
		"Every value of the `cigua` chart with its default, grouped by top-level key. Set them with "+
			"`--set key=value` or a values file ([install](../install.md)). A key that holds other keys "+
			"is listed only when it has a description.")
	var tops []string
	for _, d := range docs {
		if d.Indent == 0 {
			tops = append(tops, d.Path)
		}
	}
	for _, top := range tops {
		fmt.Fprintf(b, "## %s\n\n", top)
		var rows [][]string
		for _, d := range docs {
			if d.Path != top && !strings.HasPrefix(d.Path, top+".") {
				continue
			}
			if d.Section {
				if d.Path == top && len(d.Doc) > 0 {
					fmt.Fprintf(b, "%s\n\n", docCell(d.Doc))
				} else if len(d.Doc) > 0 {
					rows = append(rows, []string{code(d.Path), "", docCell(d.Doc)})
				}
				continue
			}
			v, _ := lookup(values, d.Path)
			rows = append(rows, []string{code(d.Path), code(jsonText(v)), docCell(d.Doc)})
		}
		if len(rows) > 0 {
			table(b, []string{"Key", "Default", "Description"}, rows)
			b.WriteString("\n")
		}
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}
