package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// metricDirs are the trees of shipped code searched for metric definitions.
var metricDirs = []string{"adapters", "cmd", "internal", "plugins"}

type metric struct {
	Name, Type, Help, Source string
	Labels                   []string
}

// stringValue evaluates a string literal or a + of string literals.
func stringValue(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			l, okl := stringValue(e.X)
			r, okr := stringValue(e.Y)
			return l + r, okl && okr
		}
	case *ast.ParenExpr:
		return stringValue(e.X)
	}
	return "", false
}

// metricCall reads one prometheus.New<Type>[Vec](Opts{...}[, []string{...}])
// call. ok is false for other calls; err is set when a metric's name, help
// or labels are not literals, which the reference could not show.
func metricCall(fset *token.FileSet, call *ast.CallExpr) (m metric, ok bool, err error) {
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if !isSel {
		return m, false, nil
	}
	if pkg, isIdent := sel.X.(*ast.Ident); !isIdent || pkg.Name != "prometheus" {
		return m, false, nil
	}
	kind, isNew := strings.CutPrefix(sel.Sel.Name, "New")
	vec := strings.HasSuffix(kind, "Vec")
	kind = strings.TrimSuffix(kind, "Vec")
	switch kind {
	case "Counter", "Gauge", "Histogram", "Summary":
	default:
		return m, false, nil
	}
	if !isNew || len(call.Args) == 0 {
		return m, false, nil
	}
	pos := fset.Position(call.Pos())
	where := fmt.Sprintf("%s:%d", pos.Filename, pos.Line)
	opts, isLit := call.Args[0].(*ast.CompositeLit)
	if !isLit {
		return m, true, fmt.Errorf("%s: the options of a metric must be a composite literal", where)
	}
	m.Type = strings.ToLower(kind)
	var parts [3]string // namespace, subsystem, name
	for _, el := range opts.Elts {
		kv, isKV := el.(*ast.KeyValueExpr)
		if !isKV {
			continue
		}
		key, isIdent := kv.Key.(*ast.Ident)
		if !isIdent {
			continue
		}
		field := map[string]*string{"Namespace": &parts[0], "Subsystem": &parts[1], "Name": &parts[2], "Help": &m.Help}[key.Name]
		if field == nil {
			continue
		}
		if *field, isLit = stringValue(kv.Value); !isLit {
			return m, true, fmt.Errorf("%s: %s of a metric must be a string literal", where, key.Name)
		}
	}
	for _, p := range parts {
		if p != "" {
			m.Name = strings.TrimPrefix(m.Name+"_"+p, "_")
		}
	}
	if vec {
		labels, isList := call.Args[len(call.Args)-1].(*ast.CompositeLit)
		if !isList || len(call.Args) != 2 {
			return m, true, fmt.Errorf("%s: the labels of %s must be a []string literal", where, m.Name)
		}
		for _, l := range labels.Elts {
			s, isStr := stringValue(l)
			if !isStr {
				return m, true, fmt.Errorf("%s: the labels of %s must be string literals", where, m.Name)
			}
			m.Labels = append(m.Labels, s)
		}
	}
	return m, true, nil
}

// findMetrics parses every non-test Go file under metricDirs and returns
// the Prometheus metrics they define, by name.
func findMetrics(root string) ([]metric, error) {
	fset := token.NewFileSet()
	var out []metric
	for _, dir := range metricDirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			var found error
			ast.Inspect(f, func(n ast.Node) bool {
				call, isCall := n.(*ast.CallExpr)
				if !isCall || found != nil {
					return found == nil
				}
				m, ok, err := metricCall(fset, call)
				if err != nil {
					found = err
				} else if ok {
					m.Source = filepath.ToSlash(rel)
					out = append(out, m)
				}
				return true
			})
			return found
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func metricsPage(root string) ([]byte, error) {
	ms, err := findMetrics(root)
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, fmt.Errorf("no metrics found under %s", strings.Join(metricDirs, ", "))
	}
	b := page("Metrics", "the metric definitions in the Go code (`prometheus.New*` calls under "+
		strings.Join(metricDirs, "/, ")+"/)",
		"Every Prometheus metric Cigua defines, with its type and labels. Each server serves the "+
			"metrics it defines on its metrics address ([server flags](servers.md)). What to alert on "+
			"is in [operations](../operations.md).")
	rows := make([][]string, 0, len(ms))
	for _, m := range ms {
		rows = append(rows, []string{code(m.Name), m.Type, codes(m.Labels), cell(m.Help), link(m.Source)})
	}
	table(b, []string{"Name", "Type", "Labels", "Description", "Defined in"}, rows)
	return []byte(b.String()), nil
}
