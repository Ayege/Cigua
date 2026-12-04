package opa

import (
	"github.com/open-policy-agent/opa/v1/ast"
)

// parseModules parses Rego v1 modules with their METADATA annotations (the
// schema annotations the type checker uses).
func parseModules(src map[string]string) (map[string]*ast.Module, error) {
	out := make(map[string]*ast.Module, len(src))
	for name, s := range src {
		m, err := ast.ParseModuleWithOpts(name, s, ast.ParserOptions{RegoVersion: ast.RegoV1, ProcessAnnotation: true})
		if err != nil {
			return nil, err
		}
		out[name] = m
	}
	return out, nil
}

// newCompiler returns a compiler that type-checks rules against the input
// schemas their annotations name.
func newCompiler(ss *ast.SchemaSet) *ast.Compiler {
	return ast.NewCompiler().WithSchemas(ss).WithUseTypeCheckAnnotations(true)
}

// compileModules parses and compiles the modules: a parse error, a type
// error against a schema or an unsafe rule fails here, at load.
func compileModules(src map[string]string, ss *ast.SchemaSet) (*ast.Compiler, map[string]*ast.Module, error) {
	mods, err := parseModules(src)
	if err != nil {
		return nil, nil, err
	}
	c := newCompiler(ss)
	if c.Compile(mods); c.Failed() {
		return nil, nil, c.Errors
	}
	return c, mods, nil
}
