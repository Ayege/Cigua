package opa

import (
	"github.com/open-policy-agent/opa/v1/ast"
)

func compileModules(src map[string]string) (map[string]*ast.Module, error) {
	out := make(map[string]*ast.Module, len(src))
	for name, s := range src {
		m, err := ast.ParseModuleWithOpts(name, s, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, err
		}
		out[name] = m
	}
	return out, nil
}
