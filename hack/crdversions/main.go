// Command crdversions adds the deprecated cigua.dev/v1alpha1 version to the
// CRDs controller-gen writes for v1beta1 (ADR-0038). Build-time only.
//
// controller-gen emits one version per Go package. The two versions have the
// same schema, so the API server converts between them with strategy None
// (it only rewrites apiVersion) and no conversion webhook is needed. This
// tool copies the v1beta1 entry as v1alpha1: served, not stored, deprecated
// with a warning. It is idempotent.
//
//	go run ./hack/crdversions deploy/helm/cigua/crds
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"sigs.k8s.io/yaml"
)

const (
	current    = "v1beta1"
	deprecated = "v1alpha1"
	warning    = "cigua.dev/v1alpha1 is deprecated; use cigua.dev/v1beta1 (same schema)"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: crdversions DIR")
		os.Exit(2)
	}
	files, err := filepath.Glob(filepath.Join(os.Args[1], "*.yaml"))
	if err != nil || len(files) == 0 {
		fmt.Fprintln(os.Stderr, "no CRDs in", os.Args[1])
		os.Exit(1)
	}
	for _, f := range files {
		if err := rewrite(f); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			os.Exit(1)
		}
	}
}

func rewrite(path string) error {
	in, err := os.ReadFile(path) // #nosec G703 -- build-time tool; paths come from the developer's own glob
	if err != nil {
		return err
	}
	out, err := Versions(in)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o644) //nolint:gosec // generated manifest, world-readable like the rest of the chart
}

// Versions returns the CRD with exactly two versions: v1beta1 (served,
// stored) and v1alpha1 (served, deprecated, same schema).
func Versions(in []byte) ([]byte, error) {
	var crd map[string]any
	if err := yaml.Unmarshal(bytes.TrimPrefix(in, []byte("---\n")), &crd); err != nil {
		return nil, err
	}
	spec, _ := crd["spec"].(map[string]any)
	versions, _ := spec["versions"].([]any)
	var beta map[string]any
	for _, v := range versions {
		if m, _ := v.(map[string]any); m != nil && m["name"] == current {
			beta = m
		}
	}
	if beta == nil {
		return nil, fmt.Errorf("no %s version (run controller-gen first)", current)
	}
	beta["served"], beta["storage"] = true, true
	delete(beta, "deprecated")
	delete(beta, "deprecationWarning")
	alpha := map[string]any{}
	for k, v := range beta {
		alpha[k] = v
	}
	alpha["name"], alpha["storage"] = deprecated, false
	alpha["deprecated"], alpha["deprecationWarning"] = true, warning
	spec["versions"] = []any{beta, alpha}
	spec["conversion"] = map[string]any{"strategy": "None"}
	b, err := yaml.Marshal(crd)
	if err != nil {
		return nil, err
	}
	return append([]byte("---\n"), b...), nil
}
