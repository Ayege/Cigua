package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"sigs.k8s.io/yaml"
)

// The committed chart CRDs must be what `make crds` produces: both versions,
// v1beta1 stored, identical schemas, conversion None.
func TestChartCRDs(t *testing.T) {
	files, _ := filepath.Glob("../../deploy/helm/cigua/crds/*.yaml")
	if len(files) == 0 {
		t.Fatal("no CRDs")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Versions(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if string(again) != string(b) {
			t.Fatalf("%s is not up to date: run make crds", f)
		}
		var crd struct {
			Spec struct {
				Conversion struct{ Strategy string }
				Versions   []struct {
					Name                     string
					Served, Storage          bool
					Deprecated               bool
					Schema                   map[string]any
					AdditionalPrinterColumns []map[string]any `json:"additionalPrinterColumns"`
				}
			}
		}
		if err := yaml.Unmarshal(b, &crd); err != nil {
			t.Fatal(err)
		}
		v := crd.Spec.Versions
		if len(v) != 2 || v[0].Name != current || !v[0].Storage || !v[0].Served || v[1].Name != deprecated || v[1].Storage || !v[1].Served || !v[1].Deprecated {
			t.Fatalf("%s: versions %+v", f, v)
		}
		if !reflect.DeepEqual(v[0].Schema, v[1].Schema) || crd.Spec.Conversion.Strategy != "None" {
			t.Fatalf("%s: schemas differ or conversion is not None", f)
		}
	}
}

func TestVersionsIdempotentAndRefusesMissingBeta(t *testing.T) {
	in := []byte("---\nspec:\n  versions:\n  - name: v1beta1\n    schema: {openAPIV3Schema: {type: object}}\n")
	once, err := Versions(in)
	if err != nil {
		t.Fatal(err)
	}
	twice, _ := Versions(once)
	if string(once) != string(twice) {
		t.Fatalf("not idempotent:\n%s\n%s", once, twice)
	}
	if _, err := Versions([]byte("spec:\n  versions:\n  - name: v1alpha1\n")); err == nil {
		t.Fatal("must refuse a CRD without v1beta1")
	}
}
