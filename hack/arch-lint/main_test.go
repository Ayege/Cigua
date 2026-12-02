package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestForbidden(t *testing.T) {
	domain := []string{"core/domain"}
	app := []string{"core/domain", "core/ports", "core/app"}
	tests := []struct {
		name   string
		path   string
		allow  []string
		wantOK bool
	}{
		{"stdlib", "context", domain, true},
		{"stdlib nested", "encoding/json", domain, true},
		{"self", modulePath + "/core/domain", domain, true},
		{"domain imports ports", modulePath + "/core/ports", domain, false},
		{"app imports fakes", modulePath + "/core/ports/fakes", app, true},
		{"app imports adapter", modulePath + "/adapters/outbound/opa", app, false},
		{"prefix is not a package boundary", modulePath + "/core/domainx", domain, false},
		{"third party", "k8s.io/api/core/v1", app, false},
		{"grpc", "google.golang.org/grpc", app, false},
		{"cgo", "C", domain, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := forbidden(tt.path, tt.allow) == ""
			if got != tt.wantOK {
				t.Fatalf("forbidden(%q) ok=%v, want %v", tt.path, got, tt.wantOK)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("core/domain/ok.go", "package domain\nimport \"time\"\nvar _ = time.Now\n")
	write("core/app/bad.go", "package app\nimport _ \"k8s.io/client-go/kubernetes\"\n")
	write("core/ports/bad.go", "package ports\nimport _ \""+modulePath+"/core/app\"\n")
	write("core/domain/testdata/ignored.go", "package x\nimport _ \"k8s.io/api\"\n")

	got, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d violations, want 2: %v", len(got), got)
	}
	if !strings.Contains(got[0], "core/app/bad.go") || !strings.Contains(got[1], "core/ports/bad.go") {
		t.Errorf("unexpected violations: %v", got)
	}
}

func TestRepositoryIsClean(t *testing.T) {
	got, err := check(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 0 {
		t.Fatalf("repository violates the dependency rule:\n%s", strings.Join(got, "\n"))
	}
}
