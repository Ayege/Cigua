package wiring

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/catalog"
)

func TestLoadViews(t *testing.T) {
	cat := catalog.Default()
	if vs, err := LoadViews("", cat); err != nil || len(vs) != len(catalog.Views()) {
		t.Fatalf("no file: %d views, %v", len(vs), err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "views.yaml")
	if err := os.WriteFile(good, []byte("views:\n  - {name: mine, collection: findings, query: \"severity>=high\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vs, err := LoadViews(good, cat)
	if err != nil || vs[len(vs)-1].Name != "mine" {
		t.Fatalf("user view: %v", err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("views:\n  - {name: pending-approvals, collection: decisions, query: \"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadViews(bad, cat); err == nil || !strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "shipped view") {
		t.Fatalf("a shipped name must fail and name the file: %v", err)
	}
	if _, err := LoadViews(filepath.Join(dir, "missing.yaml"), cat); err == nil {
		t.Fatal("a missing file must fail")
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, make([]byte, maxViewsFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadViews(big, cat); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("an oversized file must fail: %v", err)
	}
}
