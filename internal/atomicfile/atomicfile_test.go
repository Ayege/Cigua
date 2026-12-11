package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// entries lists the names in dir.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestWriteCreatesAndReplaces(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	path := filepath.Join(dir, "state.json")
	if err := Write(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "new" {
		t.Fatalf("contents %q, %v", b, err)
	}
	if got := entries(t, dir); len(got) != 1 || got[0] != "state.json" {
		t.Fatalf("no temporary file is left: %v", got)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", st.Mode().Perm())
		}
	}
}

func TestPendingLeavesTheOldFileUntilReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seg.jsonl")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.WriteString("new\n"); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.jsonl")); len(m) != 1 {
		t.Fatalf("the temporary file matches the target's extension: %v", m)
	}
	if b, _ := os.ReadFile(path); string(b) != "old\n" {
		t.Fatalf("replaced before Replace: %q", b)
	}
	p.Cleanup()
	if b, _ := os.ReadFile(path); string(b) != "old\n" {
		t.Fatalf("Cleanup without Replace changed the file: %q", b)
	}
	if got := entries(t, dir); len(got) != 1 {
		t.Fatalf("Cleanup removes the temporary file: %v", got)
	}
}

func TestReplaceThenCleanupKeepsTheNewFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seg.jsonl")
	p, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	if _, err := p.WriteString("new\n"); err != nil {
		t.Fatal(err)
	}
	if err := p.Replace(); err != nil {
		t.Fatal(err)
	}
	p.Cleanup()
	if b, err := os.ReadFile(path); err != nil || string(b) != "new\n" {
		t.Fatalf("contents %q, %v", b, err)
	}
}

func TestWriteFailsWhenTheDirectoryCannotBeMade(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(file, "state.json"), []byte("x")); err == nil {
		t.Fatal("a path under a regular file is refused")
	}
}
