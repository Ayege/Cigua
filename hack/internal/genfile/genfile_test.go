package genfile

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Write replaces each file whole, world-readable, and leaves no temporary
// file; Stale names a file that differs or is missing, and Main with check
// fails on one (B425: unicodegen uses it as sdkgen and refgen do).
func TestWriteAndStale(t *testing.T) {
	root := t.TempDir()
	files := map[string][]byte{"a/b.go": []byte("package b\n"), "c.md": []byte("# c\n")}
	if got := Stale(root, files); !reflect.DeepEqual(got, []string{"a/b.go", "c.md"}) {
		t.Fatalf("missing files: stale %v", got)
	}
	if err := Write(root, files); err != nil {
		t.Fatal(err)
	}
	if got := Stale(root, files); len(got) != 0 {
		t.Fatalf("after Write: stale %v", got)
	}
	st, err := os.Stat(filepath.Join(root, "a", "b.go"))
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v, %v: want 0644", st.Mode().Perm(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "a", ".*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if err := os.WriteFile(filepath.Join(root, "c.md"), []byte("# edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Stale(root, files); !reflect.DeepEqual(got, []string{"c.md"}) {
		t.Fatalf("an edited file: stale %v", got)
	}
	if code := Main("t", root, true, files, "run it"); code != 1 {
		t.Fatalf("Main -check on a stale file: exit %d", code)
	}
	if code := Main("t", root, false, files, ""); code != 0 || len(Stale(root, files)) != 0 {
		t.Fatalf("Main write: exit %d", code)
	}
}
