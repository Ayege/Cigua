package gitrev

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repo makes a git repository in a temporary folder: files is written and
// committed, and its commit hash returned.
func repo(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		git("init", "-q", "-b", "main")
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "-A")
	git("commit", "-q", "-m", "c")
	return git("rev-parse", "HEAD")
}

func TestShowReadsTheRevisionNotTheWorkingTree(t *testing.T) {
	dir := t.TempDir()
	base := repo(t, dir, map[string]string{".cigua/baseline.json": "old", "m/a.pkl": "A"})
	if err := os.WriteFile(filepath.Join(dir, ".cigua/baseline.json"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := r.Show(context.Background(), base, ".cigua/baseline.json")
	if err != nil || !found || string(got) != "old" {
		t.Fatalf("Show = %q, %v, %v; want the committed content", got, found, err)
	}
	if _, found, err := r.Show(context.Background(), base, ".cigua/exceptions.yaml"); err != nil || found {
		t.Errorf("a file the revision does not have: found %v, err %v", found, err)
	}
	// A folder is not a file to read.
	if _, found, _ := r.Show(context.Background(), base, "m"); found {
		t.Error("a folder was shown as a file")
	}
}

func TestResolveRefusesWhatIsNotACommit(t *testing.T) {
	dir := t.TempDir()
	base := repo(t, dir, map[string]string{"a": "1"})
	r, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if sha, err := r.Resolve(context.Background(), "main"); err != nil || sha != base {
		t.Errorf("Resolve(main) = %q, %v; want %s", sha, err, base)
	}
	for _, bad := range []string{"nope", "--output=/tmp/x", "-h", "", "main:a"} {
		if sha, err := r.Resolve(context.Background(), bad); err == nil {
			t.Errorf("Resolve(%q) = %q, want an error", bad, sha)
		}
	}
}

func TestRelPlacesPathsInTheRepository(t *testing.T) {
	dir := t.TempDir()
	repo(t, dir, map[string]string{"m/a.pkl": "A"})
	r, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "m")
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{dir: ".", sub: "m", filepath.Join(sub, "a.pkl"): "m/a.pkl", filepath.Join(dir, "m", "..", "m"): "m"} {
		if rel, ok := r.Rel(path); !ok || rel != want {
			t.Errorf("Rel(%s) = %q, %v; want %q", path, rel, ok, want)
		}
	}
	// Outside the repository, also through a link that points out of it.
	for _, p := range []string{outside, filepath.Join(dir, "link"), filepath.Join(dir, "link", "x"), filepath.Join(dir, "..", "elsewhere")} {
		if rel, ok := r.Rel(p); ok {
			t.Errorf("Rel(%s) = %q, want outside", p, rel)
		}
	}
}

func TestExtractWritesTheTreeAtTheRevision(t *testing.T) {
	dir := t.TempDir()
	base := repo(t, dir, map[string]string{"m/a.pkl": "A", "m/deep/b.pkl": "B", "other/c": "C"})
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "m", "ln")); err != nil {
		t.Fatal(err)
	}
	repo(t, dir, map[string]string{"m/a.pkl": "A2", "m/new.pkl": "N"})
	r, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	ok, err := r.Extract(context.Background(), base, "m", dest)
	if err != nil || !ok {
		t.Fatalf("Extract: %v, %v", ok, err)
	}
	for name, want := range map[string]string{"m/a.pkl": "A", "m/deep/b.pkl": "B"} {
		if got, err := os.ReadFile(filepath.Join(dest, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"m/new.pkl", "other/c"} {
		if _, err := os.Stat(filepath.Join(dest, name)); err == nil {
			t.Errorf("%s is not in the revision's m folder", name)
		}
	}
	// A link in the tree is not recreated: it could point out of the folder.
	if _, err := os.Lstat(filepath.Join(dest, "m", "ln")); err == nil {
		t.Error("a symbolic link was extracted")
	}
	// The whole tree, from a revision whose files have since changed.
	all := t.TempDir()
	if ok, err := r.Extract(context.Background(), base, ".", all); err != nil || !ok {
		t.Fatalf("Extract(.): %v, %v", ok, err)
	}
	if got, _ := os.ReadFile(filepath.Join(all, "other/c")); string(got) != "C" {
		t.Errorf("other/c = %q", got)
	}
	// A path the revision does not have is not an error: there was nothing.
	if ok, err := r.Extract(context.Background(), base, "added-later", t.TempDir()); err != nil || ok {
		t.Errorf("a path absent at the revision: %v, %v", ok, err)
	}
}
