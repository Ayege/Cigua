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
	// A tag called main, pushed by whoever wrote the change, would take the
	// place of the branch: git prefers the tag.
	head := repo(t, dir, map[string]string{"a": "2"})
	cmd := exec.Command("git", "-C", dir, "tag", "main", head)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git tag: %v %s", err, out)
	}
	if sha, err := r.Resolve(context.Background(), "main"); err == nil || !strings.Contains(err.Error(), "more than one ref") {
		t.Errorf("Resolve(main) with a tag main = %q, %v; want refused as ambiguous", sha, err)
	}
	if sha, err := r.Resolve(context.Background(), "refs/heads/main"); err != nil || sha != head {
		t.Errorf("Resolve(refs/heads/main) = %q, %v; want %s", sha, err, head)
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
	if err := os.Symlink(sub, filepath.Join(outside, "in")); err != nil {
		t.Fatal(err)
	}
	// A link inside the repository is the change's: the path is taken as
	// written, as git takes it at a revision, wherever the link points. A link
	// outside that points in places the path where it points.
	for path, want := range map[string]string{dir: ".", sub: "m", filepath.Join(sub, "a.pkl"): "m/a.pkl", filepath.Join(dir, "m", "..", "m"): "m",
		filepath.Join(dir, "link"): "link", filepath.Join(dir, "link", "x"): "link/x", filepath.Join(outside, "in", "a.pkl"): "m/a.pkl"} {
		if rel, ok := r.Rel(path); !ok || rel != want {
			t.Errorf("Rel(%s) = %q, %v; want %q", path, rel, ok, want)
		}
	}
	for _, p := range []string{outside, filepath.Join(dir, "..", "elsewhere")} {
		if rel, ok := r.Rel(p); ok {
			t.Errorf("Rel(%s) = %q, want outside", p, rel)
		}
	}
}

func TestExtractWritesTheTreeAtTheRevision(t *testing.T) {
	dir := t.TempDir()
	base := repo(t, dir, map[string]string{"m/a.pkl": "A", "m/deep/b.pkl": "B", "other/c": "C", "m*/x": "X"})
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
	// A folder name is not a pattern: m* is that folder, not m as well.
	lit := t.TempDir()
	if ok, err := r.Extract(context.Background(), base, "m*", lit); err != nil || !ok {
		t.Fatalf("Extract(m*): %v, %v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(lit, "m")); err == nil {
		t.Error("the folder m* was read as a pattern that matches m")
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

func TestFollowTakesTheLinksOfTheRevision(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	for name, target := range map[string]string{"config": "shared", "shared/again": "../shared/p.yaml", "org": filepath.Join(outside, "org.yaml"), "up": "../x"} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	base := repo(t, dir, map[string]string{"shared/p.yaml": "P", "plain/q": "Q"})
	// The working tree's links are the change's and are not looked at.
	if err := os.Remove(filepath.Join(dir, "config")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("plain", filepath.Join(dir, "config")); err != nil {
		t.Fatal(err)
	}
	r, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{"config/p.yaml": "shared/p.yaml", "shared/again": "shared/p.yaml", "plain/q": "plain/q", "absent/x": "absent/x", ".": "."} {
		if got, inside, err := r.Follow(context.Background(), base, rel); err != nil || !inside || got != want {
			t.Errorf("Follow(%s) = %q, %v, %v; want %q", rel, got, inside, err, want)
		}
	}
	for rel, want := range map[string]string{"org": filepath.Join(outside, "org.yaml"), "up": filepath.Join(filepath.Dir(dir), "x")} {
		if got, inside, err := r.Follow(context.Background(), base, rel); err != nil || inside || got != want {
			t.Errorf("Follow(%s) = %q, %v, %v; want %q outside", rel, got, inside, err, want)
		}
	}
}

func TestPlaceIsTheFolderUnderTheTopOfTheRepository(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo(t, top, map[string]string{"services/a/m.pkl": "A", "services/b/m.pkl": "B", "root.pkl": "R"})
	ctx := context.Background()
	for _, c := range []struct {
		path, want string
		ok         bool
	}{
		{top, "", true},
		{filepath.Join(top, "root.pkl"), "", true},
		{filepath.Join(top, "services", "a"), "services/a", true},
		{filepath.Join(top, "services", "b", "m.pkl"), "services/b", true},
		{filepath.Join(top, "services", "missing"), "", false},
	} {
		if got, ok := Place(ctx, c.path); got != c.want || ok != c.ok {
			t.Errorf("Place(%s) = %q, %v; want %q, %v", c.path, got, ok, c.want, c.ok)
		}
	}
	// Outside a work tree there is no place.
	if got, ok := Place(ctx, t.TempDir()); ok {
		t.Errorf("a folder outside any repository has place %q", got)
	}
}
