package domain

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFingerprintIsStableAndSeparatesFields(t *testing.T) {
	a := Fingerprint("CG-SC-001", "m/a.pkl", "pickle", "imports os.system")
	if a != Fingerprint("CG-SC-001", "m/a.pkl", "pickle", "imports os.system") || len(a) != 32 {
		t.Fatalf("not stable or not 32 digits: %q", a)
	}
	for name, other := range map[string]string{
		"id":      Fingerprint("CG-SC-002", "m/a.pkl", "pickle", "imports os.system"),
		"path":    Fingerprint("CG-SC-001", "m/b.pkl", "pickle", "imports os.system"),
		"source":  Fingerprint("CG-SC-001", "m/a.pkl", "other", "imports os.system"),
		"message": Fingerprint("CG-SC-001", "m/a.pkl", "pickle", "imports os.popen"),
		// A byte moved from one field to the next must not collide.
		"boundary": Fingerprint("CG-SC-001", "m/a.pkl", "pickleimports", " os.system"),
	} {
		if other == a {
			t.Errorf("changing %s keeps the fingerprint", name)
		}
	}
}

func TestRelPath(t *testing.T) {
	for _, c := range []struct{ root, loc, want string }{
		{".", ".mcp.json", ".mcp.json"},
		{".", "models/a.pkl", "models/a.pkl"},
		{"repo", "repo/models/a.pkl", "models/a.pkl"},
		{"repo/", "repo/models/a.pkl", "models/a.pkl"},
		{"/tmp/x", "/tmp/x/a/b.pkl", "a/b.pkl"},
		{"/", "/a.pkl", "a.pkl"},
		{"model.pkl", "model.pkl", "model.pkl"},
		{"/tmp/x/model.pkl", "/tmp/x/model.pkl", "model.pkl"},
		// A name that only starts with the root's name is not inside it.
		{"repo", "repo2/a.pkl", "repo2/a.pkl"},
		{"hf://acme/model@abc", "hf://acme/model@abc/w/model.bin", "w/model.bin"},
		{"hf://acme/model@abc", "https://other/model.bin", "https://other/model.bin"},
	} {
		if got := RelPath(c.root, c.loc); got != c.want {
			t.Errorf("RelPath(%q, %q) = %q, want %q", c.root, c.loc, got, c.want)
		}
	}
}

func TestRepoPathNamesAFileByItsPlaceInTheRepository(t *testing.T) {
	for _, c := range []struct{ name, cwd, prefix, root, loc, want string }{
		{"no repository", "", "", "repo", "repo/models/a.pkl", "models/a.pkl"},
		{"the top", "/r", "", ".", "models/a.pkl", "models/a.pkl"},
		{"a folder", "/r", "services/a", "services/a", "services/a/AGENTS.md", "services/a/AGENTS.md"},
		{"another folder, same file name", "/r", "services/b", "services/b", "services/b/AGENTS.md", "services/b/AGENTS.md"},
		{"a file root", "/r", "models", "models/x.pkl", "models/x.pkl", "models/x.pkl"},
		// From services/a, the root "." is that folder and findings are
		// named relative to the working directory.
		{"a subfolder", "/r/services/a", "services/a", ".", "m.pkl", "services/a/m.pkl"},
		{"a subfolder, deeper", "/r/services/a", "services/a", ".", "sub/m.pkl", "services/a/sub/m.pkl"},
		// A root above the working directory: files below it are named
		// relative to it, the others absolutely.
		{"a root above", "/r/services/b", "services", "/r/services", "m.pkl", "services/b/m.pkl"},
		{"a root above, a sibling", "/r/services/b", "services", "/r/services", "/r/services/a/m.pkl", "services/a/m.pkl"},
		{"a root above, a file root", "/r/services/b", "services/b", "/r/services/b/m.pkl", "m.pkl", "services/b/m.pkl"},
		// A location outside the root is kept as given, with no prefix.
		{"outside the root", "/r", "services/a", "services/a", "other/x", "other/x"},
		{"a URL", "/r", "services/a", "services/a", "hf://acme/m@c/w.bin", "hf://acme/m@c/w.bin"},
		{"outside, below the top", "/r/services/a", "services/a", ".", "../b/m.pkl", "../b/m.pkl"},
		{"a name that starts like the root", "/r", "services/a", "services/a", "services/ab/m.pkl", "services/ab/m.pkl"},
	} {
		if got := RepoPath(c.cwd, c.prefix, c.root, c.loc); got != c.want {
			t.Errorf("%s: RepoPath(%q, %q, %q, %q) = %q, want %q", c.name, c.cwd, c.prefix, c.root, c.loc, got, c.want)
		}
	}
}

func TestPlacePathNamesTwoSpellingsOfAPlaceTheSame(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ cwd, in, want string }{
		{"/proj", "s/scripts", "/proj/s/scripts"},
		{"/proj", "s/./b/../scripts/", "/proj/s/scripts"},
		{"/proj", ".", "/proj"},
		{"/proj/s/scripts", "..", "/proj/s"},
		{"/proj", "/other/x", "/other/x"},
		{"/proj", "hf://acme/m@abc/x", "hf://acme/m@abc/x"},
		{"", "/abs/x/../y", "/abs/y"},
		{"", "rel/x", filepath.ToSlash(filepath.Join(wd, "rel/x"))},
	} {
		if got := PlacePath(c.cwd, c.in); got != c.want {
			t.Errorf("PlacePath(%q, %q) = %q, want %q", c.cwd, c.in, got, c.want)
		}
	}
}
