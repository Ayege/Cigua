package domain

import "testing"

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
