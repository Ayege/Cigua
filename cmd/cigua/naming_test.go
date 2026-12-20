package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// twoServices is a repository with the same bad file under two folders, as a
// monorepo has the same AGENTS.md in each service.
func twoServices(t *testing.T) *gateRepo {
	t.Helper()
	r := newGateRepo(t)
	r.write("services/a/m.pkl", evilPickle)
	r.write("services/b/m.pkl", evilPickle)
	r.git("rm", "-q", "-f", "models/a.pkl")
	r.commit("two services")
	return r
}

func baselinePaths(t *testing.T, file string) []string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var b struct{ Findings []struct{ Path string } }
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range b.Findings {
		out = append(out, f.Path)
	}
	return out
}

// A finding is named by its place in the repository, so an exception or a
// baseline entry for one root does not cover the same file name in another.
func TestExceptionForOneRootDoesNotCoverAnother(t *testing.T) {
	r := twoServices(t)
	ci := func(args ...string) (int, string) {
		return runCLI(t, append([]string{"ci", "services/a", "services/b", "--plugins", r.plugins, "--sarif", ""}, args...)...)
	}
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "services/a/m.pkl", "team-a", inDays(30)))
	code, out := ci("--exceptions", ".cigua/exceptions.yaml")
	if code != 1 || !strings.Contains(out, "services/b/m.pkl") || strings.Contains(out, "exception (owner team-a) services/b") {
		t.Fatalf("an exception for services/a: exit %d, want 1 on services/b\n%s", code, out)
	}
	if !strings.Contains(out, "CG-SC-001 at services/a/m.pkl (pickle): exception (owner team-a") {
		t.Errorf("the exception should cover services/a/m.pkl\n%s", out)
	}
	// Both named, both pass.
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "services/a/m.pkl", "team-a", inDays(30))+
		"  - {id: CG-SC-001, path: services/b/m.pkl, reason: vendored, owner: team-b, expires: "+inDays(30)+"}\n")
	if code, out := ci("--exceptions", ".cigua/exceptions.yaml"); code != 0 {
		t.Errorf("both named: exit %d\n%s", code, out)
	}
	// The old spelling, relative to a root, matches nothing: no root is
	// covered by it, and the gate says the exception is unused.
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "m.pkl", "team-a", inDays(30)))
	code, out = ci("--exceptions", ".cigua/exceptions.yaml")
	if code != 1 || !strings.Contains(out, "Exceptions that match no finding") {
		t.Errorf("a root-relative exception: exit %d\n%s", code, out)
	}
}

func TestBaselineForOneRootDoesNotCoverAnother(t *testing.T) {
	r := twoServices(t)
	if code, out := runCLI(t, "baseline", "services/a", "--plugins", r.plugins, "-o", ".cigua/a.json"); code != 0 {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	if got := baselinePaths(t, ".cigua/a.json"); len(got) != 1 || got[0] != "services/a/m.pkl" {
		t.Fatalf("the baseline names %v, want services/a/m.pkl", got)
	}
	code, out := runCLI(t, "ci", "services/a", "services/b", "--plugins", r.plugins, "--sarif", "", "--baseline", ".cigua/a.json")
	if code != 1 || !strings.Contains(out, "services/b/m.pkl") || strings.Contains(out, "services/b/m.pkl (pickle): baseline") {
		t.Errorf("a baseline for services/a: exit %d, want 1 on services/b\n%s", code, out)
	}
	// Written for both roots it covers both.
	if code, out := runCLI(t, "baseline", "services/a", "services/b", "--plugins", r.plugins, "-o", ".cigua/ab.json"); code != 0 {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	if code, out := runCLI(t, "ci", "services/a", "services/b", "--plugins", r.plugins, "--sarif", "", "--baseline", ".cigua/ab.json"); code != 0 {
		t.Errorf("a baseline for both: exit %d\n%s", code, out)
	}
}

// The same finding has the same name whatever folder the scan starts from and
// however the root is written.
func TestNamesDoNotShiftWithTheWorkingFolder(t *testing.T) {
	r := twoServices(t)
	top := r.dir
	if code, out := runCLI(t, "baseline", ".", "--plugins", r.plugins, "-o", ".cigua/baseline.json"); code != 0 {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	if got := baselinePaths(t, ".cigua/baseline.json"); len(got) != 2 || got[0] != "services/a/m.pkl" || got[1] != "services/b/m.pkl" {
		t.Fatalf("the baseline names %v", got)
	}
	file := filepath.Join(top, ".cigua/baseline.json")
	t.Chdir(filepath.Join(top, "services", "a"))
	for _, target := range []string{".", "m.pkl", filepath.Join(top, "services", "a")} {
		if code, out := runCLI(t, "ci", target, "--plugins", r.plugins, "--sarif", "", "--baseline", file); code != 0 {
			t.Errorf("from services/a, scanning %s: exit %d\n%s", target, code, out)
		}
	}
	// A baseline written from the subfolder names the same files.
	if code, out := runCLI(t, "baseline", ".", "--plugins", r.plugins, "-o", filepath.Join(top, "sub.json")); code != 0 {
		t.Fatalf("baseline from a subfolder: exit %d\n%s", code, out)
	}
	if got := baselinePaths(t, filepath.Join(top, "sub.json")); len(got) != 1 || got[0] != "services/a/m.pkl" {
		t.Errorf("a baseline written from services/a names %v", got)
	}
	// Scanning the folder above sees both, and the subfolder's exception still
	// covers one file only.
	t.Chdir(top)
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "services/a/m.pkl", "team-a", inDays(30)))
	t.Chdir(filepath.Join(top, "services", "b"))
	code, out := runCLI(t, "ci", "..", "--plugins", r.plugins, "--sarif", "", "--exceptions", filepath.Join(top, ".cigua/exceptions.yaml"))
	if code != 1 || !strings.Contains(out, "services/b/m.pkl") {
		t.Errorf("ci .. from services/b: exit %d\n%s", code, out)
	}
}

// A scan outside any git work tree keeps the name relative to its root.
func TestNamesOutsideAGitWorkTreeStayRelativeToTheRoot(t *testing.T) {
	r := newGateRepo(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "m.pkl"), []byte(evilPickle), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "b.json")
	t.Chdir(t.TempDir())
	if code, o := runCLI(t, "baseline", dir, "--plugins", r.plugins, "-o", out); code != 0 {
		t.Fatalf("exit %d\n%s", code, o)
	}
	if got := baselinePaths(t, out); len(got) != 1 || got[0] != "m.pkl" {
		t.Errorf("outside a repository the baseline names %v, want m.pkl", got)
	}
}

// --new-since compares names made one way on both sides: one root, two roots
// and a file as the root.
func TestNewSinceRecognisesFindingsUnderTheRepositoryNames(t *testing.T) {
	r := twoServices(t)
	r.git("checkout", "-q", "-b", "change")
	r.write("README.md", "# edited\n")
	r.write("services/b/new.pkl", evilPickle2)
	r.commit("change")
	cases := []struct {
		name  string
		paths []string
		code  int
		want  []string
	}{
		{"one root", []string{"services/a"}, 0, []string{"services/a/m.pkl (pickle): existing at main"}},
		{"two roots", []string{"services/a", "services/b"}, 1, []string{"services/a/m.pkl (pickle): existing at main", "services/b/m.pkl (pickle): existing at main", "services/b/new.pkl"}},
		{"a file", []string{"services/a/m.pkl"}, 0, []string{"services/a/m.pkl (pickle): existing at main"}},
		{"the top", []string{"."}, 1, []string{"services/a/m.pkl (pickle): existing at main", "services/b/new.pkl"}},
	}
	for _, c := range cases {
		args := append(append([]string{"ci"}, c.paths...), "--plugins", r.plugins, "--sarif", "", "--new-since", "main")
		code, out := runCLI(t, args...)
		if code != c.code {
			t.Errorf("%s: exit %d, want %d\n%s", c.name, code, c.code, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q\n%s", c.name, w, out)
			}
		}
	}
	// From a subfolder, the same files are the same findings.
	t.Chdir(filepath.Join(r.dir, "services", "a"))
	if code, out := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", "", "--new-since", "main"); code != 0 || !strings.Contains(out, "m.pkl (pickle) [path services/a/m.pkl]: existing at main") {
		t.Errorf("from services/a: exit %d\n%s", code, out)
	}
	if code, out := runCLI(t, "ci", "m.pkl", "--plugins", r.plugins, "--sarif", "", "--new-since", "main"); code != 0 || !strings.Contains(out, "existing at main") {
		t.Errorf("a file from services/a: exit %d\n%s", code, out)
	}
	// An exception written for the base's services/a does not pass a new file
	// of services/b: under --new-since it is the base's own.
	t.Chdir(r.dir)
	r.git("checkout", "-q", "main")
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "services/a/m.pkl", "team-a", inDays(30)))
	r.commit("exception on main")
	r.git("checkout", "-q", "change")
	r.git("rebase", "-q", "main")
	r.write("services/b/m.pkl", evilPickle2)
	r.commit("swap")
	code, out := runCLI(t, "ci", "services/a", "services/b", "--plugins", r.plugins, "--sarif", "", "--new-since", "main", "--exceptions", ".cigua/exceptions.yaml")
	if code != 1 || !strings.Contains(out, "services/b/new.pkl") {
		t.Errorf("exception of the base: exit %d\n%s", code, out)
	}
}

// A change that lays out a scanned folder as a bare repository, where git
// refuses to run, does not get its files named relative to that folder: a
// copy of services/b/m.pkl under services/a/services/b is not taken for the
// file that the base's exception and baseline accept.
func TestAFolderLaidOutAsABareRepositoryKeepsItsNames(t *testing.T) {
	r := twoServices(t)
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "services/b/m.pkl", "team-b", inDays(30)))
	if code, out := runCLI(t, "baseline", "services/b", "--plugins", r.plugins, "-o", ".cigua/baseline.json"); code != 0 {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	r.commit("accept services/b")
	r.write("services/a/HEAD", "ref: refs/heads/main\n")
	r.write("services/a/objects/info/.keep", "")
	r.write("services/a/refs/heads/.keep", "")
	r.write("services/a/services/b/m.pkl", evilPickle)
	r.commit("the change")
	for _, gate := range [][]string{
		{"--exceptions", ".cigua/exceptions.yaml"},
		{"--baseline", ".cigua/baseline.json"},
	} {
		for _, rev := range [][]string{nil, {"--inputs-from", "HEAD~1"}, {"--new-since", "HEAD~1"}} {
			args := append([]string{"ci", "services/a", "--plugins", r.plugins, "--sarif", ""}, append(gate, rev...)...)
			code, out := runCLI(t, args...)
			_, reasons, _ := strings.Cut(out, "RESULT: FAIL")
			if code != 1 || strings.Contains(out, "[path services/b/m.pkl]") || !strings.Contains(reasons, "CG-SC-001 at services/a/services/b/m.pkl (pickle)") {
				t.Errorf("%v: exit %d, want 1 on services/a/services/b/m.pkl\n%s", args[5:], code, out)
			}
		}
	}
}
