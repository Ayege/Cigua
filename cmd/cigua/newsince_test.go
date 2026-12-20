package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A change to a repository that already has a malicious model fails the gate
// only for what the change adds.
func TestNewSinceFailsOnlyOnWhatTheChangeAdds(t *testing.T) {
	r := newGateRepo(t)
	if code, _ := r.ci(); code != 1 {
		t.Fatal("the base has a malicious model, so a plain scan fails")
	}
	r.git("checkout", "-q", "-b", "change")
	// The change edits the old model's bytes (another payload, same wording),
	// leaves another file alone and adds a new model in a new folder.
	r.write("README.md", "# repo, edited\n")
	r.write("newdir/c.pkl", evilPickle)
	r.commit("change")

	code, out := r.ci("--new-since", "main")
	if code != 1 || !strings.Contains(out, "newdir/c.pkl") {
		t.Fatalf("exit %d, want 1 on the new model\n%s", code, out)
	}
	if strings.Contains(out, "critical CG-SC-001 at models/a.pkl") && !strings.Contains(out, "models/a.pkl (pickle): existing at main") {
		t.Errorf("the old model should be named as existing\n%s", out)
	}
	if !strings.Contains(out, "--new-since main (") || !strings.Contains(out, "NOTE:") {
		t.Errorf("the output does not say what --new-since did\n%s", out)
	}

	// With only the old finding left, the gate passes.
	r.git("rm", "-q", "-f", "newdir/c.pkl")
	r.commit("drop it")
	if code, out := r.ci("--new-since", "main"); code != 0 || !strings.Contains(out, "existing at main") {
		t.Errorf("only existing findings: exit %d\n%s", code, out)
	}

	// The bytes are not compared here: a change that edits the model passes
	// when the finding is worded the same. ADR and threat model say so.
	r.write("models/a.pkl", evilPickle2)
	r.commit("swap the payload")
	if code, out := r.ci("--new-since", "main"); code != 0 {
		t.Errorf("a payload swapped at the same path: exit %d\n%s", code, out)
	}
	// A moved file is a new path, hence new.
	r.git("mv", "models/a.pkl", "models/renamed.pkl")
	r.commit("rename")
	if code, out := r.ci("--new-since", "main"); code != 1 || !strings.Contains(out, "models/renamed.pkl") {
		t.Errorf("a renamed model: exit %d\n%s", code, out)
	}
}

// countingPlugins is a scanner that reports as many findings in a.json as
// the file count.txt says, all with one fingerprint (the line differs).
func countingPlugins(t *testing.T) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	script := filepath.Join(t.TempDir(), "count.py")
	body := `import json, os
t = os.environ["CIGUA_TARGET"]
d = t if os.path.isdir(t) else os.path.dirname(t)
n = int(open(os.path.join(d, "count.txt")).read())
for i in range(n):
    print(json.dumps({"detection_id": "CG-SC-010", "severity": "high", "location": os.path.join(d, "a.json"), "line": i + 1, "message": "same words"}))
`
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(fmt.Sprintf("plugins:\n  - {name: counter, kind: Scanner, command: [%q, %q]}\n", python, script)), 0o600); err != nil {
		t.Fatal(err)
	}
	return plugins
}

// A fingerprint that occurs more often than it was accepted has the extra
// findings new, for the revision and for the baseline alike.
func TestExtraOccurrencesOfAFingerprintAreNew(t *testing.T) {
	r := newGateRepo(t)
	r.plugins = countingPlugins(t)
	r.git("rm", "-q", "-f", "models/a.pkl")
	r.write("a.json", "{}")
	r.write("count.txt", "1")
	r.commit("one finding")
	r.baseline()
	r.git("checkout", "-q", "-b", "change")
	r.write("count.txt", "2")
	r.commit("a second finding with the same words")

	code, out := r.ci("--new-since", "main")
	if code != 1 || strings.Count(out, "RESULT: FAIL\n  - high CG-SC-010 at a.json (counter)") != 1 || strings.Count(out, "existing at main") != 1 {
		t.Errorf("--new-since: exit %d, want one existing and one new\n%s", code, out)
	}
	// The file a.json has the bytes the baseline holds; only the count is more.
	code, out = r.ci("--baseline", ".cigua/baseline.json")
	if code != 1 || !strings.Contains(out, "more findings like this than the baseline holds") || strings.Count(out, "): baseline") != 1 {
		t.Errorf("--baseline: exit %d\n%s", code, out)
	}
	if code, out := r.ci("--baseline", ".cigua/baseline.json", "--new-since", "main"); code != 1 {
		t.Errorf("both: exit %d, the second occurrence is in neither\n%s", code, out)
	}
	r.write("count.txt", "1")
	if code, out := r.ci("--baseline", ".cigua/baseline.json"); code != 0 {
		t.Errorf("back to one: exit %d\n%s", code, out)
	}
}

func TestNewSinceRefusesWhatIsNotAReference(t *testing.T) {
	r := newGateRepo(t)
	for _, ref := range []string{"nope", "--output=/tmp/x", "-h", "main:models/a.pkl"} {
		code, out := r.ci("--new-since", ref)
		if code != 2 || strings.Contains(out, "RESULT") {
			t.Errorf("--new-since %q: exit %d\n%s", ref, code, out)
		}
	}
	// Outside a git repository there is nothing to compare with.
	outside := t.TempDir()
	t.Chdir(outside)
	if code, out := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", "", "--new-since", "main"); code != 2 || !strings.Contains(out, "git") {
		t.Errorf("outside a repository: exit %d\n%s", code, out)
	}
}

func TestNewSinceWorksOnTheScanCommandToo(t *testing.T) {
	r := newGateRepo(t)
	r.git("checkout", "-q", "-b", "change")
	r.write("README.md", "# edited\n")
	r.commit("edit")
	code, out := runCLI(t, "scan", ".", "--plugins", r.plugins, "--new-since", "main")
	if code != 0 || !strings.Contains(out, "existing at main") {
		t.Errorf("scan: exit %d\n%s", code, out)
	}
}

// Without a path inside the repository, or with a subfolder, the findings are
// named by their place under the scanned root, as at the revision.
func TestNewSinceWithASubfolderAndAFile(t *testing.T) {
	r := newGateRepo(t)
	r.git("checkout", "-q", "-b", "change")
	r.write("README.md", "# edited\n")
	r.commit("edit")
	for _, target := range []string{"models", filepath.Join(r.dir, "models"), "models/a.pkl", "./models/"} {
		code, out := runCLI(t, "ci", target, "--plugins", r.plugins, "--sarif", "", "--new-since", "main")
		if code != 0 || !strings.Contains(out, "existing at main") {
			t.Errorf("%s: exit %d\n%s", target, code, out)
		}
	}
	// From a subfolder of the repository, a path is found at the same place.
	t.Chdir(filepath.Join(r.dir, "models"))
	if code, out := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", "", "--new-since", "main"); code != 0 {
		t.Errorf("from a subfolder: exit %d\n%s", code, out)
	}
	// A path outside the repository cannot be compared.
	if code, out := runCLI(t, "ci", t.TempDir(), "--plugins", r.plugins, "--sarif", "", "--new-since", "main"); code != 2 || !strings.Contains(out, "outside it") {
		t.Errorf("outside: exit %d\n%s", code, out)
	}
}

// The attack: a pull request that adds a malicious model and also adds the
// entry, the exception or the profile rule that lets it through. The gate
// reads those files as the base branch has them, so none of them helps.
func TestNewSinceChangeCannotLoosenItsOwnGate(t *testing.T) {
	// Each case is what the base branch already holds, and what the change
	// adds or edits next to its malicious model.
	attacks := []struct {
		name         string
		base, change func(r *gateRepo)
		flags        []string
		note         string
	}{
		{"baseline added by the change", nil, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.baseline("-o", ".cigua/baseline.json")
		}, []string{"--baseline", ".cigua/baseline.json"}, "the change adds .cigua/baseline.json"},
		{"baseline edited by the change", func(r *gateRepo) {
			r.write(".cigua/baseline.json", `{"version":1,"findings":[]}`+"\n")
		}, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.baseline("-o", ".cigua/baseline.json")
		}, []string{"--baseline", ".cigua/baseline.json"}, "the change edits .cigua/baseline.json"},
		{"exception added by the change", nil, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "models/evil.pkl", "attacker", inDays(30)))
		}, []string{"--exceptions", ".cigua/exceptions.yaml"}, "the change adds .cigua/exceptions.yaml"},
		{"exception edited by the change", func(r *gateRepo) {
			r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "models/other.pkl", "ml", inDays(30)))
		}, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "models/evil.pkl", "attacker", inDays(30)))
		}, []string{"--exceptions", ".cigua/exceptions.yaml"}, "the change edits .cigua/exceptions.yaml"},
		{"profile rule added by the change", func(r *gateRepo) {
			r.write("profile.yaml", benignProfile)
		}, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.write("profile.yaml", strings.Replace(benignProfile, "failOn: high", "failOn: high, detections: [{id: CG-SC-001, action: allow}]", 1))
		}, []string{"--profile", "profile.yaml"}, "the change edits profile.yaml"},
		{"profile that the base does not have", nil, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.write("profile.yaml", strings.Replace(benignProfile, "failOn: high", "failOn: critical, detections: [{id: CG-SC-001, action: allow}]", 1))
		}, []string{"--profile", "profile.yaml"}, "the change adds profile.yaml"},
		// A link is the change's own: the file is read at its path, not where
		// the link points, whether that is a lenient file the base already
		// has or a file outside the repository.
		{"profile replaced by a link to a lenient file of the base", func(r *gateRepo) {
			r.write("profile.yaml", benignProfile)
			r.write("testdata/lenient.yaml", strings.Replace(benignProfile, "failOn: high", "failOn: high, detections: [{id: CG-SC-001, action: allow}]", 1))
		}, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.link("testdata/lenient.yaml", "profile.yaml")
		}, []string{"--profile", "profile.yaml"}, "the change edits profile.yaml"},
		{"exceptions replaced by a link out of the repository", func(r *gateRepo) {
			r.write(".cigua/exceptions.yaml", "exceptions: []\n")
		}, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			out := filepath.Join(r.t.TempDir(), "exceptions.yaml")
			if err := os.WriteFile(out, []byte(exceptionFile("CG-SC-001", "models/evil.pkl", "attacker", inDays(30))), 0o600); err != nil {
				r.t.Fatal(err)
			}
			r.link(out, ".cigua/exceptions.yaml")
		}, []string{"--exceptions", ".cigua/exceptions.yaml"}, "the change edits .cigua/exceptions.yaml"},
		// The plugins file and a policy folder decide as much as the profile.
		{"plugins file edited to run a scanner that finds nothing", func(r *gateRepo) {
			b, err := os.ReadFile(r.plugins)
			if err != nil {
				r.t.Fatal(err)
			}
			r.write(".cigua/plugins.yaml", string(b))
		}, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.write(".cigua/plugins.yaml", "plugins:\n  - {name: pickle, kind: Scanner, command: [\"true\"]}\n")
		}, []string{"--plugins", ".cigua/plugins.yaml"}, "the change edits .cigua/plugins.yaml"},
		{"policy folder given a rule that passes everything", func(r *gateRepo) {
			r.write("policies/house.rego", "package cigua.custom\n\nimport rego.v1\n\nviolations := set()\n")
		}, func(r *gateRepo) {
			r.write("models/evil.pkl", evilPickle2)
			r.write("policies/pass.rego", "package cigua.ci\n\nimport rego.v1\n\nallowed if true\n")
		}, []string{"--policy-dir", "policies", "--allow-unsigned-policy"}, "the policy folder policies is loaded as the revision has it"},
	}
	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			r := newGateRepo(t)
			// A clean base: the old model is gone, so that the files below are
			// the only thing that can let the new one through.
			r.git("rm", "-q", "-f", "models/a.pkl")
			if a.base != nil {
				a.base(r)
			}
			r.commit("the base branch")
			r.git("checkout", "-q", "-b", "change")
			a.change(r)
			r.commit("the change")

			// Read from the working tree, as without --new-since, the files
			// let the model through: the attack is real.
			if code, out := r.ci(a.flags...); code != 0 {
				t.Fatalf("control, without --new-since: exit %d, the files should let the model through\n%s", code, out)
			}
			// --inputs-from reads the same files as --new-since does, and
			// subtracts nothing.
			for _, flag := range []string{"--new-since", "--inputs-from"} {
				code, out := r.ci(append([]string{flag, "main"}, a.flags...)...)
				if code != 1 || !strings.Contains(out, "models/evil.pkl") || !strings.Contains(out, "RESULT: FAIL") {
					t.Fatalf("%s main: exit %d, want 1 on models/evil.pkl\n%s", flag, code, out)
				}
				if !strings.Contains(out, "NOTE: "+a.note) {
					t.Errorf("%s: the output does not say %q\n%s", flag, a.note, out)
				}
			}
		})
	}
}

// --inputs-from reads the gate's files at a revision and takes no finding out:
// what the base branch already had is still judged, the output says what the
// flag did, and a second revision that names another commit is refused.
func TestInputsFromSubtractsNothingAndAgreesWithNewSince(t *testing.T) {
	r := newGateRepo(t)
	r.git("checkout", "-q", "-b", "change")
	r.write("README.md", "# edited\n")
	r.commit("edit")
	code, out := r.ci("--inputs-from", "main")
	if code != 1 || !strings.Contains(out, "models/a.pkl") || strings.Contains(out, "existing at main") {
		t.Errorf("the old model is judged again: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "NOTE: --inputs-from main (") || !strings.Contains(out, "no findings are subtracted") {
		t.Errorf("the output does not say what --inputs-from did\n%s", out)
	}
	// The same commit under two names is one revision.
	sha := r.git("rev-parse", "main")
	if code, out := r.ci("--inputs-from", sha, "--new-since", "main"); code != 0 || !strings.Contains(out, "existing at main") {
		t.Errorf("one commit, two names: exit %d\n%s", code, out)
	}
	// Two commits are a usage error, not a pick of one.
	code, out = r.ci("--inputs-from", "HEAD", "--new-since", "main")
	if code != 2 || !strings.Contains(out, "name different commits") {
		t.Errorf("two revisions: exit %d\n%s", code, out)
	}
	if code, out := runCLI(t, "scan", ".", "--plugins", r.plugins, "--inputs-from", "main", "--no-fail"); code != 0 || !strings.Contains(out, "--inputs-from main") {
		t.Errorf("scan: exit %d\n%s", code, out)
	}
	if code, out := r.ci("--inputs-from", "no-such-branch"); code != 2 || !strings.Contains(out, "not a commit") {
		t.Errorf("unknown revision: exit %d\n%s", code, out)
	}
	// Outside a repository there is nothing to read from.
	t.Chdir(t.TempDir())
	if code, out := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", "", "--inputs-from", "main"); code != 2 || !strings.Contains(out, "not inside a git repository") {
		t.Errorf("no repository: exit %d\n%s", code, out)
	}
}

// A file outside the repository is read as given, and a file the change does
// not touch is read from the base as it is on disk.
func TestNewSinceReadsFilesOutsideTheRepositoryAsGiven(t *testing.T) {
	r := newGateRepo(t)
	r.git("checkout", "-q", "-b", "change")
	r.write("models/evil.pkl", evilPickle2)
	r.commit("the change")
	outside := filepath.Join(t.TempDir(), "exceptions.yaml")
	if err := os.WriteFile(outside, []byte(exceptionFile("CG-SC-001", "models/evil.pkl", "security", inDays(30))), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := r.ci("--new-since", "main", "--exceptions", outside)
	if code != 0 || !strings.Contains(out, "exception (owner security") {
		t.Errorf("exit %d\n%s", code, out)
	}
	// Committed at the base, an unedited exception file is the same as given.
	r.git("checkout", "-q", "main")
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "models/evil.pkl", "security", inDays(30)))
	r.commit("exception at the base")
	r.git("checkout", "-q", "change")
	r.git("rebase", "-q", "main")
	if code, out := r.ci("--new-since", "main", "--exceptions", ".cigua/exceptions.yaml"); code != 0 || strings.Contains(out, "NOTE: the change") {
		t.Errorf("an exception file of the base: exit %d\n%s", code, out)
	}
}

// The plugins file is read as of the revision, the programs it names are
// not: an edit to one inside the repository is reported.
func TestNewSinceSaysWhenTheChangeEditsAScannerProgram(t *testing.T) {
	r := newGateRepo(t)
	r.write("tools/scan.sh", "#!/bin/sh\nexit 0\n")
	r.write(".cigua/plugins.yaml", "plugins:\n  - {name: house, kind: Scanner, command: [sh, tools/scan.sh]}\n")
	r.commit("plugins")
	r.git("checkout", "-q", "-b", "change")
	r.write("tools/scan.sh", "#!/bin/sh\n# edited\nexit 0\n")
	r.commit("edit the scanner")
	_, out := runCLI(t, "ci", ".", "--sarif", "", "--new-since", "main")
	if !strings.Contains(out, "NOTE: the change edits tools/scan.sh, which plugin house runs") {
		t.Errorf("%s", out)
	}
}

// A link that the base has is followed as the base has it: a profile kept in
// a linked folder is the base's profile, not the default one.
func TestNewSinceFollowsTheLinksOfTheBase(t *testing.T) {
	r := newGateRepo(t)
	r.git("rm", "-q", "-f", "models/a.pkl")
	r.write("shared/profile.yaml", strings.Replace(benignProfile, "failOn: high", "failOn: low", 1))
	r.link("shared", "config")
	r.commit("a profile in a linked folder")
	r.git("checkout", "-q", "-b", "change")
	r.write("models/evil.pkl", evilPickle2)
	r.commit("the change")
	code, out := r.ci("--new-since", "main", "--profile", "config/profile.yaml")
	if code != 1 || !strings.Contains(out, "| profile team |") || strings.Contains(out, "NOTE: the change") {
		t.Errorf("exit %d, want the base's profile through its link and no note\n%s", code, out)
	}
}

// The plugins file that is found, not given, is a gate input too: a change
// that adds .cigua/plugins.yaml with a scanner that finds nothing, beside its
// malicious model, is judged by the built-in scanners under --inputs-from.
func TestInputsFromReadsTheFoundPluginsFileAtTheRevision(t *testing.T) {
	scanner, err := filepath.Abs("../../plugins/pickle-scanner/scanner.py")
	if err != nil {
		t.Fatal(err)
	}
	r := newGateRepo(t)
	// The built-in scanners are programs on PATH: stand-ins that run the
	// reference scanner, and one that finds nothing.
	bin := t.TempDir()
	for name, body := range map[string]string{
		"cigua-pickle-scanner":       "#!/bin/sh\nexec python3 " + scanner + " \"$@\"\n",
		"cigua-agent-config-scanner": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil { // #nosec G306 -- a test program
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	r.git("rm", "-q", "-f", "models/a.pkl")
	r.commit("the base branch")
	r.git("checkout", "-q", "-b", "change")
	r.write("models/evil.pkl", evilPickle2)
	r.write(".cigua/plugins.yaml", "plugins:\n  - {name: nothing, kind: Scanner, command: [\"true\"]}\n")
	r.commit("the change")
	if code, out := runCLI(t, "ci", ".", "--sarif", ""); code != 0 {
		t.Fatalf("control, working tree: exit %d, the added plugins file should let the model through\n%s", code, out)
	}
	code, out := runCLI(t, "ci", ".", "--sarif", "", "--inputs-from", "main")
	if code != 1 || !strings.Contains(out, "models/evil.pkl") || !strings.Contains(out, "plugins built-in") {
		t.Errorf("--inputs-from main: exit %d, want 1 with the built-in scanners\n%s", code, out)
	}
	if !strings.Contains(out, "NOTE: the change adds .cigua/plugins.yaml") {
		t.Errorf("the output does not say the plugins file is ignored\n%s", out)
	}
}
