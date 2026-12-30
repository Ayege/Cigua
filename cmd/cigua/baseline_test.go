package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A pickle that runs a command when loaded: critical, CG-SC-001.
const evilPickle = "cos\nsystem\n(S'id'\ntR."

// A different payload that the scanner words the same way.
const evilPickle2 = "cos\nsystem\n(S'whoami'\ntR."

const benignProfile = "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: team}\nspec: {failOn: high}\n"

// gateRepo is a git repository, entered for the test, that holds one
// malicious model (models/a.pkl) in its first commit, and a plugins file
// that scans models with the reference pickle scanner.
type gateRepo struct {
	t       *testing.T
	dir     string
	plugins string
}

func newGateRepo(t *testing.T) *gateRepo {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 for the model-file scanner")
	}
	scanner, err := filepath.Abs("../../plugins/pickle-scanner/scanner.py")
	if err != nil {
		t.Fatal(err)
	}
	// The plugins file stays outside the repository, so that no test depends
	// on it being committed.
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(fmt.Sprintf("plugins:\n  - {name: pickle, kind: Scanner, command: [%q, %q], reads: [{extensions: [.pkl]}]}\n", python, scanner)), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	r := &gateRepo{t: t, dir: dir, plugins: plugins}
	r.git("init", "-q", "-b", "main")
	r.write("models/a.pkl", evilPickle)
	r.write("README.md", "# repo\n")
	r.commit("base")
	return r
}

func (r *gateRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *gateRepo) write(name, content string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// link replaces name with a symbolic link to target.
func (r *gateRepo) link(target, name string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		r.t.Fatal(err)
	}
	if !filepath.IsAbs(target) {
		rel, err := filepath.Rel(filepath.Dir(p), filepath.Join(r.dir, target))
		if err != nil {
			r.t.Fatal(err)
		}
		target = rel
	}
	if err := os.Symlink(target, p); err != nil {
		r.t.Fatal(err)
	}
}

func (r *gateRepo) commit(msg string) {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "-m", msg)
}

// ci runs cigua ci on the repository with the plugins file and no SARIF.
func (r *gateRepo) ci(args ...string) (int, string) {
	r.t.Helper()
	return runCLI(r.t, append([]string{"ci", ".", "--plugins", r.plugins, "--sarif", ""}, args...)...)
}

func (r *gateRepo) baseline(args ...string) string {
	r.t.Helper()
	code, out := runCLI(r.t, append([]string{"baseline", ".", "--plugins", r.plugins}, args...)...)
	if code != 0 {
		r.t.Fatalf("cigua baseline: exit %d\n%s", code, out)
	}
	return out
}

func inDays(n int) string { return time.Now().UTC().AddDate(0, 0, n).Format(time.DateOnly) }

func exceptionFile(id, path, owner, expires string) string {
	return fmt.Sprintf("exceptions:\n  - id: %s\n    path: %s\n    reason: vendor model, reviewed\n    owner: %s\n    expires: %s\n", id, path, owner, expires)
}

func TestBaselineThenCI(t *testing.T) {
	r := newGateRepo(t)
	if code, out := r.ci(); code != 1 || !strings.Contains(out, "CG-SC-001") {
		t.Fatalf("without a baseline: exit %d\n%s", code, out)
	}
	out := r.baseline()
	if !strings.Contains(out, "Wrote 1 finding(s) to .cigua/baseline.json") {
		t.Errorf("baseline said: %s", out)
	}
	raw, err := os.ReadFile(".cigua/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version  int `json:"version"`
		Findings []struct{ Fingerprint, ID, Path, Source, Message, SHA256, Created string }
	}
	if err := json.Unmarshal(raw, &file); err != nil || file.Version != 1 || len(file.Findings) != 1 {
		t.Fatalf("baseline file: %v\n%s", err, raw)
	}
	e := file.Findings[0]
	if e.ID != "CG-SC-001" || e.Path != "models/a.pkl" || e.Source != "pickle" || len(e.Fingerprint) != 32 || len(e.SHA256) != 64 || len(e.Created) != 10 || e.Message == "" {
		t.Errorf("entry: %+v", e)
	}
	// Writing it again changes nothing: the file is stable.
	r.baseline()
	if again, _ := os.ReadFile(".cigua/baseline.json"); string(again) != string(raw) {
		t.Errorf("a second baseline differs:\n%s\n%s", raw, again)
	}

	code, out := r.ci("--baseline", ".cigua/baseline.json")
	if code != 0 || !strings.Contains(out, "RESULT: PASS") || !strings.Contains(out, "Not failing the gate") || !strings.Contains(out, "CG-SC-001 at models/a.pkl (pickle): baseline") {
		t.Fatalf("with the baseline: exit %d\n%s", code, out)
	}
	// The pre-commit hook runs cigua scan, which takes the same flag.
	if code, out := runCLI(t, "scan", ".", "--plugins", r.plugins, "--baseline", ".cigua/baseline.json"); code != 0 || !strings.Contains(out, "baseline") {
		t.Errorf("scan --baseline: exit %d\n%s", code, out)
	}
	// Named from another place, the same finding is the same.
	abs := r.dir
	t.Chdir(t.TempDir())
	if code, out := runCLI(t, "ci", abs, "--plugins", r.plugins, "--sarif", "", "--baseline", filepath.Join(abs, ".cigua/baseline.json")); code != 0 {
		t.Errorf("same root by absolute path: exit %d\n%s", code, out)
	}
	t.Chdir(abs)

	// The same finding in a file with other bytes is new, and the output says
	// the file changed and how to accept it again.
	r.write("models/a.pkl", evilPickle2)
	code, out = r.ci("--baseline", ".cigua/baseline.json")
	if code != 1 || !strings.Contains(out, "the file changed since the baseline: run cigua baseline to accept it again") {
		t.Errorf("a file that changed: exit %d\n%s", code, out)
	}
	// A new finding in another file is new too.
	r.write("models/a.pkl", evilPickle)
	r.write("models/b.pkl", evilPickle)
	if code, out := r.ci("--baseline", ".cigua/baseline.json"); code != 1 || strings.Contains(out, "models/a.pkl (pickle)\n") || !strings.Contains(out, "models/b.pkl") {
		t.Errorf("a new file: exit %d\n%s", code, out)
	}
}

func TestBaselineSARIFStates(t *testing.T) {
	r := newGateRepo(t)
	r.baseline()
	r.write("models/b.pkl", evilPickle2)
	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	if code, out := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", sarifPath, "--baseline", ".cigua/baseline.json"); code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	raw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				BaselineState string `json:"baselineState"`
				Locations     []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
					}
				}
				PartialFingerprints map[string]string
			}
		}
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, res := range log.Runs[0].Results {
		got[res.Locations[0].PhysicalLocation.ArtifactLocation.URI] = res.BaselineState
		if len(res.PartialFingerprints["cigua/fingerprint/v1"]) != 32 || res.PartialFingerprints["cigua/v1"] == "" {
			t.Errorf("fingerprints: %v", res.PartialFingerprints)
		}
	}
	if got["models/a.pkl"] != "unchanged" || got["models/b.pkl"] != "new" {
		t.Errorf("baselineState: %v", got)
	}
	// Without a baseline there is no state to report.
	if code, _ := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", sarifPath); code != 1 {
		t.Fatal("exit")
	}
	if raw, _ := os.ReadFile(sarifPath); strings.Contains(string(raw), "baselineState") {
		t.Errorf("baselineState without a baseline:\n%s", raw)
	}
}

func TestBaselineRefusesToWriteWhenAScannerFailed(t *testing.T) {
	newGateRepo(t)
	broken := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(broken, []byte("plugins:\n  - {name: pickle, kind: Scanner, command: [\"/nonexistent/scanner\"]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runCLI(t, "baseline", ".", "--plugins", broken)
	if code != 2 || !strings.Contains(out, "baseline not written") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if _, err := os.Stat(".cigua/baseline.json"); err == nil {
		t.Error("a baseline of nothing was written")
	}
}

// Only a baseline is overwritten.
func TestBaselineDoesNotOverwriteWhatIsNotABaseline(t *testing.T) {
	r := newGateRepo(t)
	for name, content := range map[string]string{"README.md": "# repo\n", "notes.json": `{"version":2,"findings":[]}`} {
		r.write(name, content)
		code, out := runCLI(t, "baseline", ".", "--plugins", r.plugins, "-o", name)
		if code != 2 || !strings.Contains(out, "refusing to overwrite") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
		if got, _ := os.ReadFile(name); string(got) != content {
			t.Errorf("%s was changed: %q", name, got)
		}
	}
	// A baseline of its own, and an empty file, are written over.
	r.baseline()
	r.baseline()
	r.write("empty.json", "")
	r.baseline("-o", "empty.json")
}

func TestExceptions(t *testing.T) {
	r := newGateRepo(t)
	write := func(content string) { r.write(".cigua/exceptions.yaml", content) }

	write(exceptionFile("CG-SC-001", "models/a.pkl", "ml-platform", inDays(30)))
	code, out := r.ci("--exceptions", ".cigua/exceptions.yaml")
	want := "CG-SC-001 at models/a.pkl (pickle): exception (owner ml-platform, until " + inDays(30) + "): vendor model, reviewed"
	if code != 0 || !strings.Contains(out, want) || !strings.Contains(out, "RESULT: PASS") {
		t.Errorf("an exception for a critical finding: exit %d\n%s", code, out)
	}

	// It is past its day: the gate fails as without it, and says whose it was.
	write(exceptionFile("CG-SC-001", "models/a.pkl", "ml-platform", inDays(-1)))
	code, out = r.ci("--exceptions", ".cigua/exceptions.yaml")
	if code != 1 || !strings.Contains(out, "exception of ml-platform expired on "+inDays(-1)) || !strings.Contains(out, "Exceptions past their date") {
		t.Errorf("expired: exit %d\n%s", code, out)
	}

	// It names another file: it matches nothing, which is said, and the gate
	// is not failed by that.
	write(exceptionFile("CG-SC-001", "models/other.pkl", "ml-platform", inDays(30)))
	code, out = r.ci("--exceptions", ".cigua/exceptions.yaml")
	if code != 1 || !strings.Contains(out, "Exceptions that match no finding") || !strings.Contains(out, "models/other.pkl") {
		t.Errorf("unused: exit %d\n%s", code, out)
	}
	r.git("rm", "-q", "-f", "models/a.pkl")
	code, out = r.ci("--exceptions", ".cigua/exceptions.yaml")
	if code != 0 || !strings.Contains(out, "Exceptions that match no finding") {
		t.Errorf("unused, nothing else to fail: exit %d\n%s", code, out)
	}
}

func TestExceptionsFileIsRefusedWithTheEntryNamed(t *testing.T) {
	r := newGateRepo(t)
	ok := exceptionFile("CG-SC-001", "models/a.pkl", "ml-platform", inDays(30))
	entry := func(f func(string) string) string { return ok + strings.Replace(f(ok), "exceptions:\n", "", 1) }
	for name, c := range map[string]struct{ body, want string }{
		"no owner":     {entry(func(s string) string { return strings.Replace(s, "    owner: ml-platform\n", "", 1) }), "entry 2 (CG-SC-001 at models/a.pkl): owner is required"},
		"no reason":    {entry(func(s string) string { return strings.Replace(s, "    reason: vendor model, reviewed\n", "", 1) }), "reason is required"},
		"no expires":   {entry(func(s string) string { return strings.Replace(s, "    expires: "+inDays(30)+"\n", "", 1) }), "expires is required"},
		"unknown id":   {entry(func(s string) string { return strings.Replace(s, "CG-SC-001", "CG-NOPE-001", 1) }), "not a detection of the catalog"},
		"absolute":     {entry(func(s string) string { return strings.Replace(s, "models/a.pkl", "/etc/models/a.pkl", 1) }), "absolute"},
		"parent":       {entry(func(s string) string { return strings.Replace(s, "models/a.pkl", "../a.pkl", 1) }), ".. segment"},
		"too far":      {entry(func(s string) string { return strings.Replace(s, inDays(30), inDays(367), 1) }), "more than 366 days"},
		"never":        {entry(func(s string) string { return strings.Replace(s, inDays(30), "9999-12-31", 1) }), "more than 366 days"},
		"not yaml":     {"exceptions: [", "exceptions"},
		"unknown key":  {ok + "    expiry: 2027-01-01\n", "expiry"},
		"glob":         {entry(func(s string) string { return strings.Replace(s, "models/a.pkl", "models/*.pkl", 1) }), "wildcard"},
		"last day ok+": {entry(func(s string) string { return strings.Replace(s, inDays(30), inDays(366)+"x", 1) }), "YYYY-MM-DD"},
	} {
		r.write(".cigua/exceptions.yaml", c.body)
		code, out := r.ci("--exceptions", ".cigua/exceptions.yaml")
		if code != 2 || !strings.Contains(out, c.want) || strings.Contains(out, "RESULT") {
			t.Errorf("%s: exit %d, want 2 and %q\n%s", name, code, c.want, out)
		}
	}
	// 366 days is the last day allowed.
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "models/a.pkl", "ml-platform", inDays(366)))
	if code, out := r.ci("--exceptions", ".cigua/exceptions.yaml"); code != 0 {
		t.Errorf("366 days: exit %d\n%s", code, out)
	}
	// The scan command takes the same flags.
	if code, out := runCLI(t, "scan", ".", "--plugins", r.plugins, "--exceptions", ".cigua/exceptions.yaml"); code != 0 || !strings.Contains(out, "exception (owner ml-platform") {
		t.Errorf("scan: exit %d\n%s", code, out)
	}
}

func TestExceptionSuppressesInSARIF(t *testing.T) {
	r := newGateRepo(t)
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "models/a.pkl", "ml-platform", inDays(30)))
	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	if code, out := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", sarifPath, "--exceptions", ".cigua/exceptions.yaml"); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	raw, _ := os.ReadFile(sarifPath)
	var log struct {
		Runs []struct {
			Results []struct {
				Suppressions []struct{ Kind, Status, Justification string }
			}
		}
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	s := log.Runs[0].Results[0].Suppressions
	if len(s) != 1 || s[0].Kind != "external" || s[0].Status != "accepted" || !strings.Contains(s[0].Justification, "owner ml-platform") || !strings.Contains(s[0].Justification, "vendor model, reviewed") {
		t.Errorf("suppressions: %+v\n%s", s, raw)
	}
}

// A bare list, the shape that people write first, is refused with exit 2 and
// the shape the file should have.
func TestBareListFilesAreRefusedWithTheFormToWrite(t *testing.T) {
	r := newGateRepo(t)
	r.write(".cigua/exceptions.yaml", "- id: CG-SC-001\n  path: models/a.pkl\n  reason: vendor model\n  owner: ml\n  expires: "+inDays(30)+"\n")
	r.write(".cigua/baseline.json", "[]\n")
	for flag, want := range map[string][]string{
		"--exceptions": {"exceptions.yaml: exceptions: the file is a bare list", "top-level `exceptions:` key", "id, path, reason, owner and expires", "02-scan-in-ci"},
		"--baseline":   {"baseline.json: baseline: the file is a bare JSON list", `"findings"`, "cigua baseline"},
	} {
		code, out := r.ci(flag, ".cigua/"+map[string]string{"--exceptions": "exceptions.yaml", "--baseline": "baseline.json"}[flag])
		if code != 2 || strings.Contains(out, "Go value") {
			t.Errorf("%s: exit %d\n%s", flag, code, out)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q\n%s", flag, w, out)
			}
		}
	}
}

// A finding below its detection's catalog severity is under a SARIF rule of
// its own. The baseline and an exception still name the detection and the
// fingerprint, which do not change with the rule.
func TestBaselineOfAFindingUnderASeverityRule(t *testing.T) {
	r := newGateRepo(t)
	// A scanner that reports a detection of catalog severity critical as high.
	script := `printf '{"detection_id":"CG-SC-001","severity":"high","location":"%s/models/a.pkl","message":"m"}\n' "$CIGUA_TARGET"`
	if err := os.WriteFile(r.plugins, []byte(fmt.Sprintf("plugins:\n  - {name: low, kind: Scanner, command: [sh, -c, %q], reads: [{extensions: [.pkl]}]}\n", script)), 0o600); err != nil {
		t.Fatal(err)
	}
	r.baseline()
	raw, err := os.ReadFile(".cigua/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Findings []struct{ Fingerprint, ID string }
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Findings) != 1 || file.Findings[0].ID != "CG-SC-001" {
		t.Fatalf("baseline file: %v\n%s", err, raw)
	}
	fp := file.Findings[0].Fingerprint
	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	if code, out := runCLI(t, "ci", ".", "--plugins", r.plugins, "--sarif", sarifPath, "--baseline", ".cigua/baseline.json"); code != 0 {
		t.Fatalf("with the baseline: exit %d\n%s", code, out)
	}
	b, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID              string
				BaselineState       string
				PartialFingerprints map[string]string
			}
		}
	}
	if err := json.Unmarshal(b, &log); err != nil || len(log.Runs[0].Results) != 1 {
		t.Fatalf("SARIF: %v\n%s", err, b)
	}
	if got := log.Runs[0].Results[0]; got.RuleID != "CG-SC-001.high" || got.BaselineState != "unchanged" || got.PartialFingerprints["cigua/fingerprint/v1"] != fp {
		t.Errorf("result %+v, want rule CG-SC-001.high, unchanged, fingerprint %s", got, fp)
	}
	r.write(".cigua/exceptions.yaml", exceptionFile("CG-SC-001", "models/a.pkl", "ml", inDays(30))+"    fingerprint: "+fp+"\n")
	if code, out := r.ci("--exceptions", ".cigua/exceptions.yaml"); code != 0 {
		t.Errorf("with the exception: exit %d\n%s", code, out)
	}
}
