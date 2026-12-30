package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
)

func initRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	return initRunAs(t, "0.1.0", args...)
}

// initRunAs is initRun by a build of the given version.
func initRunAs(t *testing.T, version string, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := &cli.Env{Out: &out, Err: &errOut, Version: version, Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	code := newApp().Run(context.Background(), env, append([]string{"init"}, args...))
	return code, out.String() + errOut.String()
}

const sha = "0123456789abcdef0123456789abcdef01234567"

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInitWritesTheProfileAndTheWorkflow(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	code, out := initRun(t, "--action-ref", sha)
	if code != 0 || !strings.Contains(out, "wrote .cigua/profile.yaml") || !strings.Contains(out, "wrote .github/workflows/cigua.yml") || !strings.Contains(out, "Next: cigua scan") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	w := read(t, filepath.Join(dir, ".github/workflows/cigua.yml"))
	for _, want := range []string{"Ayege/Cigua/actions/scan@" + sha + " # v0.1.0", "permissions: {}", "contents: read", "security-events: write", "persist-credentials: false", "profile: .cigua/profile.yaml"} {
		if !strings.Contains(w, want) {
			t.Errorf("workflow lacks %q:\n%s", want, w)
		}
	}
	// Without the token in the checkout, the Action cannot fetch a pull
	// request's base commit (inputs-from-base) in a private repository: the
	// checkout must already hold it.
	if !regexp.MustCompile(`with: \{persist-credentials: false, fetch-depth: 0\}`).MatchString(w) {
		t.Errorf("the checkout keeps no token but does not fetch the history:\n%s", w)
	}
	if strings.Contains(w, "write-all") || strings.Contains(w, "{{") {
		t.Errorf("workflow:\n%s", w)
	}
	if _, err := os.Stat(filepath.Join(dir, ".cigua/profile.yaml")); err != nil {
		t.Error(err)
	}
}

// The starter profile is an existing example, which loads as a SecurityProfile
// and gates a scan; the workflow's checkout is the commit the repository's
// own workflows use.
func TestInitTemplatesAreTheExamples(t *testing.T) {
	for _, name := range []string{"default", "strict"} {
		tpl, err := initTemplates.ReadFile("templates/init/profile-" + name + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		ex := read(t, filepath.Join("..", "..", "examples", "profiles", name+".yaml"))
		if !strings.HasSuffix(string(tpl), ex) {
			t.Errorf("profile-%s.yaml is not examples/profiles/%s.yaml under a comment", name, name)
		}
		p := filepath.Join(t.TempDir(), "p.yaml")
		if err := os.WriteFile(p, tpl, 0o600); err != nil {
			t.Fatal(err)
		}
		prof, err := cli.LoadProfile(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// What a jailbreak does in a guard is the operator's choice (ADR-0088):
		// the file states it, and the default one explains both values.
		if prof.Injection.UserPrompts == "" {
			t.Errorf("%s: injection.userPrompts is not set", name)
		}
		if name == "default" {
			for _, want := range []string{"# trusted:", "# untrusted:", "userPrompts: trusted"} {
				if !strings.Contains(ex, want) {
					t.Errorf("%s: no %q", name, want)
				}
			}
		}
	}
	w, _ := initTemplates.ReadFile("templates/init/workflow.yml")
	pin := regexp.MustCompile(`actions/checkout@[0-9a-f]{40} # v[0-9.]+`).Find(w)
	if pin == nil {
		t.Fatal("the workflow's checkout is not pinned to a commit")
	}
	if !strings.Contains(read(t, filepath.Join("..", "..", ".github", "workflows", "release.yml")), string(pin)) {
		t.Errorf("%s is not the checkout pin of the repository's own workflows", pin)
	}
}

func TestInitNeverOverwritesWithoutForce(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, ".cigua"), 0o750); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(dir, ".cigua/profile.yaml")
	if err := os.WriteFile(mine, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := initRun(t, "--action-ref", sha)
	if code != 0 || !strings.Contains(out, "kept  .cigua/profile.yaml") || !strings.Contains(out, "wrote .github/workflows/cigua.yml") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if read(t, mine) != "mine\n" {
		t.Error("an existing profile was overwritten")
	}
	code, out = initRun(t, "--action-ref", sha)
	if code != 0 || !strings.Contains(out, "Nothing written") || strings.Contains(out, "pin the Action") {
		t.Errorf("second run: exit %d\n%s", code, out)
	}
	if code, _ := initRun(t, "--action-ref", sha, "--force"); code != 0 || read(t, mine) == "mine\n" {
		t.Errorf("--force did not replace the profile (exit %d)", code)
	}
}

func TestInitDryRunWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	code, out := initRun(t, "--dry-run", "--profile", "strict")
	if code != 0 || !strings.Contains(out, "--- would write .cigua/profile.yaml") || !strings.Contains(out, "failOn: medium") || !strings.Contains(out, "Dry run: nothing was written") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("dry run wrote %v", entries)
	}
}

// A development build has no release commit to name: the workflow carries a
// placeholder, and the output says how to pin it. A tag or a short SHA is
// refused as the pin.
func TestInitDoesNotPinWhatItCannotName(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, bad := range []string{"main", "v0.1.0", "0123456", strings.ToUpper(sha), sha + "0"} {
		if code, out := initRun(t, "--action-ref", bad); code != 2 || !strings.Contains(out, "40-character") {
			t.Errorf("--action-ref %q: exit %d\n%s", bad, code, out)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a refused run wrote %v", entries)
	}
	code, out := initRun(t)
	if code != 0 || !strings.Contains(out, "pin the Action") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if w := read(t, filepath.Join(dir, ".github/workflows/cigua.yml")); !regexp.MustCompile(`scan@<commit-sha-of-[^>]*>`).MatchString(w) {
		t.Errorf("no placeholder:\n%s", w)
	}
	if code, _ := initRun(t, "--profile", "nope"); code != 2 {
		t.Errorf("an unknown profile: exit %d", code)
	}
}

// A development build pinned with --action-ref writes no version comment
// after the pin: Dependabot reads it as the tag of the commit, and the build
// has no release tag to name.
func TestInitWritesNoTagCommentForADevelopmentBuild(t *testing.T) {
	for _, version := range []string{"0.0.0-dev", "0.1.0-SNAPSHOT-abc1234"} {
		dir := t.TempDir()
		t.Chdir(dir)
		if code, out := initRunAs(t, version, "--action-ref", sha); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		w := read(t, filepath.Join(dir, ".github/workflows/cigua.yml"))
		if !regexp.MustCompile(`(?m)Ayege/Cigua/actions/scan@` + sha + `$`).MatchString(w) {
			t.Errorf("%s: the pin has a comment:\n%s", version, w)
		}
	}
}

// stamp gives the binary the git stamp Go writes at build time.
func stamp(t *testing.T, rev string, modified bool) {
	t.Helper()
	old := buildInfo
	t.Cleanup(func() { buildInfo = old })
	buildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: rev}, {Key: "vcs.modified", Value: strconv.FormatBool(modified)}}}, true
	}
}

// A release build of a clean tree pins the Action to the commit it was built
// from, with its tag as the comment. A modified tree, a development build and
// a stamp that is not a full commit are not a release commit: the workflow
// gets the placeholder and the output says how to pin it.
func TestInitPinsAReleaseBuildToItsOwnCommit(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	stamp(t, sha, false)
	code, out := initRunAs(t, "0.1.0")
	w := read(t, filepath.Join(dir, ".github/workflows/cigua.yml"))
	if code != 0 || strings.Contains(out, "pin the Action") || !strings.Contains(w, "Ayege/Cigua/actions/scan@"+sha+" # v0.1.0\n") {
		t.Errorf("exit %d\n%s\n%s", code, out, w)
	}
	for _, tc := range []struct {
		version, rev string
		modified     bool
	}{
		{"0.1.0", sha, true},
		{"0.0.0-dev", sha, false},
		{"0.1.0-SNAPSHOT-0123456", sha, false},
		{"0.1.0", sha[:12], false},
		{"0.1.0", "", false},
	} {
		dir := t.TempDir()
		t.Chdir(dir)
		stamp(t, tc.rev, tc.modified)
		code, out := initRunAs(t, tc.version)
		w := read(t, filepath.Join(dir, ".github/workflows/cigua.yml"))
		if code != 0 || !strings.Contains(out, "pin the Action") || strings.Contains(w, "@"+sha) || !strings.Contains(w, "scan@<commit-sha-of-") {
			t.Errorf("%+v: exit %d\n%s\n%s", tc, code, out, w)
		}
	}
}

// A .github that is a file is refused before the profile is written.
func TestInitChecksEveryFolderBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, ".github"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := initRun(t, "--action-ref", sha); code != 2 || !strings.Contains(out, ".github is not a folder") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".cigua")); err == nil {
		t.Error("a refused run wrote the profile")
	}
}

// A .github or .cigua that is a link out of the repository is not written through,
// and a link at the file's path is replaced, not followed.
func TestInitDoesNotWriteThroughLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir, outside := t.TempDir(), t.TempDir()
	t.Chdir(dir)
	if err := os.Symlink(outside, filepath.Join(dir, ".github")); err != nil {
		t.Fatal(err)
	}
	code, out := initRun(t, "--action-ref", sha, "--force")
	if code != 2 || !strings.Contains(out, "outside the repository") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("wrote through the link: %v", entries)
	}
	// Everything is checked before anything is written: the refused workflow
	// leaves no profile behind, and a dry run says it would refuse.
	if _, err := os.Lstat(filepath.Join(dir, ".cigua")); err == nil {
		t.Error("a refused run wrote the profile")
	}
	if code, out := initRun(t, "--action-ref", sha, "--dry-run"); code != 2 || !strings.Contains(out, "outside the repository") || strings.Contains(out, "would write") {
		t.Errorf("dry run: exit %d\n%s", code, out)
	}
	// A .cigua that is a link out is refused the same way, with or without
	// the workflow.
	if err := os.Remove(filepath.Join(dir, ".github")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ".cigua")); err != nil {
		t.Fatal(err)
	}
	if code, out := initRun(t, "--action-ref", sha); code != 2 || !strings.Contains(out, "outside the repository") {
		t.Errorf(".cigua link: exit %d\n%s", code, out)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".github")); err == nil {
		t.Error("a refused run wrote the workflow")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("wrote through the link: %v", entries)
	}
	if err := os.Remove(filepath.Join(dir, ".cigua")); err != nil {
		t.Fatal(err)
	}
	// A link at the profile's path is replaced, not followed.
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".cigua"), 0o750); err != nil {
		t.Fatal(err)
	}
	prof := filepath.Join(dir, ".cigua/profile.yaml")
	if err := os.Symlink(victim, prof); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--no-workflow"}, {"--no-workflow", "--force"}} {
		initRun(t, args...)
		if read(t, victim) != "keep\n" {
			t.Errorf("%v wrote through a link at the file", args)
		}
	}
}
