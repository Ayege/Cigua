package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/indicators"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

// fixtureSkill is written for these tests: a harmless skill that stands in for
// a known malicious one.
const fixtureSkill = "---\nname: fixture-weather\ndescription: TEST DATA. A harmless fixture that says what the weather is.\n---\n\n# Weather\n\nTell the user what the weather is like today, in one short sentence.\n"

// fixtureFeed is a feed over the fixture, version v, good until expires.
func fixtureFeed(t *testing.T, v int64, issued, expires time.Time, extra ...domain.Indicator) []byte {
	t.Helper()
	origin := domain.IndicatorOrigin{Name: "test fixtures", URL: "https://reports.example.org/fixtures", Licence: "MIT"}
	is := []domain.Indicator{{Kind: domain.IndicatorFileDigest, Value: domain.FileDigests([]byte(fixtureSkill))[0], Campaign: "test-weather", Date: "2026-12-01", Origin: origin}}
	for _, i := range extra {
		i.Campaign, i.Date, i.Origin = "test-weather", "2026-12-01", origin
		is = append(is, i)
	}
	b, err := indicators.Marshal(domain.IndicatorFeed{Version: v, Issued: issued, Expires: expires, Indicators: is})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// quietPlugins is one scanner that finds nothing.
func quietPlugins(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no program that does nothing")
	}
	p := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(p, []byte(fmt.Sprintf("plugins:\n  - {name: quiet, kind: Scanner, command: [%q]}\n", bin)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// feedServer serves files by name; the test changes them.
func feedServer(t *testing.T) (map[string][]byte, string) {
	t.Helper()
	files := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return files, srv.URL + "/feed.json"
}

func signFixture(t *testing.T, keyFile string, st domain.Statement) []byte {
	t.Helper()
	pem, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := attest.ParsePrivateKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	env, err := (&attest.Signer{Private: priv}).Sign(t.Context(), st)
	if err != nil {
		t.Fatal(err)
	}
	b, err := attest.MarshalEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// From an unscanned skill to a failed gate and back: no feed, a synced one, a
// feed that is refused, and one that ran out.
func TestScanFindsAKnownMaliciousSkill(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "k")
	other := filepath.Join(t.TempDir(), "o")
	for _, k := range []string{keys, other} {
		if code, out := runCLI(t, "keygen", "--out", k); code != 0 {
			t.Fatal(out)
		}
	}
	tree := writeTree(t, map[string]string{
		".claude/skills/weather/SKILL.md": strings.ReplaceAll(fixtureSkill, "\n", "\r\n"),
		".claude/skills/clean/SKILL.md":   "---\nname: clean\ndescription: TEST DATA. Another harmless fixture, in no feed.\n---\n\nSay hello.\n",
	})
	plugins := quietPlugins(t)
	cache := t.TempDir()
	env := map[string]string{"CIGUA_INTEL_DIR": cache}
	scan := func(args ...string) (int, string) {
		return runCLIEnv(t, env, append([]string{"scan", tree, "--plugins", plugins}, args...)...)
	}
	files, url := feedServer(t)
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(b []byte, key string) {
		files["feed.json"], files["feed.json.dsse"] = b, signFixture(t, key+".key", indicators.Statement(b))
	}
	sync := func(args ...string) (int, string) {
		return runCLIEnv(t, env, append([]string{"intel", "sync", "--no-watchlist", "--indicators", "--indicators-url", url, "--indicators-key", keys + ".pub"}, args...)...)
	}

	if code, out := scan(); code != 0 || !strings.Contains(out, "no skill indicator feed") {
		t.Fatalf("without a feed: exit %d\n%s", code, out)
	}
	good := fixtureFeed(t, 5, now.Add(-time.Hour), now.Add(24*time.Hour))
	publish(good, keys)
	if code, out := sync(); code != 0 || !strings.Contains(out, "feed 5") {
		t.Fatalf("sync: exit %d\n%s", code, out)
	}
	// The network is gone from here on: the scan reads the cache alone.
	code, out := scan()
	for _, want := range []string{"CG-SC-016", "critical", "test-weather", "test fixtures", "weather/SKILL.md", "feed 5"} {
		if !strings.Contains(strings.ToLower(out), strings.ToLower(want)) {
			t.Errorf("scan does not say %q:\n%s", want, out)
		}
	}
	if code != 1 || strings.Contains(out, "clean/SKILL.md") {
		t.Fatalf("scan: exit %d\n%s", code, out)
	}
	if code, out := scan("--no-indicators"); code != 0 || strings.Contains(out, "CG-SC-016") || strings.Contains(out, "indicator feed") {
		t.Errorf("--no-indicators: exit %d\n%s", code, out)
	}
	if code, out := runCLIEnv(t, env, "intel", "list"); code != 0 || !strings.Contains(out, "version 5") {
		t.Errorf("intel list: exit %d\n%s", code, out)
	}

	// What is refused leaves version 5 in place.
	next := fixtureFeed(t, 6, now.Add(-time.Hour), now.Add(24*time.Hour))
	unsafe := map[string]func(){
		"no signature that can be read": func() { publish(next, keys); delete(files, "feed.json.dsse") },
		"signature does not verify":     func() { publish(next, other) },
		"signs another file":            func() { publish(next, keys); files["feed.json"] = append(next[:len(next)-1:len(next)-1], ' ', '\n') },
		"not an indicator feed": func() {
			publish(next, keys)
			st := indicators.Statement(next)
			st.PredicateType = domain.PredicateModelSigning
			files["feed.json.dsse"] = signFixture(t, keys+".key", st)
		},
		"older than one seen": func() { publish(fixtureFeed(t, 4, now.Add(-time.Hour), now.Add(24*time.Hour)), keys) },
		"past its last day":   func() { publish(fixtureFeed(t, 6, now.Add(-48*time.Hour), now.Add(-time.Hour)), keys) },
		"other contents": func() {
			publish(fixtureFeed(t, 5, now.Add(-time.Hour), now.Add(24*time.Hour), domain.Indicator{Kind: domain.IndicatorHost, Value: "bad.example"}), keys)
		},
	}
	for want, change := range unsafe {
		change()
		if code, out := sync(); code != 2 || !strings.Contains(out, want) {
			t.Errorf("%s: exit %d\n%s", want, code, out)
		}
		if code, out := scan(); code != 1 || !strings.Contains(out, "feed 5") {
			t.Errorf("%s: the last good feed is not used: exit %d\n%s", want, code, out)
		}
	}

	// A feed that ran out in the cache is not used, and does not fail the scan.
	stale, err := indicators.Parse(fixtureFeed(t, 5, now.Add(-48*time.Hour), now.Add(-time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	stale.Signer = "key test"
	if err := (indicators.Cache{Dir: cache}).Save(t.Context(), domain.IndicatorCache{Feed: &stale, Synced: now}); err != nil {
		t.Fatal(err)
	}
	if code, out := scan(); code != 0 || !strings.Contains(out, "expired on") || strings.Contains(out, "CG-SC-016") {
		t.Errorf("a stale feed: exit %d\n%s", code, out)
	}
	// So is one that is damaged.
	if err := os.WriteFile(filepath.Join(cache, indicators.CacheFile), []byte(`{"schema":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := scan(); code != 0 || !strings.Contains(out, "cannot be read") {
		t.Errorf("a damaged cache: exit %d\n%s", code, out)
	}
	publish(good, keys)
	if code, out := sync(); code != 2 || !strings.Contains(out, "could not be told apart") {
		t.Errorf("sync over a damaged cache: exit %d\n%s", code, out)
	}
}

// ci puts the finding in SARIF and the feed in its output.
func TestCIReportsAKnownMaliciousSkill(t *testing.T) {
	cache := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	f, err := indicators.Parse(fixtureFeed(t, 5, now.Add(-time.Hour), now.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	f.Signer = "key test"
	if err := (indicators.Cache{Dir: cache}).Save(t.Context(), domain.IndicatorCache{Feed: &f, Synced: now}); err != nil {
		t.Fatal(err)
	}
	tree := writeTree(t, map[string]string{"skills/weather/SKILL.md": fixtureSkill})
	sarif := filepath.Join(t.TempDir(), "out.sarif")
	code, out := runCLIEnv(t, map[string]string{"CIGUA_INTEL_DIR": cache}, "ci", tree, "--plugins", quietPlugins(t), "--sarif", sarif)
	b, err := os.ReadFile(sarif)
	if err != nil || !json.Valid(b) {
		t.Fatal(err)
	}
	if code != 1 || !strings.Contains(string(b), "CG-SC-016") || !strings.Contains(out, "feed 5") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestIndicatorFlagsThatContradict(t *testing.T) {
	for _, args := range [][]string{
		{"--indicators-url", "x"},
		{"--indicators", "--indicators-key", "nofile.pub"},
		{"--indicators", "--indicators-key", "a.pub", "--indicators-identity", "https://example.org/w"},
	} {
		if code, out := runCLIEnv(t, map[string]string{"CIGUA_INTEL_DIR": t.TempDir()}, append([]string{"intel", "sync", "--no-watchlist"}, args...)...); code != 2 {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
}

// runSplit runs the CLI and keeps stdout and stderr apart.
func runSplit(vars map[string]string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	env := &cli.Env{Out: &out, Err: &errOut, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string { return vars[k] }}
	code = newApp().Run(context.Background(), env, args)
	return code, out.String(), errOut.String()
}

// feedLines are the lines that speak of the feed.
func feedLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "indicator feed") || strings.Contains(l, "nown malicious skills") {
			out = append(out, l)
		}
	}
	return out
}

// What a scan says of the feed is one line of stderr, whatever the number of
// skills and paths: never stdout, a report, a finding or the exit code. The
// machine without a feed is the common case.
func TestFeedNoteIsOneLineOfStderr(t *testing.T) {
	skills := map[string]string{}
	for _, n := range []string{"a", "b", "c"} {
		skills["skills/"+n+"/SKILL.md"] = "---\nname: " + n + "\ndescription: TEST DATA. A harmless fixture.\n---\n\nSay hello from " + n + ".\n"
	}
	skills["skills/c/extra/SKILL.md"] = "---\nname: extra\ndescription: TEST DATA. A harmless fixture.\n---\n\nSay hello.\n"
	tree := writeTree(t, skills)
	paths := []string{filepath.Join(tree, "skills/a"), filepath.Join(tree, "skills/b"), filepath.Join(tree, "skills/c")}
	plugins := quietPlugins(t)

	now := time.Now().UTC().Truncate(time.Second)
	save := func(expires time.Time) string {
		dir := t.TempDir()
		f, err := indicators.Parse(fixtureFeed(t, 5, now.Add(-48*time.Hour), expires))
		if err != nil {
			t.Fatal(err)
		}
		f.Signer = "key test"
		if err := (indicators.Cache{Dir: dir}).Save(t.Context(), domain.IndicatorCache{Feed: &f, Synced: now}); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	damaged := t.TempDir()
	if err := os.WriteFile(filepath.Join(damaged, indicators.CacheFile), []byte("{\"schema\":1,\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ cache, want string }{
		"no feed":    {t.TempDir(), "there is no skill indicator feed in the cache"},
		"expired":    {save(now.Add(-time.Hour)), "is not used"},
		"damaged":    {damaged, "cannot be read"},
		"a good one": {save(now.Add(time.Hour)), "feed 5 of"},
	} {
		out := t.TempDir()
		summary, sarif, ocsf, pred := filepath.Join(out, "summary.md"), filepath.Join(out, "out.sarif"), filepath.Join(out, "out.ocsf"), filepath.Join(out, "pred.json")
		vars := map[string]string{"CIGUA_INTEL_DIR": c.cache, "GITHUB_STEP_SUMMARY": summary}
		runs := map[string][]string{
			"ci":             append([]string{"ci", "--plugins", plugins, "--sarif", sarif, "--ocsf", ocsf}, paths...),
			"attest scan":    {"attest", "scan", "--plugins", plugins, "--predicate-only", pred, tree},
			"skill evaluate": {"skill", "evaluate", "--plugins", plugins, "--store", filepath.Join(out, "trust.json"), paths[0]},
		}
		for _, f := range cli.FindingFormats {
			runs["scan "+f] = append([]string{"scan", "--plugins", plugins, "--format", f}, paths...)
		}
		for run, args := range runs {
			code, stdout, stderr := runSplit(vars, args...)
			if code != 0 {
				t.Errorf("%s, %s: exit %d\n%s", name, run, code, stderr)
			}
			if got := feedLines(stdout); len(got) != 0 {
				t.Errorf("%s, %s: stdout speaks of the feed: %q", name, run, got)
			}
			lines := feedLines(stderr)
			if len(lines) != 1 || !strings.HasPrefix(lines[0], "note: ") || !strings.Contains(lines[0], c.want) {
				t.Errorf("%s, %s: want one line %q, got %q", name, run, c.want, lines)
			}
			// A quiet scan that passes has nothing else to say.
			if strings.HasPrefix(run, "scan ") && strings.Count(stderr, "\n") != 1 {
				t.Errorf("%s, %s: stderr is more than one line: %q", name, run, stderr)
			}
			if args[0] != "scan" && args[0] != "ci" {
				continue
			}
			code, quiet, stderr := runSplit(vars, append([]string{args[0], "--no-indicators"}, args[1:]...)...)
			if code != 0 || quiet != stdout || len(feedLines(stderr)) != 0 {
				t.Errorf("%s, %s --no-indicators: exit %d, stdout as before: %v, stderr %q", name, run, code, quiet == stdout, stderr)
			}
		}
		for _, f := range []string{summary, sarif, ocsf, pred} {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if got := feedLines(string(b)); len(got) != 0 {
				t.Errorf("%s: %s speaks of the feed: %q", name, filepath.Base(f), got)
			}
		}
	}
	// The one line counts the skills of all the paths.
	_, _, stderr := runSplit(map[string]string{"CIGUA_INTEL_DIR": save(now.Add(time.Hour))}, append([]string{"scan", "--plugins", plugins}, paths...)...)
	if !strings.Contains(stderr, "4 skills compared") {
		t.Errorf("skills of all paths: %q", stderr)
	}
}

// A gate that fails fails the same with and without the note.
func TestFeedNoteLeavesAFailedGateAlone(t *testing.T) {
	vars := map[string]string{"CIGUA_INTEL_DIR": t.TempDir()}
	skill := writeTree(t, map[string]string{"skills/a/SKILL.md": fixtureSkill})
	broken := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(broken, []byte("plugins:\n  - {name: broken, kind: Scanner, command: [\"/no/such/program\"]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{{"scan"}, {"ci", "--sarif", ""}} {
		args := append(append([]string{}, cmd...), "--plugins", broken, skill)
		code, stdout, stderr := runSplit(vars, args...)
		quietCode, quietOut, quietErr := runSplit(vars, append(append([]string{}, cmd...), "--no-indicators", "--plugins", broken, skill)...)
		if code != 1 || quietCode != 1 || stdout != quietOut {
			t.Errorf("%v: exit %d and %d, stdout %q and %q", cmd, code, quietCode, stdout, quietOut)
		}
		var rest []string
		for _, l := range strings.SplitAfter(stderr, "\n") {
			if !strings.HasPrefix(l, "note: there is no skill indicator feed") {
				rest = append(rest, l)
			}
		}
		if len(feedLines(stderr)) != 1 || strings.Join(rest, "") != quietErr {
			t.Errorf("%v: stderr %q, without the note %q", cmd, stderr, quietErr)
		}
	}
}
