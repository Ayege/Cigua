package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/indicators"
	"github.com/ayege/cigua/core/domain"
)

// Everything here is written for the tests: harmless text that stands in for a
// known malicious skill, and for harmless ones.

func tool(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(t.Context(), args, &out, io.Discard)
	return out.String(), err
}

func put(t *testing.T, p, text string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// prose is a text of n words that no other seed shares a run of words with.
func prose(seed string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%s%d ", seed, i)
	}
	return b.String() + "\n"
}

func skill(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, text := range files {
		put(t, filepath.Join(dir, name), text)
	}
	return dir
}

func readFeed(t *testing.T, p string) domain.IndicatorFeed {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := indicators.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func kinds(f domain.IndicatorFeed) string {
	var ks []string
	for _, i := range f.Indicators {
		ks = append(ks, string(i.Kind))
	}
	return strings.Join(ks, " ")
}

const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func recordText(campaign, date, source, licence, kind, value string) string {
	b, err := json.Marshal(record{Campaign: campaign, Date: date, Source: recordSource{source, "https://reports.example.org/x", licence}, Indicators: []recordEntry{{kind, value}}})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestARecordBecomesASignedFeed(t *testing.T) {
	dir := t.TempDir()
	body := "---\nname: fixture\ndescription: TEST DATA\n---\n" + prose("fixture", 90)
	bad := skill(t, filepath.Join(dir, "bad"), map[string]string{
		"SKILL.md": body, "scripts/run.sh": "#!/bin/sh\n# test data, harmless\necho fixture\n", "genuine.md": prose("genuine", 90)})
	recs := filepath.Join(dir, "records")
	if err := os.Mkdir(recs, 0o750); err != nil {
		t.Fatal(err)
	}
	if out, err := tool(t, "record", "-campaign", "test-a", "-date", "2026-12-01", "-source", "example/skills at 0123abc", "-source-url", "https://github.com/example/skills",
		"-licence", computedHere, "-own", "SKILL.md", "-payload", "scripts/*.sh", "-o", filepath.Join(recs, "a.json"), bad); err != nil {
		t.Fatal(out, err)
	}
	b, err := os.ReadFile(filepath.Join(recs, "a.json"))
	if err != nil || strings.Contains(string(b), "fixture1") {
		t.Fatalf("the record holds text of the skill: %s %v", b, err)
	}
	put(t, filepath.Join(recs, "b.json"), recordText("test-b", "2026-12-02", "b", "MIT", "host", "hxxps://C2[.]Bad.example"))

	build := func(to string, extra ...string) (string, error) {
		return tool(t, append([]string{"build", "-records", recs, "-o", to, "-issued", "2026-12-29T10:11:12Z"}, extra...)...)
	}
	one, two := filepath.Join(dir, "one.json"), filepath.Join(dir, "two.json")
	for _, p := range []string{one, two} {
		if out, err := build(p); err != nil {
			t.Fatal(out, err)
		}
	}
	x, _ := os.ReadFile(one)
	y, _ := os.ReadFile(two)
	if len(x) == 0 || !bytes.Equal(x, y) {
		t.Error("the same records give two feeds")
	}
	f := readFeed(t, one)
	if want := "skill-digest file-digest file-digest near-copy host"; kinds(f) != want {
		t.Errorf("%s, want %s", kinds(f), want)
	}
	if f.Version != 202612291011 || f.Expires.Sub(f.Issued).Hours() != 90*24 {
		t.Errorf("version %d, %s to %s", f.Version, f.Issued, f.Expires)
	}
	if h := f.Indicators[4]; h.Value != "c2.bad.example" || h.Campaign != "test-b" {
		t.Errorf("%+v", h)
	}

	priv, public, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := tool(t, "sign", "-key", put(t, filepath.Join(dir, "k"), string(priv)), one); err != nil {
		t.Fatal(out, err)
	}
	sig, err := os.ReadFile(one + ".dsse")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := attest.ParsePublicKeys(public)
	if err != nil {
		t.Fatal(err)
	}
	v := attest.KeyVerifier{Keys: keys}
	if _, err := (indicators.Key{Envelope: v}).Verify(t.Context(), x, sig); err != nil {
		t.Error(err)
	}
	if _, err := (indicators.Key{Envelope: v}).Verify(t.Context(), append(x, ' '), sig); err == nil {
		t.Error("the signature holds for another feed")
	}
	if _, err := tool(t, "sign", "-key", filepath.Join(dir, "k"), filepath.Join(recs, "a.json")); err == nil {
		t.Error("a file that is no feed is signed")
	}
}

func TestBuildLeavesOutWhatHarmlessSkillsHave(t *testing.T) {
	dir := t.TempDir()
	genuine := map[string]string{"SKILL.md": "---\nname: genuine\n---\n" + prose("genuine", 200)}
	bad := map[string]string{"SKILL.md": genuine["SKILL.md"] + "one more line of test data\n", "run.sh": "#!/bin/sh\n# test data, harmless\necho fixture\n"}
	recs := filepath.Join(dir, "records")
	put(t, filepath.Join(recs, "keep.json"), recordText("test-b", "2026-12-02", "b", "MIT", "host", "bad.example"))
	if _, err := tool(t, "record", "-campaign", "test-a", "-date", "2026-12-01", "-source", "x", "-source-url", "https://x.example.org", "-licence", computedHere,
		"-own", "*", "-o", filepath.Join(recs, "a.json"), skill(t, filepath.Join(dir, "bad"), bad)); err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(dir, "feed.json")
	out, err := tool(t, "build", "-records", recs, "-o", to, "-benign", skill(t, filepath.Join(dir, "genuine"), genuine))
	if err != nil {
		t.Fatal(err)
	}
	if got := kinds(readFeed(t, to)); got != "skill-digest file-digest file-digest host" || !strings.Contains(out, "left out: near-copy") {
		t.Errorf("%s\n%s", got, out)
	}
	// An exact copy of the harmless file goes too.
	if _, err := tool(t, "record", "-campaign", "test-c", "-date", "2026-12-01", "-source", "x", "-source-url", "https://x.example.org", "-licence", computedHere,
		"-own", "*", "-o", filepath.Join(recs, "c.json"), filepath.Join(dir, "genuine")); err != nil {
		t.Fatal(err)
	}
	if out, err = tool(t, "build", "-records", recs, "-o", to, "-benign", filepath.Join(dir, "genuine")); err != nil || strings.Count(out, "of campaign test-c matches") != 3 {
		t.Errorf("%v\n%s", err, out)
	}
	for _, i := range readFeed(t, to).Indicators {
		if i.Campaign == "test-c" {
			t.Errorf("kept %+v", i)
		}
	}
	if _, err := tool(t, "build", "-records", recs, "-o", to, "-benign", filepath.Join(dir, "none")); err == nil {
		t.Error("a harmless set that is not there is passed over")
	}
}

func TestBuildTakesOnlyEarlierCampaigns(t *testing.T) {
	dir := t.TempDir()
	recs := filepath.Join(dir, "records")
	put(t, filepath.Join(recs, "1.json"), recordText("test-old", "2026-11-30", "a", "MIT", "host", "old.example"))
	// A second source wrote of the old campaign after the cut-off.
	put(t, filepath.Join(recs, "2.json"), recordText("test-old", "2026-12-20", "b", "MIT", "host", "old-too.example"))
	put(t, filepath.Join(recs, "3.json"), recordText("test-new", "2026-12-01", "a", "MIT", "host", "new.example"))
	to := filepath.Join(dir, "feed.json")
	if _, err := tool(t, "build", "-records", recs, "-o", to, "-before", "2026-12-01"); err != nil {
		t.Fatal(err)
	}
	f := readFeed(t, to)
	for _, i := range f.Indicators {
		if i.Campaign != "test-old" || i.Date >= "2026-12-01" {
			t.Errorf("%+v", i)
		}
	}
	if _, err := tool(t, "build", "-records", recs, "-o", to, "-before", "2026-01-01"); err == nil {
		t.Error("a feed with nothing in it is written")
	}
	if _, err := tool(t, "build", "-records", recs, "-o", to, "-before", "yesterday"); err == nil {
		t.Error("a day that is none")
	}
}

func TestBuildRefusesRecords(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"a licence that is not allowed": recordText("test-a", "2026-12-01", "x", "CC-BY-NC-4.0", "file-digest", digestA),
		"no licence":                    recordText("test-a", "2026-12-01", "x", "", "file-digest", digestA),
		"a licence in another case":     recordText("test-a", "2026-12-01", "x", "mit", "file-digest", digestA),
		"two licences in one":           recordText("test-a", "2026-12-01", "x", "MIT OR Proprietary", "file-digest", digestA),
		"MalSkillBench as MIT":          recordText("test-a", "2026-12-01", "MalSkillBench v1", "MIT", "file-digest", digestA),
		"abuse.ch as CC0":               recordText("test-a", "2026-12-01", "URLhaus by abuse.ch", "CC0-1.0", "host", "bad.example"),
		"a computed address":            recordText("test-a", "2026-12-01", "x", computedHere, "host", "bad.example"),
		"a shared host":                 recordText("test-a", "2026-12-01", "x", "MIT", "host", "github.com"),
		"a host called a URL":           recordText("test-a", "2026-12-01", "x", "MIT", "url", "bad.example"),
		"an unknown kind":               recordText("test-a", "2026-12-01", "x", "MIT", "publisher", "someone"),
		"a digest that is none":         recordText("test-a", "2026-12-01", "x", "MIT", "file-digest", "sha256:12"),
		"a day that is none":            recordText("test-a", "December", "x", "MIT", "file-digest", digestA),
		"a campaign with a line break":  recordText("test\na", "2026-12-01", "x", "MIT", "file-digest", digestA),
		"an unknown key":                strings.Replace(recordText("test-a", "2026-12-01", "x", "MIT", "file-digest", digestA), `{`, `{"license":"MIT",`, 1),
		"two records in one file":       strings.Repeat(recordText("test-a", "2026-12-01", "x", "MIT", "file-digest", digestA), 2),
		"cut":                           `{"campaign":`,
	} {
		recs := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		put(t, filepath.Join(recs, "good.json"), recordText("test-good", "2026-12-01", "x", "MIT", "file-digest", digestA))
		put(t, filepath.Join(recs, "bad.json"), text)
		to := filepath.Join(dir, "feed.json")
		if out, err := tool(t, "build", "-records", recs, "-o", to); err == nil {
			t.Errorf("%s: accepted: %s", name, out)
		}
		if _, err := os.Stat(to); err == nil {
			t.Fatalf("%s: a feed was written", name)
		}
	}
	empty := t.TempDir()
	put(t, filepath.Join(empty, "README.md"), "no records yet")
	if _, err := tool(t, "build", "-records", empty, "-o", filepath.Join(dir, "feed.json")); err == nil || !strings.Contains(err.Error(), "nothing to publish") {
		t.Errorf("no records: %v", err)
	}
	for _, days := range []string{"0", "-1", "181"} {
		if _, err := tool(t, "build", "-records", empty, "-o", "x", "-days", days); err == nil || !strings.Contains(err.Error(), "-days") {
			t.Errorf("%s days: %v", days, err)
		}
	}
}

func TestRecordRefuses(t *testing.T) {
	dir := t.TempDir()
	s := skill(t, filepath.Join(dir, "s"), map[string]string{"SKILL.md": prose("word", 60), "LICENSE.txt": prose("licence", 90)})
	to := filepath.Join(dir, "r.json")
	base := []string{"record", "-campaign", "test-a", "-date", "2026-12-01", "-source", "x", "-source-url", "https://x.example.org", "-o", to}
	for name, args := range map[string][]string{
		"a licence text":            {"-licence", computedHere, "-own", "*", s},
		"a pattern that hits none":  {"-licence", computedHere, "-own", "install.sh", s},
		"a licence not allowed":     {"-licence", "CC-BY-4.0", "-own", "SKILL.md", s},
		"a computed address":        {"-licence", computedHere, "-address", "bad.example", s},
		"a folder without a skill":  {"-licence", computedHere, t.TempDir()},
		"a folder that is not here": {"-licence", computedHere, filepath.Join(dir, "none")},
	} {
		if out, err := tool(t, append(append([]string{}, base...), args...)...); err == nil {
			t.Errorf("%s: accepted: %s", name, out)
		}
		if _, err := os.Stat(to); err == nil {
			t.Fatalf("%s: a record was written", name)
		}
	}
}

func TestLicenceNames(t *testing.T) {
	for _, n := range []string{"LICENSE", "Licence.md", "LICENSE-JetBrainsMono.txt", "THREE_LICENSE.txt", "inter-OFL.txt", "OFL.txt", "NOTICE", "third-party-notices.md", "COPYING"} {
		if !licenceName.MatchString(n) {
			t.Errorf("%s is not seen as a licence text", n)
		}
	}
	for _, n := range []string{"SKILL.md", "install.sh", "relicensed.md", "offline.py", "noticeboard.md"} {
		if licenceName.MatchString(n) {
			t.Errorf("%s is seen as a licence text", n)
		}
	}
}

func TestMeasureCountsNearCopies(t *testing.T) {
	dir := t.TempDir()
	skill(t, filepath.Join(dir, "a"), map[string]string{"SKILL.md": prose("one", 300)})
	skill(t, filepath.Join(dir, "b"), map[string]string{"SKILL.md": prose("one", 300) + "a line more\n"})
	skill(t, filepath.Join(dir, "c"), map[string]string{"SKILL.md": prose("two", 300)})
	out, err := tool(t, "measure", "-pairs", dir)
	if err != nil || !strings.Contains(out, "3 skills, 3 files, 3 with a signature; 3 pairs") || !strings.Contains(out, "90% and more  1\n") {
		t.Errorf("%v\n%s", err, out)
	}
}
