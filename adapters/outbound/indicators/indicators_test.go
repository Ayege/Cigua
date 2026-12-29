package indicators

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

var (
	issued = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	origin = domain.IndicatorOrigin{Name: "test set", URL: "https://reports.example.org/1", Licence: "MIT"}
)

func entry(kind domain.IndicatorKind, value string) domain.Indicator {
	return domain.Indicator{Kind: kind, Value: value, Campaign: "test-campaign", Date: "2026-12-01", Origin: origin}
}

func testFeed() domain.IndicatorFeed {
	other := entry(domain.IndicatorURL, "bad.example/x?a=1&b=<2>")
	other.Origin = domain.IndicatorOrigin{Name: "another set", URL: "https://reports.example.org/2", Licence: "CC0-1.0"}
	return domain.IndicatorFeed{Version: 3, Issued: issued, Expires: issued.AddDate(0, 0, 90), Indicators: []domain.Indicator{
		other, entry(domain.IndicatorHost, "bad.example"),
		entry(domain.IndicatorNearCopy, strings.Repeat("0f", 128)),
		entry(domain.IndicatorFileDigest, "sha256:"+strings.Repeat("b", 64)),
		entry(domain.IndicatorSkillDigest, "sha256:"+strings.Repeat("a", 64)),
	}}
}

func mustMarshal(t *testing.T, f domain.IndicatorFeed) []byte {
	t.Helper()
	b, err := Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFeedRoundTrip(t *testing.T) {
	f := testFeed()
	b := mustMarshal(t, f)
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 3 || !got.Issued.Equal(f.Issued) || !got.Expires.Equal(f.Expires) || len(got.Indicators) != 5 || !strings.HasPrefix(got.Digest, "sha256:") {
		t.Errorf("%+v", got)
	}
	for _, want := range f.Indicators {
		found := false
		for _, i := range got.Indicators {
			found = found || i == want
		}
		if !found {
			t.Errorf("lost %+v", want)
		}
	}
	// The order that the entries came in does not show.
	f.Indicators[0], f.Indicators[4] = f.Indicators[4], f.Indicators[0]
	if again := mustMarshal(t, f); !bytes.Equal(again, b) {
		t.Error("the same entries give two files")
	}
}

func TestParseRefuses(t *testing.T) {
	good := string(mustMarshal(t, testFeed()))
	swap := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("the fixture has no %s", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for name, b := range map[string]string{
		"nothing":                       "",
		"cut":                           good[:len(good)/2],
		"without its last line break":   strings.TrimSpace(good),
		"a second value":                good + good,
		"another schema":                swap("indicators/v1", "indicators/v2"),
		"a key this version lacks":      swap(`"version":3`, `"version":3,"note":"x"`),
		"a key twice":                   swap(`"version":3`, `"version":9,"version":3`),
		"a key in another case":         swap(`"version":3`, `"Version":3`),
		"spaces":                        swap(`"version":3`, `"version": 3`),
		"no version":                    swap(`"version":3`, `"version":0`),
		"a time in another zone":        swap("2027-01-01T00:00:00Z", "2027-01-01T01:00:00+01:00"),
		"expired before it was issued":  swap("2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z"),
		"a digest in upper case":        swap(strings.Repeat("a", 64), strings.Repeat("A", 64)),
		"a short digest":                swap(strings.Repeat("a", 64), strings.Repeat("a", 63)),
		"an unknown kind":               swap(`"skill-digest"`, `"publisher"`),
		"an origin that is not there":   swap(`"origin":1`, `"origin":7`),
		"an origin before the first":    swap(`"origin":1`, `"origin":-1`),
		"a shared host":                 swap(`"bad.example"`, `"github.com"`),
		"a private address":             swap(`"bad.example"`, `"10.0.0.1"`),
		"a campaign with an escape":     swap("test-campaign", "test\\u001b[31m"),
		"a campaign with a line break":  swap("test-campaign", "test\\ncampaign"),
		"a source with an escape":       swap("test set", "test\\u001b]0;x"),
		"a source that is no https URL": swap("https://reports.example.org/1", "javascript:alert(1)"),
		"no licence":                    swap(`"licence":"MIT"`, `"licence":""`),
		"a day that does not exist":     swap("2026-12-01", "2026-02-30"),
		"no indicators":                 `{"schema":"` + Schema + `","version":3,"issued":"2027-01-01T00:00:00Z","expires":"2027-02-01T00:00:00Z","origins":[],"indicators":[]}` + "\n",
	} {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Two whole entries change places, and nothing else.
	at := strings.Index(good, `"indicators":[`) + len(`"indicators":[`)
	entries := strings.SplitAfterN(good[at:], "},", 3)
	if b := good[:at] + entries[1] + entries[0] + entries[2]; b == good {
		t.Fatal("the entries did not move")
	} else if _, err := Parse([]byte(b)); err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Errorf("entries out of order: %v", err)
	}
	twice := testFeed()
	twice.Indicators = append(twice.Indicators, twice.Indicators[0])
	if _, err := Marshal(twice); err == nil {
		t.Error("an entry twice is written")
	}
}

func FuzzParseFeed(f *testing.F) {
	b, err := Marshal(testFeed())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add(b[:len(b)/2])
	f.Add([]byte(`{"schema":"cigua-skill-indicators/v1","version":1,"origins":null,"indicators":[{"origin":-1}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := Parse(b)
		if err != nil {
			return
		}
		again, err := Marshal(got)
		if err != nil || !bytes.Equal(again, b) {
			t.Errorf("a feed that is accepted has another form: %v", err)
		}
	})
}

func TestCache(t *testing.T) {
	c := Cache{Dir: filepath.Join(t.TempDir(), "intel")}
	ctx := context.Background()
	if got, err := c.Load(ctx); err != nil || got.Feed != nil {
		t.Fatalf("an empty cache: %+v %v", got, err)
	}
	f, err := Parse(mustMarshal(t, testFeed()))
	if err != nil {
		t.Fatal(err)
	}
	f.Signer = "key abc"
	in := domain.IndicatorCache{Feed: &f, Synced: issued, Marks: map[string]domain.FeedMark{"key abc": {Version: 3, Digest: f.Digest}, "key old": {Version: 9, Digest: "sha256:x"}}}
	if err := c.Save(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, err := c.Load(ctx)
	if err != nil || got.Feed.Digest != f.Digest || got.Feed.Signer != f.Signer || !got.Synced.Equal(issued) || len(got.Marks) != 2 || got.Marks["key old"].Version != 9 {
		t.Fatalf("%+v %v", got, err)
	}
	p := filepath.Join(c.Dir, CacheFile)
	whole, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var changed map[string]any
	if err := json.Unmarshal(whole, &changed); err != nil {
		t.Fatal(err)
	}
	next := testFeed()
	next.Version = 4
	changed["feed"] = mustMarshal(t, next)
	swapped, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"cut": whole[:len(whole)-9], "empty": {}, "another feed under the old digest": swapped, "another schema": []byte(`{"schema":2}`)} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := c.Load(ctx); err == nil || got.Feed != nil {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

// stubVerifier takes the signature "good" and nothing else.
type stubVerifier struct{ saw *[]byte }

func (stubVerifier) Suffix() string { return ".sig" }
func (s stubVerifier) Verify(_ context.Context, feed, sig []byte) (string, error) {
	*s.saw = feed
	if string(sig) != "good" {
		return "", fmt.Errorf("signature %q", sig)
	}
	return "stub", nil
}

func TestSource(t *testing.T) {
	feed := mustMarshal(t, testFeed())
	files := map[string][]byte{"/feed.json": feed, "/feed.json.sig": []byte("good"), "/unsigned.json": feed, "/forged.json": feed, "/forged.json.sig": []byte("bad"),
		"/junk.json": []byte("{"), "/junk.json.sig": []byte("good")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved.json" || r.URL.Path == "/moved.json.sig" { // a release asset is served from another address
			http.Redirect(w, r, strings.Replace(r.URL.Path, "moved", "feed", 1), http.StatusFound)
			return
		}
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	var saw []byte
	fetch := func(u string) (domain.IndicatorFeed, error) {
		return (&Source{URL: u, Verifier: stubVerifier{&saw}}).Fetch(context.Background())
	}
	for _, u := range []string{"/feed.json", "/moved.json"} {
		if f, err := fetch(srv.URL + u); err != nil || f.Signer != "stub" || !bytes.Equal(saw, feed) {
			t.Errorf("%s: %+v %v", u, f, err)
		}
	}
	local := filepath.Join(t.TempDir(), "feed.json")
	for name, b := range map[string][]byte{local: feed, local + ".sig": []byte("good")} {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fetch(local); err != nil {
		t.Errorf("a local file: %v", err)
	}
	for _, u := range []string{srv.URL + "/unsigned.json", srv.URL + "/forged.json", srv.URL + "/junk.json", srv.URL + "/none.json", local + ".none", "file://" + local} {
		if f, err := fetch(u); err == nil || len(f.Indicators) > 0 {
			t.Errorf("%s: accepted", u)
		}
	}
	if _, err := (&Source{URL: local}).Fetch(context.Background()); err == nil {
		t.Error("a feed without a configured signer is accepted")
	}
}

// stubCosign is a cosign that says its version is v, writes its arguments and
// the feed it was given, and ends with this status.
func stubCosign(t *testing.T, v string, status int) (bin, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a shell script")
	}
	dir := t.TempDir()
	bin, log = filepath.Join(dir, "cosign"), filepath.Join(dir, "log")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = version ]; then echo '{"gitVersion":"%s"}'; exit 0; fi
for a; do echo "$a" >>%q; last=$a; done
cat "$last" >>%q
echo "certificate identity does not match" >&2
exit %d
`, v, log, log, status)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	return bin, log
}

func TestKeyless(t *testing.T) {
	ctx := context.Background()
	id := Keyless{Identity: DefaultIdentity, Issuer: DefaultIssuer}
	bin, log := stubCosign(t, "v3.1.6", 0)
	id.Cosign = bin
	signer, err := id.Verify(ctx, []byte("the feed"), []byte("the bundle"))
	if err != nil || !strings.Contains(signer, DefaultIdentity) {
		t.Fatalf("%q %v", signer, err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"verify-blob", "--certificate-identity=" + DefaultIdentity, "--certificate-oidc-issuer=" + DefaultIssuer, "the feed"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("cosign was not given %q:\n%s", want, b)
		}
	}
	// No pattern and no flag that turns a check off.
	for _, never := range []string{"regexp", "insecure", "ignore"} {
		if strings.Contains(string(b), never) {
			t.Errorf("cosign was given %s:\n%s", never, b)
		}
	}
	id.Cosign, _ = stubCosign(t, "v3.1.6", 1)
	if _, err := id.Verify(ctx, nil, nil); err == nil || !strings.Contains(err.Error(), "identity does not match") {
		t.Errorf("cosign refuses: %v", err)
	}
	for _, v := range []string{"v3.1.5", "v2.6.1", "v3.1.6-rc.1", "devel", ""} {
		id.Cosign, _ = stubCosign(t, v, 0)
		if _, err := id.Verify(ctx, nil, nil); err == nil {
			t.Errorf("cosign %q is trusted", v)
		}
	}
	id.Cosign, _ = stubCosign(t, "v3.2.0", 0)
	if _, err := id.Verify(ctx, nil, nil); err != nil {
		t.Errorf("a later cosign: %v", err)
	}
	id.Cosign = filepath.Join(t.TempDir(), "none")
	if _, err := id.Verify(ctx, nil, nil); err == nil || !strings.Contains(err.Error(), "needed") {
		t.Errorf("no cosign: %v", err)
	}
	for _, k := range []Keyless{{Issuer: DefaultIssuer, Cosign: bin}, {Identity: DefaultIdentity, Cosign: bin}} {
		if _, err := k.Verify(ctx, nil, nil); err == nil {
			t.Errorf("no identity or issuer is asked for: %+v", k)
		}
	}
}
