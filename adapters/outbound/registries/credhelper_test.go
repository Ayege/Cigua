package registries

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeHelperSource is a docker credential helper. It behaves by the name it
// runs under and appends its arguments and stdin to $FAKE_HELPER_LOG.
const fakeHelperSource = `package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	in, _ := io.ReadAll(os.Stdin)
	if f, err := os.OpenFile(os.Getenv("FAKE_HELPER_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintf(f, "%s|%s|%s\n", filepath.Base(os.Args[0]), strings.Join(os.Args[1:], " "), in)
		f.Close()
	}
	switch strings.TrimPrefix(filepath.Base(os.Args[0]), "docker-credential-") {
	case "fake":
		fmt.Printf("{\"ServerURL\":%q,\"Username\":\"robot\",\"Secret\":%q}", in, os.Getenv("FAKE_HELPER_SECRET"))
	case "missing":
		fmt.Print("credentials not found in native keychain")
		os.Exit(1)
	case "slow":
		time.Sleep(20 * time.Second)
	case "token":
		fmt.Print("{\"Username\":\"<token>\",\"Secret\":\"refresh-" + os.Getenv("FAKE_HELPER_SECRET") + "\"}")
	case "fail":
		fmt.Print("boom " + os.Getenv("FAKE_HELPER_SECRET"))
		fmt.Fprint(os.Stderr, "stderr " + os.Getenv("FAKE_HELPER_SECRET"))
		os.Exit(2)
	case "big":
		fmt.Print("{\"Username\":\"u\",\"Secret\":\"" + strings.Repeat("s", 100<<10) + "\"}")
	case "garbage":
		fmt.Print("not json " + os.Getenv("FAKE_HELPER_SECRET"))
	}
}
`

var (
	fakeHelperOnce sync.Once
	fakeHelperDir  string
	fakeHelperErr  error
)

// fakeHelpers builds the fake helper once, under every name it answers to,
// and puts its directory first on PATH.
func fakeHelpers(t *testing.T) (logFile string) {
	t.Helper()
	fakeHelperOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cigua-cred-helpers-")
		if err != nil {
			fakeHelperErr = err
			return
		}
		src := filepath.Join(dir, "main.go")
		if fakeHelperErr = os.WriteFile(src, []byte(fakeHelperSource), 0o600); fakeHelperErr != nil {
			return
		}
		bin := filepath.Join(dir, "docker-credential-fake")
		build := exec.Command("go", "build", "-o", bin, src) // #nosec G204 -- test helper
		build.Dir, build.Env = dir, append(os.Environ(), "GOWORK=off", "GOFLAGS=")
		if out, err := build.CombinedOutput(); err != nil {
			fakeHelperErr = fmt.Errorf("build fake helper: %v: %s", err, out)
			return
		}
		for _, name := range []string{"missing", "slow", "token", "fail", "big", "garbage"} {
			if fakeHelperErr = os.Link(bin, filepath.Join(dir, "docker-credential-"+name)); fakeHelperErr != nil {
				return
			}
		}
		fakeHelperDir = dir
	})
	if fakeHelperErr != nil {
		t.Fatal(fakeHelperErr)
	}
	t.Setenv("PATH", fakeHelperDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	logFile = filepath.Join(t.TempDir(), "helper.log")
	t.Setenv("FAKE_HELPER_LOG", logFile)
	t.Setenv("FAKE_HELPER_SECRET", secretToken)
	return logFile
}

func writeDockerConfig(t *testing.T, cfg string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOCICredentialHelpers(t *testing.T) {
	logFile := fakeHelpers(t)
	const card = "# card"
	f := (&ociFake{manifests: map[string]string{"v1": ociManifestJSON(ociLayer(card, "README.md"))},
		blobs: map[string]string{digestPrefix + sha(card): card}, wantBasic: basicAuth("robot", secretToken)}).start(t)
	host := strings.TrimPrefix(f.srv.URL, "http://")
	inline := base64.StdEncoding.EncodeToString([]byte("robot:" + secretToken))

	ok := []struct{ name, cfg string }{
		{"credHelpers entry for the host", fmt.Sprintf(`{"credHelpers":{%q:"fake"},"credsStore":"fail"}`, host)},
		{"credsStore for every host", `{"credsStore":"fake","credHelpers":{"other.example":"fail"}}`},
		{"helper has nothing, auths entry used", fmt.Sprintf(`{"credsStore":"missing","auths":{%q:{"auth":%q}}}`, host, inline)},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(logFile)
			art, err := (&OCI{AuthFile: writeDockerConfig(t, tc.cfg), Options: testOpts(t)}).Fetch(context.Background(), f.ref(":v1"))
			if err != nil {
				t.Fatal(err)
			}
			if got := readTree(t, art.Path); got["README.md"] != card {
				t.Errorf("tree = %v", got)
			}
			log, _ := os.ReadFile(logFile)
			if !strings.Contains(string(log), "|get|"+host+"\n") {
				t.Errorf("helper was not run as `get` with the host on stdin: %q", log)
			}
		})
	}

	bad := []struct {
		name, cfg string
		timeout   time.Duration
		want      error
	}{
		{name: "helper has nothing and no auths entry", cfg: `{"credsStore":"missing"}`, want: ErrUnauthorized},
		{name: "identity token", cfg: `{"credsStore":"token"}`, want: ErrNotConfigured},
		{name: "helper fails", cfg: `{"credsStore":"fail"}`, want: ErrNotConfigured},
		{name: "helper output too large", cfg: `{"credsStore":"big"}`, want: ErrNotConfigured},
		{name: "helper output not JSON", cfg: `{"credsStore":"garbage"}`, want: ErrNotConfigured},
		{name: "helper times out", cfg: `{"credsStore":"slow"}`, timeout: 300 * time.Millisecond, want: ErrNotConfigured},
		{name: "helper not installed", cfg: `{"credsStore":"not-installed"}`, want: ErrNotConfigured},
		{name: "helper name is a path", cfg: `{"credsStore":"../../../bin/sh"}`, want: ErrNotConfigured},
		{name: "helper name has a space", cfg: fmt.Sprintf(`{"credHelpers":{%q:"fake -x"}}`, host), want: ErrNotConfigured},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			o := testOpts(t)
			if tc.timeout > 0 {
				o.Limits.RequestTimeout = tc.timeout
			}
			start := time.Now()
			_, err := (&OCI{AuthFile: writeDockerConfig(t, tc.cfg), Options: o}).Fetch(context.Background(), f.ref(":v1"))
			wantErr(t, err, tc.want)
			assertNoSecret(t, err)
			assertClean(t, o)
			if tc.timeout > 0 && time.Since(start) > 5*time.Second {
				t.Errorf("the helper timeout did not stop it: %v", time.Since(start))
			}
		})
	}

	// Docker Hub's helper key is its v1 URL, as `docker login` stores it.
	if got := credServerURL("index.docker.io"); got != "https://index.docker.io/v1/" {
		t.Errorf("credServerURL(docker hub) = %q", got)
	}
}

func TestDecodeDockerConfigHelpers(t *testing.T) {
	cfg, err := decodeDockerConfig([]byte(`{"credsStore":"desktop","credHelpers":{"https://123.dkr.ecr.eu-west-1.amazonaws.com/v2/":"ecr-login","gcr.io":"gcloud"},` +
		`"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwdw=="},"ghcr.io":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"123.dkr.ecr.eu-west-1.amazonaws.com": "ecr-login", "gcr.io": "gcloud", "ghcr.io": "desktop", "index.docker.io": "desktop"} {
		if got := cfg.helperFor(host); got != want {
			t.Errorf("helperFor(%s) = %q, want %q", host, got, want)
		}
	}
	if c := cfg.auths["index.docker.io"]; c.user != "user" || c.pass != "pw" {
		t.Errorf("auths = %+v", cfg.auths)
	}
	if _, ok := cfg.auths["ghcr.io"]; ok {
		t.Error("an empty auths entry (credentials kept by a helper) is not a credential")
	}
	for _, name := range []string{"desktop", "ecr-login", "osxkeychain", "acr-env", "pass", "secretservice", "wincred", "gcloud", "a.b_c-1"} {
		if !validHelperName(name) {
			t.Errorf("validHelperName(%q) = false", name)
		}
	}
	for _, name := range []string{"", "-x", ".x", "a/b", `a\b`, "../x", "a b", "a;b", "a$b", strings.Repeat("a", 65), "a\x00"} {
		if validHelperName(name) {
			t.Errorf("validHelperName(%q) = true", name)
		}
	}
}
