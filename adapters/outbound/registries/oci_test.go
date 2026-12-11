package registries

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const ociRepo = "models/fraud"

// ociFake is a registry v2 fake with the token flow of the distribution
// spec: 401 + WWW-Authenticate: Bearer, a token endpoint that takes basic
// credentials (GET) or an identity token (OAuth2 POST), manifests by tag or
// digest and blobs by digest.
type ociFake struct {
	manifests  map[string]string // tag or digest -> body
	blobs      map[string]string // digest -> body
	redirect   map[string]string // digest -> absolute URL
	basicOnly  bool              // challenge with Basic instead of Bearer
	wantBasic  string            // credentials the token endpoint or registry expects ("" = anonymous)
	refresh    string            // identity token the token endpoint takes in a POST ("" = none)
	tokenTo    string            // a POST to the token endpoint is redirected here (307)
	headerDgst string            // Docker-Content-Digest override
	mu         sync.Mutex
	scopes     []string
	srv        *httptest.Server
}

func (f *ociFake) start(t *testing.T) *ociFake {
	t.Helper()
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" && r.Method == http.MethodPost {
			if f.tokenTo != "" {
				http.Redirect(w, r, f.tokenTo, http.StatusTemporaryRedirect)
				return
			}
			_ = r.ParseForm()
			form := r.PostForm
			f.mu.Lock()
			f.scopes = append(f.scopes, form.Get("scope"))
			f.mu.Unlock()
			if f.refresh == "" || form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != f.refresh || form.Get("service") != "registry.test" ||
				form.Get("client_id") == "" || r.URL.RawQuery != "" || r.Header.Get(hdrAuth) != "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"` + secretToken + `","expires_in":300,"refresh_token":"rotated"}`))
			return
		}
		if r.URL.Path == "/token" {
			f.mu.Lock()
			f.scopes = append(f.scopes, r.URL.Query().Get("scope"))
			f.mu.Unlock()
			if r.URL.Query().Get("service") != "registry.test" || (f.wantBasic != "" && r.Header.Get(hdrAuth) != f.wantBasic) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"token":"` + secretToken + `","expires_in":300}`))
			return
		}
		switch {
		case f.basicOnly && r.Header.Get(hdrAuth) != f.wantBasic:
			w.Header().Set(hdrWWWAuth, `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		case !f.basicOnly && r.Header.Get(hdrAuth) != bearer+secretToken:
			w.Header().Set(hdrWWWAuth, `Bearer realm="`+f.srv.URL+`/token",service="registry.test",scope="repository:`+ociRepo+`:pull,push"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		prefix := "/v2/" + ociRepo
		switch {
		case strings.HasPrefix(r.URL.Path, prefix+"/manifests/"):
			body, ok := f.manifests[strings.TrimPrefix(r.URL.Path, prefix+"/manifests/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			dgst := digestPrefix + sha(body)
			if f.headerDgst != "" {
				dgst = f.headerDgst
			}
			w.Header().Set(hdrContentDgst, dgst)
			w.Header().Set("Content-Type", mtOCIManifest)
			_, _ = w.Write([]byte(body))
		case strings.HasPrefix(r.URL.Path, prefix+"/blobs/"):
			d := strings.TrimPrefix(r.URL.Path, prefix+"/blobs/")
			if to, ok := f.redirect[d]; ok {
				http.Redirect(w, r, to, http.StatusTemporaryRedirect)
				return
			}
			body, ok := f.blobs[d]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *ociFake) ref(suffix string) string {
	return "oci://" + strings.TrimPrefix(f.srv.URL, "http://") + "/" + ociRepo + suffix
}

func ociLayer(body, title string) string {
	ann := ""
	if title != "" {
		ann = fmt.Sprintf(`,"annotations":{%q:%q}`, ociTitle, title)
	}
	return fmt.Sprintf(`{"mediaType":"application/octet-stream","digest":"sha256:%s","size":%d%s}`, sha(body), len(body), ann)
}

func ociManifestJSON(layers ...string) string {
	return `{"schemaVersion":2,"mediaType":"` + mtOCIManifest + `","artifactType":"application/vnd.cigua.model",` +
		`"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:` + sha("{}") + `","size":2},"layers":[` + strings.Join(layers, ",") + `]}`
}

func TestOCIFetch(t *testing.T) {
	const weights, card, raw = "MODEL-WEIGHTS", "# card", "RAW-LAYER"
	var cdnAuth string
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnAuth = r.Header.Get(hdrAuth)
		_, _ = w.Write([]byte(weights))
	}))
	defer cdn.Close()
	man := ociManifestJSON(ociLayer(weights, "weights/model.safetensors"), ociLayer(card, "README.md"), ociLayer(raw, ""), ociLayer(raw, ""))
	manDigest := digestPrefix + sha(man)
	f := (&ociFake{
		manifests: map[string]string{"v1": man, manDigest: man},
		blobs:     map[string]string{digestPrefix + sha(card): card, digestPrefix + sha(raw): raw},
		redirect:  map[string]string{digestPrefix + sha(weights): cdn.URL + "/blob?X-Amz-Signature=" + secretToken},
		wantBasic: basicAuth("robot$ci", "pw"),
	}).start(t)

	authFile := filepath.Join(t.TempDir(), "config.json")
	host := strings.TrimPrefix(f.srv.URL, "http://")
	cfg := fmt.Sprintf(`{"auths":{%q:{"auth":%q},"other.example":{"username":"x","password":"y"}},"credsStore":"osxkeychain"}`,
		"http://"+host+"/v2/", base64.StdEncoding.EncodeToString([]byte("robot$ci:pw")))
	if err := os.WriteFile(authFile, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var log logBuf
	o := testOpts(t)
	o.AllowPrivateNetworks = true // the fake CDN is on loopback
	o.Log = log.logf
	fetcher := &OCI{AuthFile: authFile, Options: o}

	for _, suffix := range []string{":v1", "@" + manDigest, ":v1@" + manDigest} {
		art, err := fetcher.Fetch(context.Background(), f.ref(suffix))
		if err != nil {
			t.Fatal(suffix, err)
		}
		if art.Digest != manDigest || art.Ref != f.ref("@"+manDigest) {
			t.Errorf("artifact = %+v, want the manifest digest %s", art, manDigest)
		}
		got := readTree(t, art.Path)
		if len(got) != 3 || got["weights/model.safetensors"] != weights || got["README.md"] != card || got["blobs/sha256/"+sha(raw)] != raw {
			t.Errorf("tree = %v", got)
		}
	}
	if cdnAuth != "" {
		t.Errorf("the registry token followed the blob redirect: %q", cdnAuth)
	}
	for _, s := range f.scopes {
		if s != "repository:"+ociRepo+":pull" {
			t.Errorf("token requested with scope %q; only pull may be asked for", s)
		}
	}
	if !strings.Contains(log.String(), manDigest) {
		t.Errorf("the pinned digest is not logged: %s", log.String())
	}
	assertNoSecret(t, nil, log.String())

	// Environment credentials, basic challenge (the ECR shape).
	b := (&ociFake{manifests: map[string]string{"latest": ociManifestJSON(ociLayer(card, "README.md"))},
		blobs: map[string]string{digestPrefix + sha(card): card}, basicOnly: true, wantBasic: basicAuth("AWS", secretToken)}).start(t)
	o2 := testOpts(t)
	envFetcher := &OCI{UserEnv: "U", PasswordEnv: "P", Getenv: env("U", "AWS", "P", secretToken), Options: o2}
	art, err := envFetcher.Fetch(context.Background(), b.ref(""))
	if err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, art.Path); got["README.md"] != card {
		t.Errorf("tree = %v", got)
	}
	// Without credentials the same registry is a clear 401.
	_, err = (&OCI{Options: o2}).Fetch(context.Background(), b.ref(":latest"))
	wantErr(t, err, ErrUnauthorized)
	// Wrong credentials too, and the password is not in the message.
	_, err = (&OCI{UserEnv: "U", PasswordEnv: "P", Getenv: env("U", "AWS", "P", "wrong-"+secretToken), Options: o2}).Fetch(context.Background(), b.ref(":latest"))
	wantErr(t, err, ErrUnauthorized)
	assertNoSecret(t, err)
}

func TestOCIIndex(t *testing.T) {
	const amd, arm = "AMD64", "ARM64"
	manAMD, manARM := ociManifestJSON(ociLayer(amd, "m")), ociManifestJSON(ociLayer(arm, "m"))
	entry := func(man, os, arch string) string {
		return fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":%d,"platform":{"os":%q,"architecture":%q}}`, mtOCIManifest, sha(man), len(man), os, arch)
	}
	index := `{"schemaVersion":2,"mediaType":"` + mtOCIIndex + `","manifests":[` + entry(manARM, "linux", "arm64") + "," + entry(manAMD, "linux", "amd64") + "," + entry(manAMD, "unknown", "unknown") + `]}`
	f := (&ociFake{
		manifests: map[string]string{"v1": index, digestPrefix + sha(manAMD): manAMD, digestPrefix + sha(manARM): manARM},
		blobs:     map[string]string{digestPrefix + sha(amd): amd, digestPrefix + sha(arm): arm},
	}).start(t)
	for platform, want := range map[string]string{"": amd, "linux/arm64": arm} {
		art, err := (&OCI{Platform: platform, Options: testOpts(t)}).Fetch(context.Background(), f.ref(":v1"))
		if err != nil {
			t.Fatal(err)
		}
		if got := readTree(t, art.Path); got["m"] != want {
			t.Errorf("platform %q: tree = %v", platform, got)
		}
		if art.Digest != digestPrefix+sha(index) {
			t.Errorf("Digest = %s, want the index digest", art.Digest)
		}
	}
	_, err := (&OCI{Platform: "windows/amd64", Options: testOpts(t)}).Fetch(context.Background(), f.ref(":v1"))
	wantErr(t, err, ErrNotFound)
	// An index whose child is another index is refused.
	f.manifests[digestPrefix+sha(manAMD)] = index
	_, err = (&OCI{Options: testOpts(t)}).Fetch(context.Background(), f.ref(":v1"))
	wantErr(t, err, ErrDigestMismatch) // the child is not the bytes its digest names
}

func TestOCIHostileReplies(t *testing.T) {
	const body = "LAYER-BYTES"
	big := strings.Repeat("C", 3000)
	good := ociManifestJSON(ociLayer(body, "model.bin"))
	cases := []struct {
		name     string
		manifest string
		blobs    map[string]string
		redirect map[string]string
		suffix   string
		header   string
		want     error
	}{
		{name: "blob digest mismatch", manifest: good, blobs: map[string]string{digestPrefix + sha(body): "LAYER-BYTEZ"}, want: ErrDigestMismatch},
		{name: "blob longer than announced", manifest: good, blobs: map[string]string{digestPrefix + sha(body): body + "x"}, want: ErrDigestMismatch},
		{name: "digest not in the registry", manifest: good, suffix: "@sha256:" + sha("other"), want: ErrNotFound},
		{name: "header digest disagrees", manifest: good, header: digestPrefix + sha("other"), want: ErrDigestMismatch},
		{name: "traversal title", manifest: ociManifestJSON(ociLayer(body, "../../.ssh/authorized_keys")), want: ErrUnsafePath},
		{name: "absolute title", manifest: ociManifestJSON(ociLayer(body, "/etc/passwd")), want: ErrUnsafePath},
		{name: "backslash title", manifest: ociManifestJSON(ociLayer(body, `a\b`)), want: ErrUnsafePath},
		{name: "duplicate title", manifest: ociManifestJSON(ociLayer(body, "m"), ociLayer(body, "m")), blobs: map[string]string{digestPrefix + sha(body): body}, want: ErrUnsafePath},
		{name: "oversized layer", manifest: ociManifestJSON(ociLayer(big, "m")), blobs: map[string]string{digestPrefix + sha(big): big}, want: ErrLimit},
		{name: "oversized total", manifest: ociManifestJSON(ociLayer(big[:2000], "a"), ociLayer(big[:2001], "b"), ociLayer(big[:2002], "c")), want: ErrLimit},
		{name: "too many layers", manifest: ociManifestJSON(strings.Split(strings.Repeat(ociLayer(body, "")+"|", 9)+ociLayer(body, ""), "|")...), want: ErrLimit},
		{name: "sha512 digest", manifest: `{"layers":[{"digest":"sha512:` + strings.Repeat("a", 128) + `","size":1}]}`, want: ErrBadResponse},
		{name: "negative size", manifest: `{"layers":[{"digest":"sha256:` + sha(body) + `","size":-1}]}`, want: ErrBadResponse},
		{name: "schema 1", manifest: `{"schemaVersion":1,"fsLayers":[{"blobSum":"sha256:` + sha(body) + `"}]}`, want: ErrBadResponse},
		{name: "not json", manifest: `<html>`, want: ErrBadResponse},
		{name: "blob redirect to private address", manifest: good, redirect: map[string]string{digestPrefix + sha(body): "https://10.1.1.1/b?sig=" + secretToken}, want: ErrBlockedAddress},
		{name: "blob redirect to plain http", manifest: good, redirect: map[string]string{digestPrefix + sha(body): "http://cdn.example.com/b"}, want: ErrRedirect},
		{name: "blob missing", manifest: good, want: ErrNotFound},
		{name: "tag missing", manifest: good, suffix: ":nope", want: ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := (&ociFake{manifests: map[string]string{"v1": tc.manifest}, blobs: tc.blobs, redirect: tc.redirect, headerDgst: tc.header}).start(t)
			suffix := tc.suffix
			if suffix == "" {
				suffix = ":v1"
			}
			o := testOpts(t)
			_, err := (&OCI{Options: o}).Fetch(context.Background(), f.ref(suffix))
			wantErr(t, err, tc.want)
			assertNoSecret(t, err)
			assertClean(t, o)
		})
	}
}

func TestOCIStatusAuthAndCredentials(t *testing.T) {
	for _, sc := range statusCases {
		o := testOpts(t)
		host := strings.TrimPrefix(statusServer(t, sc.code).URL, "http://")
		_, err := (&OCI{UserEnv: "U", PasswordEnv: "P", Getenv: env("U", "u", "P", secretToken), Options: o}).Fetch(context.Background(), "oci://"+host+"/m:v1")
		wantErr(t, err, sc.want)
		assertNoSecret(t, err)
		assertClean(t, o)
	}
	// A token realm on plain http or a private address is refused.
	for realm, want := range map[string]error{"http://auth.example.com/token": ErrBadResponse, "https://169.254.169.254/token": ErrBlockedAddress, "file:///etc/passwd": ErrBadResponse} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(hdrWWWAuth, `Bearer realm="`+realm+`",service="s"`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		_, err := (&OCI{Options: testOpts(t)}).Fetch(context.Background(), "oci://"+strings.TrimPrefix(srv.URL, "http://")+"/m:v1")
		wantErr(t, err, want)
		srv.Close()
	}
	// Environment credentials are for the registry the user typed, never for
	// one that another registry's reply pointed to.
	o := &OCI{UserEnv: "U", PasswordEnv: "P", Getenv: env("U", "u", "P", secretToken)}
	if c, err := o.cred(context.Background(), "evil.example", true); err != nil || c.user != "" {
		t.Errorf("environment credentials offered to an untrusted registry: %+v %v", c, err)
	}
	if c, _ := o.cred(context.Background(), "registry.example", false); c.user != "u" {
		t.Errorf("environment credentials not used for a typed reference: %+v", c)
	}
	// A configured auth file that is missing is an error, not anonymous access.
	_, err := (&OCI{AuthFile: filepath.Join(t.TempDir(), "missing.json"), Options: testOpts(t)}).Fetch(context.Background(), "oci://127.0.0.1:1/m:v1")
	wantErr(t, err, ErrNotConfigured)
}

func TestParseOCIRef(t *testing.T) {
	d := digestPrefix + sha("x")
	good := map[string]OCIRef{
		"oci://ghcr.io/acme/model:v1":                                     {Host: "ghcr.io", Repo: "acme/model", Tag: "v1"},
		"oci://ghcr.io/acme/model":                                        {Host: "ghcr.io", Repo: "acme/model", Tag: "latest"},
		"oci://localhost:5000/m@" + d:                                     {Host: "localhost:5000", Repo: "m", Digest: d},
		"oci://123456789012.dkr.ecr.eu-west-1.amazonaws.com/ml/fraud:1.2": {Host: "123456789012.dkr.ecr.eu-west-1.amazonaws.com", Repo: "ml/fraud", Tag: "1.2"},
		"oci://europe-west4-docker.pkg.dev/proj/repo/model:v1@" + d:       {Host: "europe-west4-docker.pkg.dev", Repo: "proj/repo/model", Tag: "v1", Digest: d},
		"oci://acme.azurecr.io/models/fraud:v1":                           {Host: "acme.azurecr.io", Repo: "models/fraud", Tag: "v1"},
		"oci://harbor.example.com/library/model:v1":                       {Host: "harbor.example.com", Repo: "library/model", Tag: "v1"},
	}
	for ref, want := range good {
		if got, err := ParseOCIRef(ref); err != nil || got != want {
			t.Errorf("ParseOCIRef(%q) = %+v, %v; want %+v", ref, got, err, want)
		}
	}
	for _, ref := range []string{"", "oci://", "oci://host", "oci://host/", "oci:///repo", "oci://user:pw@host/repo", "oci://host/Repo", "oci://host/a//b",
		"oci://host/../x", "oci://host/repo:", "oci://host/repo@sha256:abc", "oci://host/repo@sha512:" + strings.Repeat("a", 128), "oci://host/repo:tag with space",
		"oci://host/repo?x=1", "oci://ho st/repo", "oci://host/repo/", "oci://host/repo:-bad", "docker://host/repo",
		"oci://host/" + strings.Repeat("a", 300), "oci://host%2Fevil/repo", "oci://host/repo\\x"} {
		if got, err := ParseOCIRef(ref); err == nil {
			t.Errorf("ParseOCIRef(%q) accepted: %+v", ref, got)
		} else {
			wantErr(t, err, ErrBadReference)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	scheme, p := parseChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`)
	if scheme != "bearer" || p["realm"] != "https://auth.docker.io/token" || p["service"] != "registry.docker.io" || p["scope"] != "repository:library/alpine:pull" {
		t.Errorf("challenge = %q %v", scheme, p)
	}
	if scheme, p := parseChallenge(`Basic realm="https://x.dkr.ecr.eu-west-1.amazonaws.com/",service=ecr.amazonaws.com`); scheme != "basic" || p["service"] != "ecr.amazonaws.com" {
		t.Errorf("challenge = %q %v", scheme, p)
	}
	for _, h := range []string{"", "Bearer", `Bearer realm="unterminated`, "Bearer =", ",,,", strings.Repeat("a=b,", 5000)} {
		parseChallenge(h) // must not panic
	}
}
