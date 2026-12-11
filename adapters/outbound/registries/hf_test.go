package registries

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const hfCommit = "0123456789abcdef0123456789abcdef01234567"

// hfFake serves the two Hub endpoints the fetcher uses, shaped after the
// documented replies of GET /api/models/{id}/revision/{rev}?blobs=true and
// GET /{id}/resolve/{rev}/{file}.
type hfFake struct {
	info     string            // model-info JSON
	files    map[string]string // file name -> body served by resolve
	redirect map[string]string // file name -> absolute URL to redirect to
	delay    time.Duration
	mu       sync.Mutex
	sawAuth  []string
	revs     []string
	paths    []string // every request path
}

func (f *hfFake) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.sawAuth = append(f.sawAuth, r.Header.Get(hdrAuth))
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		time.Sleep(f.delay)
		const api, resolve = "/api/models/acme/model/revision/", "/acme/model/resolve/"
		switch {
		case strings.HasPrefix(r.URL.Path, api):
			f.mu.Lock()
			f.revs = append(f.revs, strings.TrimPrefix(r.URL.Path, api))
			f.mu.Unlock()
			if r.URL.Query().Get("blobs") != "true" {
				http.Error(w, "blobs=true expected", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", mimeJSON)
			_, _ = w.Write([]byte(f.info))
		case strings.HasPrefix(r.URL.Path, resolve+hfCommit+"/"):
			name := strings.TrimPrefix(r.URL.Path, resolve+hfCommit+"/")
			if to, ok := f.redirect[name]; ok {
				http.Redirect(w, r, to, http.StatusFound)
				return
			}
			body, ok := f.files[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r) // a branch name in a resolve URL lands here
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func hfInfo(siblings ...string) string {
	return fmt.Sprintf(`{"_id":"x","id":"acme/model","sha":%q,"private":false,"siblings":[%s]}`, hfCommit, strings.Join(siblings, ","))
}

func hfPlain(name, body string) string {
	return fmt.Sprintf(`{"rfilename":%q,"size":%d,"blobId":"abc"}`, name, len(body))
}

func hfLFS(name, body, sum string) string {
	return fmt.Sprintf(`{"rfilename":%q,"size":%d,"blobId":"abc","lfs":{"sha256":%q,"size":%d,"pointerSize":134}}`, name, len(body), sum, len(body))
}

func TestHuggingFaceFetch(t *testing.T) {
	const weights, config = "WEIGHTS-BYTES", `{"a":1}`
	var cdnAuth string
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnAuth = r.Header.Get(hdrAuth)
		_, _ = w.Write([]byte(weights))
	}))
	defer cdn.Close()
	fake := &hfFake{
		info:     hfInfo(hfPlain("config.json", config), hfLFS("onnx/model.onnx", weights, sha(weights)), hfPlain("README.md", "hi")),
		files:    map[string]string{"config.json": config, "README.md": "hi"},
		redirect: map[string]string{"onnx/model.onnx": cdn.URL + "/lfs/blob?X-Amz-Signature=" + secretToken},
	}
	srv := fake.server(t)
	var log logBuf
	o := testOpts(t)
	o.AllowPrivateNetworks = true // the fake CDN is on loopback
	o.Log = log.logf
	h := &HuggingFace{Endpoint: srv.URL, TokenEnv: "HF_TOKEN", Getenv: env("HF_TOKEN", secretToken), Options: o}

	art, err := h.Fetch(context.Background(), "hf://acme/model@refs%2Fpr%2F1")
	if err != nil {
		t.Fatal(err)
	}
	if want := "hf://acme/model@" + hfCommit; art.Ref != want {
		t.Errorf("Ref = %q, want the pinned %q", art.Ref, want)
	}
	if fake.revs[0] != "refs%2Fpr%2F1" && fake.revs[0] != "refs/pr/1" {
		t.Errorf("revision sent as %q", fake.revs[0])
	}
	got := readTree(t, art.Path)
	if len(got) != 3 || got["onnx/model.onnx"] != weights || got["config.json"] != config {
		t.Errorf("tree = %v", got)
	}
	if !strings.HasPrefix(art.Digest, digestPrefix) || len(art.Digest) != len(digestPrefix)+64 {
		t.Errorf("Digest = %q", art.Digest)
	}
	for _, a := range fake.sawAuth {
		if a != bearer+secretToken {
			t.Errorf("Hub request without the token: %q", a)
		}
	}
	if cdnAuth != "" {
		t.Errorf("the token followed the redirect to the CDN: %q", cdnAuth)
	}
	if !strings.Contains(log.String(), hfCommit) {
		t.Errorf("the pinned commit is not logged: %s", log.String())
	}
	assertNoSecret(t, nil, log.String(), art.Ref)

	// A path selects one directory; one file gives the file's own sha256.
	art2, err := h.Fetch(context.Background(), "hf://acme/model@"+hfCommit+"/onnx")
	if err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, art2.Path); len(got) != 1 || got["onnx/model.onnx"] != weights {
		t.Errorf("tree = %v", got)
	}
	if art2.Digest != digestPrefix+sha(weights) {
		t.Errorf("single-file digest = %s", art2.Digest)
	}
	if want := "hf://acme/model@" + hfCommit + "/onnx"; art2.Ref != want {
		t.Errorf("Ref = %q, want %q", art2.Ref, want)
	}
}

func TestHuggingFaceHostileReplies(t *testing.T) {
	const body = "0123456789"
	big := strings.Repeat("A", 3000) // over MaxFileBytes (2048)
	cases := []struct {
		name     string
		info     string
		files    map[string]string
		redirect map[string]string
		ref      string
		edit     func(*Options)
		want     error
	}{
		{name: "lfs digest mismatch", info: hfInfo(hfLFS("m.bin", body, sha("other"))), files: map[string]string{"m.bin": body}, want: ErrDigestMismatch},
		{name: "size mismatch", info: hfInfo(`{"rfilename":"m.bin","size":3}`), files: map[string]string{"m.bin": body}, want: ErrDigestMismatch},
		{name: "announced oversize", info: hfInfo(hfPlain("m.bin", big)), files: map[string]string{"m.bin": big}, want: ErrLimit},
		{name: "unannounced oversize", info: hfInfo(`{"rfilename":"m.bin"}`), files: map[string]string{"m.bin": big}, want: ErrLimit},
		{name: "total oversize", info: hfInfo(hfPlain("a", big[:2000]), hfPlain("b", big[:2000]), hfPlain("c", big[:2000])), want: ErrLimit},
		{name: "too many files", info: hfInfo(strings.Split(strings.Repeat(`{"rfilename":"f"}|`, 9)+`{"rfilename":"g"}`, "|")...), want: ErrLimit},
		{name: "traversal name", info: hfInfo(hfPlain("../../evil", body)), want: ErrUnsafePath},
		{name: "absolute name", info: hfInfo(hfPlain("/etc/cron.d/x", body)), want: ErrUnsafePath},
		{name: "backslash name", info: hfInfo(hfPlain(`..\\evil`, body)), want: ErrUnsafePath},
		{name: "nul name", info: hfInfo(`{"rfilename":"a\u0000b"}`), want: ErrUnsafePath},
		{name: "duplicate name", info: hfInfo(hfPlain("a", body), hfPlain("a", body)), files: map[string]string{"a": body}, want: ErrUnsafePath},
		{name: "negative size", info: hfInfo(`{"rfilename":"a","size":-5}`), want: ErrBadResponse},
		{name: "lfs without sha256", info: hfInfo(`{"rfilename":"a","lfs":{"size":1}}`), want: ErrBadResponse},
		{name: "no commit", info: `{"siblings":[]}`, want: ErrBadResponse},
		{name: "not json", info: `<html>`, want: ErrBadResponse},
		{name: "huge reply", info: hfInfo(hfPlain(strings.Repeat("a", 200), strings.Repeat("b", 40<<10))), edit: func(o *Options) { o.Limits.MaxAPIBytes = 256 }, want: ErrLimit},
		{name: "empty repository", info: hfInfo(), want: ErrNotFound},
		{name: "path not in repository", info: hfInfo(hfPlain("a", body)), ref: "hf://acme/model/missing.bin", want: ErrNotFound},
		{name: "other commit than asked", info: hfInfo(hfPlain("a", body)), ref: "hf://acme/model@ffffffffffffffffffffffffffffffffffffffff", want: ErrDigestMismatch},
		{name: "redirect to private host", info: hfInfo(hfPlain("a", body)), redirect: map[string]string{"a": "https://10.0.0.5/a?sig=" + secretToken}, want: ErrBlockedAddress},
		{name: "redirect to metadata", info: hfInfo(hfPlain("a", body)), redirect: map[string]string{"a": "https://169.254.169.254/latest"}, want: ErrBlockedAddress},
		{name: "redirect to plain http", info: hfInfo(hfPlain("a", body)), redirect: map[string]string{"a": "http://example.com/a"}, want: ErrRedirect},
		{name: "file missing", info: hfInfo(hfPlain("a", body)), want: ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &hfFake{info: tc.info, files: tc.files, redirect: tc.redirect}
			o := testOpts(t)
			if tc.edit != nil {
				tc.edit(&o)
			}
			h := &HuggingFace{Endpoint: fake.server(t).URL, TokenEnv: "T", Getenv: env("T", secretToken), Options: o}
			ref := tc.ref
			if ref == "" {
				ref = "hf://acme/model"
			}
			_, err := h.Fetch(context.Background(), ref)
			wantErr(t, err, tc.want)
			assertNoSecret(t, err)
			assertClean(t, o)
		})
	}
}

func TestHuggingFaceStatusAndConfig(t *testing.T) {
	for _, sc := range statusCases {
		o := testOpts(t)
		h := &HuggingFace{Endpoint: statusServer(t, sc.code).URL, TokenEnv: "T", Getenv: env("T", secretToken), Options: o}
		_, err := h.Fetch(context.Background(), "hf://acme/model")
		wantErr(t, err, sc.want)
		assertNoSecret(t, err)
		assertClean(t, o)
	}
	// Plain http is refused for anything that is not loopback.
	h := &HuggingFace{Endpoint: "http://hub.example.com", Options: testOpts(t)}
	_, err := h.Fetch(context.Background(), "hf://acme/model")
	wantErr(t, err, ErrInsecureURL)
}

func TestHuggingFaceTimeouts(t *testing.T) {
	fake := &hfFake{info: hfInfo(hfPlain("a", "x")), files: map[string]string{"a": "x"}, delay: 300 * time.Millisecond}
	srv := fake.server(t)
	// Per-request timeout.
	o := testOpts(t)
	o.Limits.RequestTimeout = 50 * time.Millisecond
	_, err := (&HuggingFace{Endpoint: srv.URL, Options: o}).Fetch(context.Background(), "hf://acme/model")
	wantErr(t, err, context.DeadlineExceeded)
	assertClean(t, o)
	// Total deadline.
	o = testOpts(t)
	o.Limits.TotalTimeout = 450 * time.Millisecond // info succeeds, the file does not
	_, err = (&HuggingFace{Endpoint: srv.URL, Options: o}).Fetch(context.Background(), "hf://acme/model")
	wantErr(t, err, context.DeadlineExceeded)
	assertClean(t, o)
}

func TestParseHFRef(t *testing.T) {
	good := map[string]HFRef{
		"hf://acme/model":                   {Org: "acme", Repo: "model", Revision: "main"},
		"HF://acme/model@v1.0":              {Org: "acme", Repo: "model", Revision: "v1.0"},
		"hf://acme/model@refs%2Fpr%2F7/a/b": {Org: "acme", Repo: "model", Revision: "refs/pr/7", Path: "a/b"},
		"hf://acme/model/onnx/model.onnx":   {Org: "acme", Repo: "model", Revision: "main", Path: "onnx/model.onnx"},
		"hf://a.b-c_d/M0del@" + hfCommit:    {Org: "a.b-c_d", Repo: "M0del", Revision: hfCommit},
		"hf://acme/model@main/dir/":         {Org: "acme", Repo: "model", Revision: "main", Path: "dir"},
	}
	for ref, want := range good {
		got, err := ParseHFRef(ref)
		if err != nil || got != want {
			t.Errorf("ParseHFRef(%q) = %+v, %v; want %+v", ref, got, err, want)
		}
	}
	for _, ref := range []string{"", "hf://", "hf://acme", "hf://acme/", "hf:///model", "hf://acme/model@", "hf://acme/model@../x",
		"hf://acme/model/../../etc", "hf://acme/model//x", "hf://token@acme/model", "hf://acme/model?x=1", "hf://acme/model#f",
		"hf://ac me/model", "hf://acme/mo\x00del", "hf://../model", "hf://acme/..", "hf://acme/model@-x", "hf://acme/model@a%00b",
		"hf://acme/model@%zz", "s3://acme/model", "hf://acme/model/a\\b", "hf://" + strings.Repeat("a", 97) + "/model"} {
		if got, err := ParseHFRef(ref); err == nil {
			t.Errorf("ParseHFRef(%q) accepted: %+v", ref, got)
		} else {
			wantErr(t, err, ErrBadReference)
		}
	}
}
