package registries

import (
	"archive/tar"
	"bytes"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParseRef feeds untrusted references (CLI input, and artifact URIs taken
// from a Kubeflow Model Registry reply) to every reference parser.
func FuzzParseRef(f *testing.F) {
	for _, s := range []string{
		"hf://acme/model", "hf://acme/model@refs%2Fpr%2F1/onnx/model.onnx", "hf://acme/model@../../x", "hf://a/b/../../../etc/passwd",
		"mlflow://fraud%20model/3", "models:/m/1", "models:/m@champion", "mlflow://a%40b@c@d", "kfmr://fraud/v2", "kfmr://a%2Fb/v",
		"oci://ghcr.io/acme/model:v1@sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881", "oci://user:pw@host/repo",
		"https://example.com/m.bin?sig=abc", "https://user:pw@example.com/", "http://127.0.0.1/x", "file:///etc/passwd", "", "://", "hf://\x00/\x00",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ref string) {
		if r, err := ParseHFRef(ref); err == nil {
			if !validRepoName(r.Org) || !validRepoName(r.Repo) || !validRevision(r.Revision) {
				t.Fatalf("accepted an invalid name: %+v", r)
			}
			if r.Path != "" && !filepath.IsLocal(filepath.FromSlash(r.Path)) {
				t.Fatalf("accepted a path that is not local: %q", r.Path)
			}
			again, err := ParseHFRef(r.String())
			if err != nil || again != r {
				t.Fatalf("pinned form %q does not parse back: %+v %v", r.String(), again, err)
			}
		}
		for _, parse := range []func(string) (ModelVersionRef, error){ParseMLflowRef, ParseKubeflowRef} {
			if r, err := parse(ref); err == nil {
				if r.Model == "" || (r.Version == "") == (r.Alias == "") || strings.ContainsAny(r.Model+r.Version+r.Alias, "/\\\x00") {
					t.Fatalf("accepted an invalid model version: %+v", r)
				}
			}
		}
		if r, err := ParseOCIRef(ref); err == nil {
			if strings.ContainsAny(r.Host+r.Repo+r.Tag, "@ \\?#") || strings.Contains(r.Repo, "..") || (r.Tag == "" && r.Digest == "") {
				t.Fatalf("accepted an invalid OCI reference: %+v", r)
			}
			again, err := ParseOCIRef(r.String())
			if err != nil || again.Host != r.Host || again.Repo != r.Repo {
				t.Fatalf("rendered form %q does not parse back: %v", r.String(), err)
			}
		}
		if u, err := ParseHTTPSRef(ref); err == nil {
			if u.User != nil || u.Hostname() == "" || (u.Scheme != schemeHTTPS && !isLoopbackHost(u.Hostname())) {
				t.Fatalf("accepted an unsafe URL: %s", redactURL(u))
			}
			if strings.ContainsAny(redactURL(u), "?#") {
				t.Fatalf("redacted URL still has a query or user: %s", redactURL(u))
			}
		}
		_ = SchemeOf(ref)
		_ = schemeForError(ref)
	})
}

// FuzzDecodeReplies feeds untrusted registry replies to every JSON decoder
// and checks that whatever is accepted is safe to act on.
func FuzzDecodeReplies(f *testing.F) {
	for _, s := range []string{
		`{"sha":"0123456789abcdef0123456789abcdef01234567","siblings":[{"rfilename":"a/b","size":3,"lfs":{"sha256":"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","size":3}}]}`,
		`{"sha":"0123456789abcdef0123456789abcdef01234567","siblings":[{"rfilename":"../../x"}]}`,
		`{"model_version":{"name":"m","version":"1","status":"READY","source":"mlflow-artifacts:/1/a/artifacts/model"}}`,
		`{"model_version":{"name":"m","version":"../1","aliases":["champion"]}}`,
		`{"artifact_uri":"mlflow-artifacts:/1/a/artifacts/model"}`,
		`{"files":[{"path":"MLmodel","is_dir":false,"file_size":"12"},{"path":"../x","is_dir":true}]}`,
		`{"id":"7","name":"v2","state":"LIVE"}`,
		`{"items":[{"artifactType":"model-artifact","uri":"oci://r/x:v1","state":"LIVE"}],"nextPageToken":""}`,
		`{"schemaVersion":2,"layers":[{"digest":"sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","size":1,"annotations":{"org.opencontainers.image.title":"../x"}}]}`,
		`{"manifests":[{"digest":"sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","size":1,"platform":{"os":"linux","architecture":"amd64"}}]}`,
		`{"token":"abc","access_token":"def"}`,
		`{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwdw=="},"ghcr.io":{"username":"u","password":"p"}}}`,
		`{"credsStore":"desktop","credHelpers":{"gcr.io":"gcloud","https://x.dkr.ecr.eu-west-1.amazonaws.com":"../../bin/sh"}}`,
		`{}`, `[]`, `null`, `{"files":null}`, `{"siblings":[null]}`, `{"layers":[{}]}`, `{"file_size":1e400}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if repo, err := decodeHFModelInfo(b); err == nil {
			if !isHex(repo.Commit, 40) {
				t.Fatalf("accepted commit %q", repo.Commit)
			}
			for _, file := range repo.Files {
				if !filepath.IsLocal(filepath.FromSlash(file.Name)) || file.Size < -1 || (file.SHA256 != "" && !isHex(file.SHA256, 64)) {
					t.Fatalf("accepted an unsafe file: %+v", file)
				}
			}
			_ = selectHFFiles(repo.Files, "a")
		}
		_, _ = decodeMLflowVersion(b)
		if v, err := decodeMLflowAlias(b); err == nil && !validMLflowVersion(v) {
			t.Fatalf("accepted alias version %q", v)
		}
		if uri, err := decodeMLflowDownloadURI(b); err == nil {
			if root, ok, err := mlflowProxyRoot(uri, mustURL("https://mlflow.example")); err == nil && ok && !filepath.IsLocal(filepath.FromSlash(root)) {
				t.Fatalf("accepted an artifact root that is not local: %q", root)
			}
		}
		if entries, err := decodeMLflowList(b); err == nil {
			for _, e := range entries {
				if !filepath.IsLocal(filepath.FromSlash(e.Path)) || e.Size < -1 {
					t.Fatalf("accepted an unsafe entry: %+v", e)
				}
			}
		}
		if id, _, err := decodeKFResource(b); err == nil && !validKFID(id) {
			t.Fatalf("accepted id %q", id)
		}
		_, _ = decodeKFArtifacts(b)
		if m, _, err := decodeOCIManifest(b); err == nil {
			for _, d := range append(m.Layers, m.Manifests...) {
				if !validDigest(d.Digest) || d.Size < 0 {
					t.Fatalf("accepted an unsafe descriptor: %+v", d)
				}
			}
			_, _ = pickPlatform(m.Manifests, "")
		}
		if tok, err := decodeOCIToken(b); err == nil && strings.ContainsAny(tok, " \r\n") {
			t.Fatalf("accepted a token with whitespace")
		}
		_, _ = decodeDockerConfig(b)
		_, _ = parseChallenge(string(b))
	})
}

// FuzzSafeRelPath checks that an accepted name always stays inside a
// directory on any platform.
func FuzzSafeRelPath(f *testing.F) {
	for _, s := range []string{"a/b", "../x", "/abs", `a\b`, "a\x00b", "C:/x", "a/./b", "..", "con/aux", "a//b", strings.Repeat("a/", 40)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		got, err := safeRelPath(name)
		if err != nil {
			return
		}
		if got != name || !filepath.IsLocal(filepath.FromSlash(got)) || strings.ContainsAny(got, "\\\x00:") ||
			strings.HasPrefix(got, "/") || strings.Contains("/"+got+"/", "/../") {
			t.Fatalf("accepted an unsafe name: %q", name)
		}
	})
}

// FuzzUnpackTar feeds untrusted layer archives to the tar unpacker, a lower
// layer extracted and an upper one applied as an image layer (its whiteouts
// remove what the lower one wrote, B544), and checks that whatever it writes
// is plain directories and regular files inside the fetch directory, within
// the limits, and that the files on disk are the files it counts.
func FuzzUnpackTar(f *testing.F) {
	for _, seed := range [][2][]tarEntry{
		{{{name: "model/weights.pkl", body: "PICKLE"}, {name: "./src/", typ: tar.TypeDir}}, {{name: "model/.wh.weights.pkl"}, {name: "src/.wh..wh..opq"}}},
		{{{name: "../../x", body: "x"}, {name: "/abs", body: "x"}}, {{name: ".wh."}, {name: "a/.wh.."}}},
		{{{name: "l", typ: tar.TypeSymlink, link: "/etc"}, {name: "l/passwd", body: "x"}, {name: "h", typ: tar.TypeLink, link: "/etc/shadow"}}, {{name: ".wh.l"}, {name: "l", body: "f"}}},
		{{{name: "m", body: "a"}, {name: "m", body: "b"}, {name: "bin/.wh.ls"}}, {{name: ".wh..wh..opq"}, {name: "m", body: "c"}}},
		{{{name: "d/a", body: "A"}, {name: "d/e/b", body: "B"}}, {{name: ".wh.d"}, {name: "d", body: "file where a directory was"}}},
		{{{name: "p", body: "P", pax: map[string]string{"comment": strings.Repeat("c", 4096)}}}, nil},
	} {
		f.Add([]byte(tarball(f, false, seed[0]...)), []byte(tarball(f, false, seed[1]...)))
	}
	parent := f.TempDir() // one parent: a temporary directory per input is slow on macOS
	f.Fuzz(func(t *testing.T, lower, upper []byte) {
		lim := Limits{MaxTotalBytes: 1 << 16, MaxFileBytes: 1 << 14, MaxFiles: 64}.withDefaults()
		dst, err := newDest(lim, parent)
		if err != nil {
			t.Fatal(err)
		}
		defer dst.discard()
		if _, err := unpackTar(dst, bytes.NewReader(lower), false); err == nil {
			_, _ = unpackTar(dst, bytes.NewReader(upper), true)
		}
		if dst.total > lim.MaxTotalBytes || len(dst.sums) > lim.MaxFiles || dst.entries > lim.MaxFiles+1 {
			t.Fatalf("limits passed: %d bytes, %d files, %d entries", dst.total, len(dst.sums), dst.entries)
		}
		files := 0
		err = filepath.WalkDir(dst.dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsDir() && !d.Type().IsRegular() {
				t.Fatalf("wrote %s with type %v", p, d.Type())
			}
			rel, rerr := filepath.Rel(dst.dir, p)
			if rerr != nil || !filepath.IsLocal(rel) && rel != "." {
				t.Fatalf("wrote %s outside the directory", p)
			}
			if d.Type().IsRegular() {
				if _, ok := dst.sums[filepath.ToSlash(rel)]; !ok {
					t.Fatalf("%s is on disk but not counted", rel)
				}
				files++
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if files != len(dst.sums) {
			t.Fatalf("%d files on disk, %d counted", files, len(dst.sums))
		}
	})
}
