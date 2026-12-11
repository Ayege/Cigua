package registries

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tarEntry is one entry of a crafted layer archive.
type tarEntry struct {
	name string
	body string
	typ  byte   // 0 = regular file
	link string // link target
	pax  map[string]string
}

// tarball builds a tar archive, gzip-compressed when gz is set. The writer
// takes hostile names as they are.
func tarball(t testing.TB, gz bool, entries ...tarEntry) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Typeflag: typ, Linkname: e.link, Mode: 0o644, PAXRecords: e.pax}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %q: %v", e.name, err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if !gz {
		return buf.String()
	}
	return gzipped(t, buf.String())
}

func gzipped(t testing.TB, s string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// layer is a layer blob with its media type and annotations.
type layer struct {
	body, mediaType string
	ann             map[string]string
}

func (l layer) descriptor(t *testing.T) string {
	t.Helper()
	d := map[string]any{"mediaType": l.mediaType, "digest": digestPrefix + sha(l.body), "size": len(l.body)}
	if l.ann != nil {
		d["annotations"] = l.ann
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// layerRegistry serves a manifest of the given layers at tag v1.
func layerRegistry(t *testing.T, layers ...layer) *ociFake {
	t.Helper()
	descs := make([]string, len(layers))
	blobs := map[string]string{}
	for i, l := range layers {
		descs[i] = l.descriptor(t)
		blobs[digestPrefix+sha(l.body)] = l.body
	}
	return (&ociFake{manifests: map[string]string{"v1": ociManifestJSON(descs...)}, blobs: blobs}).start(t)
}

const (
	mtKitModel   = "application/vnd.kitops.modelkit.model.v1.tar+gzip"
	mtKitCode    = "application/vnd.kitops.modelkit.code.v1.tar"
	mtKitDocs    = "application/vnd.kitops.modelkit.docs.v1.raw"
	mtKitDataset = "application/vnd.kitops.modelkit.dataset.v1.raw+gzip"
	mtModelPack  = "application/vnd.cncf.model.weight.v1.tar"
	mtModelRaw   = "application/vnd.cncf.model.weight.v1.raw"
	mtDockerGzip = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	mtOCITarGzip = "application/vnd.oci.image.layer.v1.tar+gzip"
	mtOCITar     = "application/vnd.oci.image.layer.v1.tar"
)

func TestOCIUnpacksLayers(t *testing.T) {
	cases := []struct {
		name   string
		layers []layer
		want   map[string]string
	}{
		{
			name: "KitOps ModelKit",
			layers: []layer{
				{body: tarball(t, true, tarEntry{name: "model", typ: tar.TypeDir}, tarEntry{name: "model/weights.pkl", body: "PICKLE"}), mediaType: mtKitModel},
				{body: tarball(t, false, tarEntry{name: "./src/train.py", body: "print(1)"}), mediaType: mtKitCode},
				{body: "# card", mediaType: mtKitDocs, ann: map[string]string{ociFilePath: "./docs/README.md"}},
				{body: gzipped(t, "a,b\n1,2\n"), mediaType: mtKitDataset, ann: map[string]string{ociFilePath: "data/train.csv"}},
			},
			want: map[string]string{"model/weights.pkl": "PICKLE", "src/train.py": "print(1)", "docs/README.md": "# card", "data/train.csv": "a,b\n1,2\n"},
		},
		{
			name: "ModelPack",
			layers: []layer{
				{body: tarball(t, false, tarEntry{name: "weights/model.safetensors", body: "ST"}), mediaType: mtModelPack},
				{body: "{}", mediaType: mtModelRaw, ann: map[string]string{ociFilePath: "config.json"}},
				{body: "RAW", mediaType: mtModelRaw}, // no file path: named by digest
			},
			want: map[string]string{"weights/model.safetensors": "ST", "config.json": "{}", "blobs/sha256/" + sha("RAW"): "RAW"},
		},
		{
			// A KServe modelcar: a base image layer, then the model. Links,
			// devices and whiteouts are not written; a later layer's file
			// replaces an earlier one, as in the image's file system.
			name: "modelcar image",
			layers: []layer{
				{body: tarball(t, true,
					tarEntry{name: "bin/", typ: tar.TypeDir},
					tarEntry{name: "bin/busybox", body: "ELF"},
					tarEntry{name: "bin/sh", typ: tar.TypeLink, link: "bin/busybox"},
					tarEntry{name: "bin/ls", typ: tar.TypeSymlink, link: "busybox"},
					tarEntry{name: "dev/null", typ: tar.TypeChar},
					tarEntry{name: "run/fifo", typ: tar.TypeFifo},
					tarEntry{name: "etc/passwd", body: "root"}), mediaType: mtDockerGzip},
				{body: tarball(t, true,
					tarEntry{name: "models/", typ: tar.TypeDir},
					tarEntry{name: "models/model.bin", body: "WEIGHTS"},
					tarEntry{name: "etc/passwd", body: "root2"},
					tarEntry{name: "bin/.wh.ls"},
					tarEntry{name: "models/.wh..wh..opq"}), mediaType: mtOCITarGzip},
			},
			want: map[string]string{"bin/busybox": "ELF", "etc/passwd": "root2", "models/model.bin": "WEIGHTS"},
		},
		{
			// ORAS pushes a file with a tar media type whatever it holds, so
			// a titled layer is one file, unless ORAS marks it as a packed
			// directory.
			name: "ORAS file and directory",
			layers: []layer{
				{body: tarball(t, false, tarEntry{name: "inner.bin", body: "X"}), mediaType: mtOCITar, ann: map[string]string{ociTitle: "notes.tar"}},
				{body: tarball(t, true, tarEntry{name: "models/a.bin", body: "A"}), mediaType: mtOCITarGzip,
					ann: map[string]string{ociTitle: "models", orasUnpack: "true"}},
			},
			want: map[string]string{"notes.tar": tarball(t, false, tarEntry{name: "inner.bin", body: "X"}), "models/a.bin": "A"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := layerRegistry(t, tc.layers...)
			var log logBuf
			o := testOpts(t)
			o.Log = log.logf
			o.Limits.MaxFiles = 32 // every archive entry counts, links and directories included
			art, err := (&OCI{Options: o}).Fetch(context.Background(), f.ref(":v1"))
			if err != nil {
				t.Fatal(err)
			}
			got := readTree(t, art.Path)
			if len(got) != len(tc.want) {
				t.Errorf("tree = %v, want %v", got, tc.want)
			}
			for name, body := range tc.want {
				if got[name] != body {
					t.Errorf("%s = %q, want %q (tree %v)", name, got[name], body, got)
				}
			}
			if tc.name == "modelcar image" && !strings.Contains(log.String(), ": 4 links, devices and whiteouts not written") {
				t.Errorf("skipped entries are not logged: %s", log.String())
			}
		})
	}
}

// TestOCILayerLinksAreNeverCreated: a link in a layer is not created, so a
// later entry under its name cannot write outside the artifact.
func TestOCILayerLinksAreNeverCreated(t *testing.T) {
	outside := t.TempDir()
	f := layerRegistry(t, layer{mediaType: mtOCITar, body: tarball(t, false,
		tarEntry{name: "models", typ: tar.TypeSymlink, link: outside},
		tarEntry{name: "models/x.bin", body: "X"},
		tarEntry{name: "etc/shadow", typ: tar.TypeLink, link: "/etc/shadow"},
		tarEntry{name: "up", typ: tar.TypeSymlink, link: "../../.."})})
	art, err := (&OCI{Options: testOpts(t)}).Fetch(context.Background(), f.ref(":v1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, art.Path); len(got) != 1 || got["models/x.bin"] != "X" {
		t.Errorf("tree = %v", got)
	}
	if n, _ := readDirCount(outside); n != 0 {
		t.Errorf("a layer wrote %d entries through a symbolic link", n)
	}
	if fi, err := os.Lstat(filepath.Join(art.Path, "models")); err != nil || !fi.IsDir() {
		t.Errorf("models is not a plain directory: %v %v", fi, err)
	}
}

func TestOCIHostileLayers(t *testing.T) {
	ok := tarball(t, false, tarEntry{name: "m.bin", body: "M"})
	big := strings.Repeat("Z", 1500)
	manyDirs := make([]tarEntry, 9)
	for i := range manyDirs {
		manyDirs[i] = tarEntry{name: fmt.Sprintf("d%d/", i), typ: tar.TypeDir}
	}
	truncated := tarball(t, false, tarEntry{name: "m.bin", body: strings.Repeat("M", 1000)})[:700]
	cases := []struct {
		name  string
		layer layer
		serve string // blob bytes served instead of the layer's ("" = the layer's)
		want  error
	}{
		{name: "traversal", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "../../.ssh/authorized_keys", body: "k"})}, want: ErrUnsafePath},
		{name: "absolute path", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "/etc/passwd", body: "x"})}, want: ErrUnsafePath},
		{name: "backslash", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: `a\..\..\x`, body: "x"})}, want: ErrUnsafePath},
		{name: "dot segment inside", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "a/../../x", body: "x"})}, want: ErrUnsafePath},
		{name: "traversal symlink name", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "../x", typ: tar.TypeSymlink, link: "/etc"})}, want: ErrUnsafePath},
		{name: "raw file path traversal", layer: layer{mediaType: mtModelRaw, body: "x", ann: map[string]string{ociFilePath: "../x"}}, want: ErrUnsafePath},
		{name: "file over the file limit", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "big", body: big + big})}, want: ErrLimit},
		{name: "files over the total limit", layer: layer{mediaType: mtOCITarGzip, body: tarball(t, true,
			tarEntry{name: "a", body: big}, tarEntry{name: "b", body: big}, tarEntry{name: "c", body: big})}, want: ErrLimit},
		{name: "gzip bomb", layer: layer{mediaType: mtKitModel, body: tarball(t, true, tarEntry{name: "zeros", body: strings.Repeat("\x00", 1<<20)})}, want: ErrLimit},
		{name: "raw gzip bomb", layer: layer{mediaType: mtKitDataset, body: gzipped(t, strings.Repeat("\x00", 1<<20)), ann: map[string]string{ociFilePath: "z"}}, want: ErrLimit},
		{name: "pax header flood", layer: layer{mediaType: mtOCITarGzip, body: tarball(t, true,
			tarEntry{name: "m", body: "M", pax: map[string]string{"comment": strings.Repeat("p", 512<<10)}})}, want: ErrLimit},
		{name: "too many entries", layer: layer{mediaType: mtOCITar, body: tarball(t, false, manyDirs...)}, want: ErrLimit},
		{name: "duplicate in one layer", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "m", body: "evil"}, tarEntry{name: "m", body: "good"})}, want: ErrUnsafePath},
		{name: "file where a directory was", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "d/", typ: tar.TypeDir}, tarEntry{name: "d", body: "x"})}, want: ErrUnsafePath},
		{name: "digest mismatch", layer: layer{mediaType: mtOCITar, body: ok}, serve: tarball(t, false, tarEntry{name: "m.bin", body: "N"}), want: ErrDigestMismatch},
		{name: "longer than announced", layer: layer{mediaType: mtOCITar, body: ok}, serve: ok + strings.Repeat("\x00", 512), want: ErrDigestMismatch},
		{name: "not gzip", layer: layer{mediaType: mtOCITarGzip, body: ok}, want: ErrBadResponse},
		{name: "corrupt gzip", layer: layer{mediaType: mtOCITarGzip, body: gzipped(t, ok)[:30] + "garbage-garbage-garbage"}, want: ErrBadResponse},
		{name: "truncated tar", layer: layer{mediaType: mtOCITar, body: truncated}, want: ErrBadResponse},
		{name: "not a tar", layer: layer{mediaType: mtOCITar, body: strings.Repeat("not a tar archive ", 40)}, want: ErrBadResponse},
		{name: "zstd", layer: layer{mediaType: "application/vnd.oci.image.layer.v1.tar+zstd", body: ok}, want: ErrBadResponse},
		{name: "encrypted", layer: layer{mediaType: "application/vnd.oci.image.layer.v1.tar+gzip+encrypted", body: ok}, want: ErrBadResponse},
		{name: "kitops zstd raw", layer: layer{mediaType: "application/vnd.kitops.modelkit.model.v1.raw+zstd", body: ok}, want: ErrBadResponse},
		{name: "unknown entry type", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "x", typ: 'Z'})}, want: ErrBadResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := layerRegistry(t, layer{body: "{}", mediaType: mtModelRaw, ann: map[string]string{ociFilePath: "first.json"}}, tc.layer)
			if tc.serve != "" {
				f.blobs[digestPrefix+sha(tc.layer.body)] = tc.serve
			}
			o := testOpts(t)
			_, err := (&OCI{Options: o}).Fetch(context.Background(), f.ref(":v1"))
			wantErr(t, err, tc.want)
			assertNoSecret(t, err)
			assertClean(t, o)
		})
	}
}

func TestPlanLayer(t *testing.T) {
	hexd := sha("x")
	d := func(mt string, ann map[string]string) ociDescriptor {
		return ociDescriptor{MediaType: mt, Digest: digestPrefix + hexd, Annotations: ann}
	}
	cases := []struct {
		d    ociDescriptor
		want layerPlan
	}{
		{d(mtOCITar, nil), layerPlan{tar: true}},
		{d(mtOCITarGzip, nil), layerPlan{tar: true, gzip: true}},
		{d(mtDockerGzip, nil), layerPlan{tar: true, gzip: true}},
		{d("application/vnd.docker.image.rootfs.foreign.diff.tar.gzip", nil), layerPlan{tar: true, gzip: true}},
		{d("application/vnd.oci.image.layer.nondistributable.v1.tar+gzip", nil), layerPlan{tar: true, gzip: true}},
		{d(mtKitModel, nil), layerPlan{tar: true, gzip: true}},
		{d("APPLICATION/VND.KITOPS.MODELKIT.CODE.V1.TAR", nil), layerPlan{tar: true}},
		{d(mtKitDocs, map[string]string{ociFilePath: "README.md"}), layerPlan{name: "README.md"}},
		{d(mtKitDataset, map[string]string{ociFilePath: "d/x.csv"}), layerPlan{name: "d/x.csv", gzip: true}},
		{d(mtModelRaw, nil), layerPlan{name: "blobs/sha256/" + hexd, blob: true}},
		{d("application/octet-stream", nil), layerPlan{name: "blobs/sha256/" + hexd, blob: true}},
		{d("application/vnd.foo+zstd", nil), layerPlan{name: "blobs/sha256/" + hexd, blob: true}},
		{d(mtOCITar, map[string]string{ociTitle: "model.tar"}), layerPlan{name: "model.tar"}},
		{d(mtOCITarGzip, map[string]string{ociTitle: "dir", orasUnpack: "true"}), layerPlan{tar: true, gzip: true}},
	}
	for _, tc := range cases {
		got, err := planLayer(tc.d)
		if err != nil || got != tc.want {
			t.Errorf("planLayer(%q, %v) = %+v, %v; want %+v", tc.d.MediaType, tc.d.Annotations, got, err, tc.want)
		}
	}
	for _, bad := range []ociDescriptor{
		d("application/vnd.oci.image.layer.v1.tar+zstd", nil),
		d("application/vnd.kitops.modelkit.model.v1.raw+zstd", nil),
		d("application/vnd.oci.image.layer.v1.tar+encrypted", nil),
		d(mtOCITar, map[string]string{ociTitle: "../x"}),
		d(mtModelRaw, map[string]string{ociFilePath: "/etc/passwd"}),
		d(mtOCITar+"+zstd", map[string]string{ociTitle: "dir", orasUnpack: "true"}),
	} {
		if p, err := planLayer(bad); err == nil {
			t.Errorf("planLayer(%q, %v) accepted: %+v", bad.MediaType, bad.Annotations, p)
		}
	}
}
