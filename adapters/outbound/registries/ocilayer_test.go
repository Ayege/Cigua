package registries

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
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
	mtOCITarZstd = "application/vnd.oci.image.layer.v1.tar+zstd"
	mtDockerZstd = "application/vnd.docker.image.rootfs.diff.tar.zstd"
	mtKitZstd    = "application/vnd.kitops.modelkit.model.v1.tar+zstd"
	mtRawZstd    = "application/vnd.kitops.modelkit.dataset.v1.raw+zstd"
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
			// A KServe modelcar: a base image layer, then the model. Links
			// and devices are not written, nor whiteouts, which here hide
			// nothing an earlier layer wrote; a later layer's file replaces
			// an earlier one, as in the image's file system.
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
			if tc.name == "modelcar image" && !strings.Contains(log.String(), ": 4 links and devices not written") {
				t.Errorf("skipped entries are not logged: %s", log.String())
			}
		})
	}
}

// TestOCIWhiteouts: in a container image layer a whiteout removes
// what earlier layers wrote, as the container runtime does (OCI image spec,
// layer.md): .wh.NAME a file or a directory, .wh..wh..opq the children of
// its directory, never what its own layer wrote. The removed files are named
// in the fetch log. KitOps, ModelPack and ORAS layers are extracted, not
// applied, so there a .wh. name is an ordinary file and is written.
func TestOCIWhiteouts(t *testing.T) {
	cases := []struct {
		name   string
		layers []layer
		want   map[string]string
		log    string
	}{
		{
			name: "image layers",
			layers: []layer{
				{body: tarball(t, true,
					tarEntry{name: "bin/busybox", body: "ELF"},
					tarEntry{name: "etc/passwd", body: "root"},
					tarEntry{name: "models/old.bin", body: "OLD"},
					tarEntry{name: "models/sub/x.bin", body: "X"},
					tarEntry{name: "opt/tool/a", body: "A"},
					tarEntry{name: "opt/tool/b", body: "B"},
					tarEntry{name: "keep/k", body: "K"}), mediaType: mtOCITarGzip},
				{body: tarball(t, false,
					tarEntry{name: "etc/.wh.passwd"},
					tarEntry{name: "etc/.wh.ghost"}, // nothing to remove
					tarEntry{name: "models/.wh..wh..opq"},
					tarEntry{name: "models/new.bin", body: "NEW"},
					tarEntry{name: "opt/.wh.tool"},
					tarEntry{name: "keep/.wh.k2"},                     // its own layer's file stays
					tarEntry{name: "keep/k2", body: "K2"}), mediaType: mtOCITar},
				{body: tarball(t, true, tarEntry{name: "opt/tool", body: "T"}), mediaType: mtDockerGzip}, // a file where a removed directory was
			},
			want: map[string]string{"bin/busybox": "ELF", "models/new.bin": "NEW", "opt/tool": "T", "keep/k": "K", "keep/k2": "K2"},
			log:  ": whiteouts removed 5 files of earlier layers: etc/passwd, models/old.bin, models/sub/x.bin, opt/tool/a, opt/tool/b\n",
		},
		{
			name: "opaque whiteout at the root",
			layers: []layer{
				{body: tarball(t, false, tarEntry{name: "a", body: "A"}, tarEntry{name: "d/b", body: "B"}), mediaType: mtOCITar},
				{body: tarball(t, false, tarEntry{name: ".wh..wh..opq"}, tarEntry{name: "c", body: "C"}), mediaType: mtOCITar},
			},
			want: map[string]string{"c": "C"},
			log:  ": whiteouts removed 2 files of earlier layers: a, d/b\n",
		},
		{
			name: "ModelKit",
			layers: []layer{
				{body: tarball(t, true, tarEntry{name: "model/weights.pkl", body: "PICKLE"}), mediaType: mtKitModel},
				{body: tarball(t, false, tarEntry{name: "model/.wh.weights.pkl", body: "PICKLE2"}), mediaType: mtKitCode},
				{body: tarball(t, true, tarEntry{name: "d/.wh..wh..opq", body: "P"}), mediaType: mtOCITarGzip, ann: map[string]string{ociTitle: "d", orasUnpack: "true"}},
			},
			want: map[string]string{"model/weights.pkl": "PICKLE", "model/.wh.weights.pkl": "PICKLE2", "d/.wh..wh..opq": "P"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := layerRegistry(t, tc.layers...)
			var log logBuf
			o := testOpts(t)
			o.Log = log.logf
			o.Limits.MaxFiles, o.Limits.MaxTotalBytes = 32, 1<<20
			art, err := (&OCI{Options: o}).Fetch(context.Background(), f.ref(":v1"))
			if err != nil {
				t.Fatal(err)
			}
			if got := readTree(t, art.Path); !maps.Equal(got, tc.want) {
				t.Errorf("tree = %v, want %v", got, tc.want)
			}
			if tc.log != "" && !strings.Contains(log.String(), tc.log) || tc.log == "" && strings.Contains(log.String(), "whiteouts") {
				t.Errorf("log %q, want %q", log.String(), tc.log)
			}
		})
	}
}

// TestWhiteoutOfAnotherSpelling: a whiteout removes files by the
// exact name they were written under. On a file system that ignores case
// (macOS, Windows), .wh.A must not reach the file a, which the image keeps:
// the file would be counted but missing from the scan.
func TestWhiteoutOfAnotherSpelling(t *testing.T) {
	for _, tc := range []struct {
		upper []tarEntry
		want  []string
	}{
		{[]tarEntry{{name: ".wh.A"}}, []string{"a", "d/x", "d/y"}},
		{[]tarEntry{{name: "d/own", body: "O"}, {name: "D/.wh.OWN"}}, []string{"a", "d/own", "d/x", "d/y"}},
		{[]tarEntry{{name: ".wh.D"}}, []string{"a", "d/x", "d/y"}},
		{[]tarEntry{{name: ".wh.d"}}, []string{"a"}},
	} {
		dst, err := newDest(Limits{}.withDefaults(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer dst.discard()
		lower := tarball(t, false, tarEntry{name: "a", body: "A"}, tarEntry{name: "d/x", body: "X"}, tarEntry{name: "d/y", body: "Y"}, tarEntry{name: "d/empty/", typ: tar.TypeDir})
		if _, err := unpackTar(dst, strings.NewReader(lower), true); err != nil {
			t.Fatal(err)
		}
		if _, err := unpackTar(dst, strings.NewReader(tarball(t, false, tc.upper...)), true); err != nil {
			t.Errorf("%v: %v", tc.upper, err)
		}
		if got := slices.Sorted(maps.Keys(dst.sums)); !slices.Equal(got, tc.want) {
			t.Errorf("%v: counted %q, want %q", tc.upper, got, tc.want)
		}
		for name := range dst.sums {
			if fi, err := os.Lstat(filepath.Join(dst.dir, name)); err != nil || !fi.Mode().IsRegular() {
				t.Errorf("%v: %s is counted but not on disk: %v", tc.upper, name, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(dst.dir, "d")); tc.want[len(tc.want)-1] == "a" && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%v: directory d is left (%v), so a later layer cannot write a file d", tc.upper, err)
		}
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
		{name: "encrypted", layer: layer{mediaType: "application/vnd.oci.image.layer.v1.tar+gzip+encrypted", body: ok}, want: ErrBadResponse},
		{name: "encrypted zstd", layer: layer{mediaType: mtOCITarZstd + "+encrypted", body: zstded(t, ok)}, want: ErrBadResponse},
		{name: "unknown entry type", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "x", typ: 'Z'})}, want: ErrBadResponse},
		{name: "whiteout without a name", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "x/.wh."})}, want: ErrBadResponse},
		{name: "whiteout of its directory", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "x/.wh.."})}, want: ErrUnsafePath},
		{name: "whiteout of the parent", layer: layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "x/.wh..."})}, want: ErrUnsafePath},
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
		{d(mtOCITar, nil), layerPlan{tar: true, changeset: true}},
		{d(mtOCITarGzip, nil), layerPlan{tar: true, gzip: true, changeset: true}},
		{d(mtDockerGzip, nil), layerPlan{tar: true, gzip: true, changeset: true}},
		{d("application/vnd.docker.image.rootfs.foreign.diff.tar.gzip", nil), layerPlan{tar: true, gzip: true, changeset: true}},
		{d("application/vnd.oci.image.layer.nondistributable.v1.tar+gzip", nil), layerPlan{tar: true, gzip: true, changeset: true}},
		{d(mtKitModel, nil), layerPlan{tar: true, gzip: true}},
		{d("APPLICATION/VND.KITOPS.MODELKIT.CODE.V1.TAR", nil), layerPlan{tar: true}},
		{d(mtKitDocs, map[string]string{ociFilePath: "README.md"}), layerPlan{name: "README.md"}},
		{d(mtKitDataset, map[string]string{ociFilePath: "d/x.csv"}), layerPlan{name: "d/x.csv", gzip: true}},
		{d(mtModelRaw, nil), layerPlan{name: "blobs/sha256/" + hexd, blob: true}},
		{d("application/octet-stream", nil), layerPlan{name: "blobs/sha256/" + hexd, blob: true}},
		{d("application/vnd.foo+zstd", nil), layerPlan{name: "blobs/sha256/" + hexd, blob: true}},
		{d(mtOCITarZstd, nil), layerPlan{tar: true, zstd: true, changeset: true}},
		{d(mtDockerZstd, nil), layerPlan{tar: true, zstd: true, changeset: true}},
		{d(strings.ToUpper(mtKitZstd), nil), layerPlan{tar: true, zstd: true}},
		{d(mtRawZstd, map[string]string{ociFilePath: "d/x.csv"}), layerPlan{name: "d/x.csv", zstd: true}},
		{d(mtRawZstd, nil), layerPlan{name: "blobs/sha256/" + hexd, blob: true, zstd: true}},
		{d(mtOCITarZstd, map[string]string{ociTitle: "dir", orasUnpack: "true"}), layerPlan{tar: true, zstd: true}},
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
		d(mtOCITarZstd+"+encrypted", nil),
		d(mtOCITarZstd+"+gzip", nil),
		d(mtRawZstd[:len(mtRawZstd)-1], nil), // "+zst"
		d("application/vnd.oci.image.layer.v1.tar+encrypted", nil),
		d(mtOCITar, map[string]string{ociTitle: "../x"}),
		d(mtModelRaw, map[string]string{ociFilePath: "/etc/passwd"}),
		d(mtOCITar+"+lz4", map[string]string{ociTitle: "dir", orasUnpack: "true"}),
	} {
		if p, err := planLayer(bad); err == nil {
			t.Errorf("planLayer(%q, %v) accepted: %+v", bad.MediaType, bad.Annotations, p)
		}
	}
}
