package registries

import (
	"archive/tar"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// zstded compresses s as one zstd frame with a checksum. Only tests encode.
func zstded(t testing.TB, s string) string {
	t.Helper()
	zw, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	out := string(zw.EncodeAll([]byte(s), nil))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

const zstdMagic = "\x28\xb5\x2f\xfd"

// Window descriptors of a crafted frame (RFC 8878, 3.1.1.1.2): an exponent
// over 1 KiB in the high five bits, eighths of it in the low three.
const (
	window128MiB = 17 << 3
	window144MiB = 17<<3 | 1
	window2TiB   = 31 << 3
)

// zstdFrame builds a frame of one raw block that declares the window
// descriptor window, and the dictionary dict when it is not 0. It has no
// checksum and no content size.
func zstdFrame(window, dict byte, body string) string {
	head := []byte{0, window}
	if dict != 0 {
		head = []byte{1, window, dict}
	}
	n := len(body)<<3 | 1 // last block, raw
	return zstdMagic + string(head) + string([]byte{byte(n), byte(n >> 8), byte(n >> 16)}) + body
}

// skippable builds a skippable frame of variant v (0 to 15).
func skippable(v byte, body string) string {
	return string([]byte{0x50 | v, 0x2a, 0x4d, 0x18}) + string(binary.LittleEndian.AppendUint32(nil, uint32(len(body)))) + body
}

// fetchLayers fetches an artifact of the given layers and returns its files.
func fetchLayers(t *testing.T, layers ...layer) (map[string]string, error) {
	t.Helper()
	o := testOpts(t)
	o.Limits.MaxFiles, o.Limits.MaxTotalBytes, o.Limits.MaxFileBytes = 32, 1<<20, 1<<20
	art, err := (&OCI{Options: o}).Fetch(context.Background(), layerRegistry(t, layers...).ref(":v1"))
	if err != nil {
		assertClean(t, o)
		return nil, err
	}
	return readTree(t, art.Path), nil
}

// TestZstdLayerMatchesItsGzipTwin: the same layer compressed with zstd gives
// the files its gzip form gives, whiteouts and links included, for every
// media type that names zstd and however the stream is cut into frames.
func TestZstdLayerMatchesItsGzipTwin(t *testing.T) {
	base := layer{mediaType: mtOCITar, body: tarball(t, false, tarEntry{name: "etc/passwd", body: "root"}, tarEntry{name: "old/m.bin", body: "OLD"})}
	archive := tarball(t, false,
		tarEntry{name: "models/", typ: tar.TypeDir},
		tarEntry{name: "models/m.bin", body: strings.Repeat("WEIGHTS", 3000)},
		tarEntry{name: "link", typ: tar.TypeSymlink, link: "/etc/passwd"},
		tarEntry{name: "etc/.wh.passwd"},
		tarEntry{name: "old/.wh..wh..opq"})
	raw := strings.Repeat("a,b\n", 5000)
	file := map[string]string{ociFilePath: "data/train.csv"}
	packed := map[string]string{ociTitle: "dir", orasUnpack: "true"}
	half := len(archive) / 2
	for _, tc := range []struct {
		name       string
		gzip, zstd layer
	}{
		{"OCI image", layer{mediaType: mtOCITarGzip, body: gzipped(t, archive)}, layer{mediaType: mtOCITarZstd, body: zstded(t, archive)}},
		{"Docker image", layer{mediaType: mtDockerGzip, body: gzipped(t, archive)}, layer{mediaType: mtDockerZstd, body: zstded(t, archive)}},
		{"KitOps", layer{mediaType: mtKitModel, body: gzipped(t, archive)}, layer{mediaType: mtKitZstd, body: zstded(t, archive)}},
		{"ORAS packed directory", layer{mediaType: mtOCITarGzip, body: gzipped(t, archive), ann: packed}, layer{mediaType: mtOCITarZstd, body: zstded(t, archive), ann: packed}},
		{"raw", layer{mediaType: mtKitDataset, body: gzipped(t, raw), ann: file}, layer{mediaType: mtRawZstd, body: zstded(t, raw), ann: file}},
		{"concatenated frames", layer{mediaType: mtOCITarGzip, body: gzipped(t, archive)},
			layer{mediaType: mtOCITarZstd, body: zstded(t, archive[:half]) + zstded(t, archive[half:])}},
		{"skippable frames around", layer{mediaType: mtOCITarGzip, body: gzipped(t, archive)},
			layer{mediaType: mtOCITarZstd, body: skippable(0, "index") + zstded(t, archive) + skippable(15, "table of contents")}},
		{"window at the cap", layer{mediaType: mtKitDataset, body: gzipped(t, "x"), ann: file},
			layer{mediaType: mtRawZstd, body: zstdFrame(window128MiB, 0, "x"), ann: file}},
		{"empty file", layer{mediaType: mtKitDataset, body: gzipped(t, ""), ann: file}, layer{mediaType: mtRawZstd, body: zstdFrame(0, 0, ""), ann: file}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := fetchLayers(t, base, tc.gzip)
			if err != nil {
				t.Fatal(err)
			}
			got, err := fetchLayers(t, base, tc.zstd)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, want) {
				t.Errorf("zstd gives %d files, gzip %d", len(got), len(want))
			}
		})
	}
}

func TestHostileZstdLayers(t *testing.T) {
	ok := tarball(t, false, tarEntry{name: "m.bin", body: strings.Repeat("M", 3000)})
	badSum := []byte(zstded(t, ok))
	badSum[len(badSum)-1] ^= 1
	file := map[string]string{ociFilePath: "z"}
	dirs := make([]tarEntry, 40)
	for i := range dirs {
		dirs[i] = tarEntry{name: fmt.Sprintf("d%d/", i), typ: tar.TypeDir}
	}
	zeros := strings.Repeat("\x00", 8<<20)
	tarOf := func(e ...tarEntry) layer {
		return layer{mediaType: mtOCITarZstd, body: zstded(t, tarball(t, false, e...))}
	}
	for _, tc := range []struct {
		name  string
		layer layer
		want  error
	}{
		{"window over the cap", layer{mediaType: mtOCITarZstd, body: zstdFrame(window144MiB, 0, ok)}, ErrLimit},
		{"largest window", layer{mediaType: mtRawZstd, body: zstdFrame(window2TiB, 0, "x"), ann: file}, ErrLimit},
		{"content size over the cap in a single segment", layer{mediaType: mtRawZstd, ann: file,
			body: zstdMagic + "\xa0" + string(binary.LittleEndian.AppendUint32(nil, 1<<30)) + "\x09\x00\x00x"}, ErrLimit},
		{"second frame over the cap", layer{mediaType: mtRawZstd, body: zstded(t, "x") + zstdFrame(window144MiB, 0, "y"), ann: file}, ErrLimit},
		{"tar bomb", tarOf(tarEntry{name: "zeros", body: zeros}), ErrLimit},
		{"raw bomb", layer{mediaType: mtRawZstd, body: zstded(t, zeros), ann: file}, ErrLimit},
		{"pax header flood", tarOf(tarEntry{name: "m", body: "M", pax: map[string]string{"comment": strings.Repeat("p", 900<<10)}},
			tarEntry{name: "n", body: "N", pax: map[string]string{"comment": strings.Repeat("p", 900<<10)}}), ErrLimit},
		{"bomb after the archive's end", layer{mediaType: mtOCITarZstd, body: zstded(t, ok+zeros)}, ErrLimit},
		{"too many entries", tarOf(dirs...), ErrLimit},
		{"traversal", tarOf(tarEntry{name: "../../.ssh/authorized_keys", body: "k"}), ErrUnsafePath},
		{"absolute path", tarOf(tarEntry{name: "/etc/passwd", body: "x"}), ErrUnsafePath},
		{"traversal in a link's name", tarOf(tarEntry{name: "../x", typ: tar.TypeSymlink, link: "/etc"}), ErrUnsafePath},
		{"duplicate in one layer", tarOf(tarEntry{name: "m", body: "evil"}, tarEntry{name: "m", body: "good"}), ErrUnsafePath},
		{"truncated frame", layer{mediaType: mtOCITarZstd, body: zstded(t, ok)[:40]}, ErrBadResponse},
		{"truncated checksum", layer{mediaType: mtOCITarZstd, body: zstded(t, ok)[:len(badSum)-2]}, ErrBadResponse},
		{"bad checksum", layer{mediaType: mtOCITarZstd, body: string(badSum)}, ErrBadResponse},
		{"bad checksum of a raw layer", layer{mediaType: mtRawZstd, body: string(badSum), ann: file}, ErrBadResponse},
		{"bad checksum after the archive's end", layer{mediaType: mtOCITarZstd, body: zstded(t, ok) + string(badSum)}, ErrBadResponse},
		{"trailing garbage", layer{mediaType: mtOCITarZstd, body: zstded(t, ok) + "x"}, ErrBadResponse},
		{"dictionary", layer{mediaType: mtRawZstd, body: zstdFrame(0, 7, "x"), ann: file}, ErrBadResponse},
		{"gzip bytes under zstd", layer{mediaType: mtOCITarZstd, body: gzipped(t, ok)}, ErrBadResponse},
		{"tar bytes under zstd", layer{mediaType: mtOCITarZstd, body: ok}, ErrBadResponse},
		{"zstd bytes under gzip", layer{mediaType: mtOCITarGzip, body: zstded(t, ok)}, ErrBadResponse},
		{"zstd bytes under tar", layer{mediaType: mtOCITar, body: zstded(t, ok)}, ErrBadResponse},
		{"empty tar layer", layer{mediaType: mtOCITarZstd}, ErrBadResponse},
		{"empty raw layer", layer{mediaType: mtRawZstd, ann: file}, ErrBadResponse},
		{"skippable frame cut short", layer{mediaType: mtRawZstd, body: skippable(0, "index")[:10], ann: file}, ErrBadResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := layer{body: "{}", mediaType: mtModelRaw, ann: map[string]string{ociFilePath: "first.json"}}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := fetchLayers(t, first, tc.layer)
			runtime.ReadMemStats(&after)
			wantErr(t, err, tc.want)
			// A frame over the cap is refused before its window is allocated.
			if n := after.TotalAlloc - before.TotalAlloc; n > 64<<20 {
				t.Errorf("allocated %d MiB", n>>20)
			}
		})
	}
}

// TestZstdLayerLinksAreNeverCreated: as in a gzip layer, a link is not
// created, so a later entry under its name stays in the artifact.
func TestZstdLayerLinksAreNeverCreated(t *testing.T) {
	outside := t.TempDir()
	got, err := fetchLayers(t, layer{mediaType: mtOCITarZstd, body: zstded(t, tarball(t, false,
		tarEntry{name: "models", typ: tar.TypeSymlink, link: outside},
		tarEntry{name: "models/x.bin", body: "X"},
		tarEntry{name: "etc/shadow", typ: tar.TypeLink, link: "/etc/shadow"}))})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, map[string]string{"models/x.bin": "X"}) {
		t.Errorf("tree = %v", got)
	}
	if n, _ := readDirCount(outside); n != 0 {
		t.Errorf("a layer wrote %d entries through a symbolic link", n)
	}
}
