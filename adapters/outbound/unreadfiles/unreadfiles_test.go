package unreadfiles

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

var formats = []domain.ModelFormat{
	{Name: "Python pickle", Extensions: []string{".pkl"}},
	{Name: "PyTorch", Extensions: []string{".pt", ".bin", ".ckpt"}},
	{Name: "Core ML", Extensions: []string{".mlmodel"}, Dirs: []string{".mlpackage"}},
	{Name: "TensorFlow Lite", Extensions: []string{".tflite"}},
}

var claims = []domain.ReadClaim{
	{Extensions: []string{".pkl", ".pt", ".ckpt", ".bin"}, Content: []string{domain.ContentPickle, domain.ContentArchive}},
	{Content: []string{domain.ContentPickleHeader, domain.ContentArchive}},
}

// Samples that are bytes and never loaded: a pickle that runs a command, and
// what the zstd and compress tools wrap round one.
const (
	evil    = "cos\nsystem\n(S'id'\ntR."
	zstd    = "\x28\xb5\x2f\xfd\x24\x08\x41\x00\x00" + evil
	pressed = "\x1f\x9d\x90" + evil
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func find(t *testing.T, root string, limit int) ([]domain.UnreadFile, int) {
	t.Helper()
	files, total, err := Finder{}.Unread(context.Background(), root, formats, claims, limit)
	if err != nil {
		t.Fatal(err)
	}
	return files, total
}

func rels(files []domain.UnreadFile) []string {
	var out []string
	for _, f := range files {
		out = append(out, f.Rel+" ("+f.Format+")")
	}
	return out
}

// The three cases of the row, and what a scan must not list.
func TestUnreadFilesOfTheFormatsNoScannerReads(t *testing.T) {
	root := t.TempDir()
	write(t, root, "models/face.mlmodel", "coreml")
	write(t, root, "models/Seg.mlpackage/Manifest.json", "{}")
	write(t, root, "models/Seg.mlpackage/Data/com.apple.CoreML/model.mlmodel", "coreml")
	write(t, root, "models/Seg.mlpackage/Data/com.apple.CoreML/weights/weight.bin", "\x00\x01raw")
	write(t, root, "mobile/m.tflite", "TFL3")
	write(t, root, "w/raw.bin", "\x00\x01\x02 raw tensors")
	write(t, root, "w/ok.bin", "\x80\x02}q\x00.")
	write(t, root, "w/zip.bin", "PK\x03\x04")
	write(t, root, "clf.pkl", "\x80\x04N.")
	write(t, root, "net.pt", "\x80\x02N.")
	write(t, root, "tf1.ckpt", "\x00\x01 a raw TensorFlow 1 checkpoint is no pickle")
	write(t, root, "renamed.tflite", "\x80\x04N.")
	// None of these is an AI file.
	write(t, root, "README.md", "# model.tflite")
	write(t, root, "main.go", "package main")
	write(t, root, "model.tflite.txt", "x")
	write(t, root, "docs/model.mlmodel.md", "x")
	write(t, root, "empty.tflite", "")
	// The scanners do not look in these.
	write(t, root, ".git/hooks/x.tflite", "x")
	write(t, root, "node_modules/p/m.tflite", "x")
	write(t, root, ".venv/lib/m.tflite", "x")

	files, total := find(t, root, 100)
	want := []string{
		"mobile/m.tflite (TensorFlow Lite)",
		"models/Seg.mlpackage (Core ML)",
		"models/face.mlmodel (Core ML)",
		"tf1.ckpt (PyTorch)",
		"w/raw.bin (PyTorch)",
	}
	if got := rels(files); !slices.Equal(got, want) || total != 5 {
		t.Errorf("got %q (total %d), want %q", got, total, want)
	}
	if k := files[4].Kinds; !slices.Equal(k, []string{"pickle", "archive"}) {
		t.Errorf("kinds %v", k)
	}
}

// The package is one unit; its files are not listed one by one.
func TestAFolderFormatIsOneUnit(t *testing.T) {
	root := t.TempDir()
	write(t, root, "A.MLPACKAGE/Data/x.mlmodel", "x")
	write(t, root, "A.MLPACKAGE/Data/w.bin", "\x00\x00")
	files, total := find(t, root, 100)
	if got := rels(files); !slices.Equal(got, []string{"A.MLPACKAGE (Core ML)"}) || total != 1 {
		t.Errorf("%q", got)
	}
}

// Another case and a compressed copy name the same format.
func TestNamesInAnotherCaseAndCompressed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "A.TFLite", "x")
	write(t, root, "b.tflite.gz", "\x1f\x8b")
	write(t, root, "c.pkl.gz", "\x1f\x8b")
	write(t, root, "d.bin.gz", "\x1f\x8b")
	files, _ := find(t, root, 100)
	if got := rels(files); !slices.Equal(got, []string{"A.TFLite (TensorFlow Lite)", "b.tflite.gz (TensorFlow Lite)"}) {
		t.Errorf("%q", got)
	}
}

// The scanners do not follow a link, so a model behind one is not read: a
// link is judged by its own name and by its target's, and a link to a folder
// that the walk does not reach is listed whatever it is called.
func TestALinkToAModelIsNotRead(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write(t, outside, "real.pkl", "\x80\x04N.")
	write(t, outside, "pkg/x.mlmodel", "x")
	write(t, outside, "models/evil.pkl", evil)
	write(t, outside, "m.tflite", "TFL3")
	write(t, outside, "notes.txt", "x")
	write(t, root, "inside/real.tflite", "TFL3")
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skip(err)
		}
	}
	link(filepath.Join(outside, "real.pkl"), "link.pkl")
	link(filepath.Join(outside, "pkg"), "Dir.mlpackage")
	// A name with no extension, for a model or a folder with models in it.
	link(filepath.Join(outside, "m.tflite"), "weights")
	link(filepath.Join(outside, "models"), "models")
	link(outside, "elsewhere")
	// A chain is judged by what it comes to.
	link("weights", "second")
	// Not models: a link to a file that is none, and a link in the tree,
	// whose target is judged where it is.
	link(filepath.Join(outside, "notes.txt"), "notes")
	link("inside", "alias")
	link(filepath.Join("inside", "real.tflite"), "again.tflite")
	// A link that leads nowhere, and one that leads to itself, are judged by
	// their names.
	link(filepath.Join(outside, "gone.pkl"), "dangling.pkl")
	link("loop.tflite", "loop.tflite")
	// The scanners do not look in these, so a link to them is not a model
	// that they reach.
	write(t, root, "node_modules/p/m.tflite", "x")
	link(filepath.Join("node_modules", "p"), "vendored")
	files, _ := find(t, root, 100)
	want := []string{
		"Dir.mlpackage (Core ML)", "dangling.pkl (Python pickle)", "elsewhere ()", "inside/real.tflite (TensorFlow Lite)", "link.pkl (Python pickle)", "loop.tflite (TensorFlow Lite)",
		"models ()", "second (TensorFlow Lite)", "vendored ()", "weights (TensorFlow Lite)",
	}
	if got := rels(files); !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	for _, f := range files {
		if !f.Link && f.Rel != "inside/real.tflite" {
			t.Errorf("%s is not a link", f.Rel)
		}
	}
}

// A link given as the target of the scan is judged the same way.
func TestALinkAsTheTargetIsJudgedByItsTarget(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "m.tflite", "TFL3")
	write(t, dir, "n.txt", "x")
	for name, target := range map[string]string{"weights": "m.tflite", "plain": "n.txt"} {
		if err := os.Symlink(filepath.Join(dir, target), filepath.Join(dir, name)); err != nil {
			t.Skip(err)
		}
	}
	for name, want := range map[string]int{"weights": 1, "plain": 0} {
		if files, _ := find(t, filepath.Join(dir, name), 100); len(files) != want {
			t.Errorf("%s: %+v", name, files)
		}
	}
}

// What the zstd and compress tools write is read by no scanner, whatever the
// name says (pandas reads .pkl.zst by the extension), and is listed with the
// reason; a stream that is another kind is read.
func TestZstdAndCompressedPicklesAreListed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "evil.pkl.zst", zstd)
	write(t, root, "evil.bin.zst", zstd)
	write(t, root, "evil.pkl.Z", pressed)
	write(t, root, "evil.pkl", zstd)
	write(t, root, "gz.pkl.zst", "\x1f\x8b\x08")
	write(t, root, "release.tar.zst", zstd) // no model
	files, _ := find(t, root, 100)
	if got := rels(files); !slices.Equal(got, []string{"evil.bin.zst (PyTorch)", "evil.pkl (Python pickle)", "evil.pkl.Z (Python pickle)", "evil.pkl.zst (Python pickle)"}) {
		t.Fatalf("%q", got)
	}
	for _, f := range files {
		if want := map[string]string{"evil.pkl.Z": "compress"}[f.Rel]; f.Packed != cmp.Or(want, "zstd") {
			t.Errorf("%s: packed %q", f.Rel, f.Packed)
		}
	}
}

func TestAScanOfOneFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, "m.mlmodel", "x")
	write(t, root, "ok.pkl", "\x80\x04N.")
	write(t, root, "notes.md", "x")
	for name, want := range map[string]int{"m.mlmodel": 1, "ok.pkl": 0, "notes.md": 0} {
		files, total := find(t, filepath.Join(root, name), 100)
		if len(files) != want || total != want || want == 1 && files[0].Rel != "" {
			t.Errorf("%s: %+v", name, files)
		}
	}
	// A link given as the target is not followed by the scanners either, and
	// a link to a folder is walked, as they walk it.
	if err := os.Symlink(filepath.Join(root, "m.mlmodel"), filepath.Join(root, "l.mlmodel")); err != nil {
		t.Skip(err)
	}
	if files, _ := find(t, filepath.Join(root, "l.mlmodel"), 100); len(files) != 1 || !files[0].Link {
		t.Errorf("link: %+v", files)
	}
}

func TestALinkedFolderAsTargetIsWalked(t *testing.T) {
	real, links := t.TempDir(), t.TempDir()
	write(t, real, "a/m.tflite", "x")
	if err := os.Symlink(real, filepath.Join(links, "repo")); err != nil {
		t.Skip(err)
	}
	files, _ := find(t, filepath.Join(links, "repo"), 100)
	if got := rels(files); !slices.Equal(got, []string{"a/m.tflite (TensorFlow Lite)"}) {
		t.Errorf("%q", got)
	}
}

func TestLimitKeepsTheTotal(t *testing.T) {
	root := t.TempDir()
	for i := range 12 {
		write(t, root, fmt.Sprintf("m/%02d.tflite", i), "x")
	}
	files, total := find(t, root, 5)
	if len(files) != 5 || total != 12 || files[0].Rel != "m/00.tflite" || files[4].Rel != "m/04.tflite" {
		t.Errorf("%q total %d", rels(files), total)
	}
}

// A folder that cannot be read hides files, so the listing fails and the gate
// with it, as the pickle scanner's own report of it does.
func TestAnUnreadableFolderFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every folder")
	}
	root := t.TempDir()
	write(t, root, "locked/m.tflite", "x")
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o700) })
	if _, _, err := (Finder{}).Unread(context.Background(), root, formats, claims, 10); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("err %v", err)
	}
}

func TestACancelledScanStops(t *testing.T) {
	root := t.TempDir()
	write(t, root, "m.tflite", "x")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := (Finder{}).Unread(ctx, root, formats, claims, 10); err == nil {
		t.Error("no error")
	}
}

// A .bin or a .pth of another program is no model that went unread; one that
// its name, its folder or its neighbours call a model is.
func TestFilesOfOtherProgramsAreNotListed(t *testing.T) {
	shared := []domain.ModelFormat{{Name: "bin", Extensions: []string{".bin"}, Shared: true}, {Name: "PyTorch", Extensions: []string{".pth"}}}
	reads := []domain.ReadClaim{{Extensions: []string{".bin", ".pth"}, Content: []string{domain.ContentPickle, domain.ContentArchive}}}
	root := t.TempDir()
	const raw = "\x00\x01\x02 raw"
	for p, body := range map[string]string{
		"db/a1/data_level0.bin": raw, "db/a1/header.bin": raw, "target/debug/dep-graph.bin": raw,
		"env/lib/site-packages/distutils-precedence.pth": "import os; x = 1\n",
		"m/pytorch_model.bin":                            raw, "weights/0.bin": raw, "hf/0.bin": raw, "hf/config.json": "{}", "ov/face.bin": raw, "ov/face.xml": "<net/>",
		"x/packed.bin.zst": "\x28\xb5\x2f\xfd....", "x/net.pth": raw,
	} {
		write(t, root, p, body)
	}
	files, _, err := Finder{}.Unread(context.Background(), root, shared, reads, 100)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"hf/0.bin (bin)", "m/pytorch_model.bin (bin)", "ov/face.bin (bin)", "weights/0.bin (bin)", "x/net.pth (PyTorch)", "x/packed.bin.zst (bin)"}
	got := rels(files)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("listed %v, want %v", got, want)
	}
	// The file that the user names is judged by its format alone.
	if files, _, err := (Finder{}).Unread(context.Background(), filepath.Join(root, "db", "a1", "header.bin"), shared, reads, 100); err != nil || len(files) != 1 {
		t.Errorf("the target itself: %v %v", files, err)
	}
}
