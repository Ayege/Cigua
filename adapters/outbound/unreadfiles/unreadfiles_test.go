package unreadfiles

import (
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
	{Name: "PyTorch", Extensions: []string{".pt", ".bin"}},
	{Name: "Core ML", Extensions: []string{".mlmodel"}, Dirs: []string{".mlpackage"}},
	{Name: "TensorFlow Lite", Extensions: []string{".tflite"}},
}

var claims = []domain.ReadClaim{
	{Extensions: []string{".pkl", ".pt"}},
	{Extensions: []string{".bin"}, Content: []string{domain.ContentPickle, domain.ContentArchive}},
}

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
	write(t, root, "net.pt", "anything: a core extension is always read")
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
		"w/raw.bin (PyTorch)",
	}
	if got := rels(files); !slices.Equal(got, want) || total != 4 {
		t.Errorf("got %q (total %d), want %q", got, total, want)
	}
	if k := files[3].Kinds; !slices.Equal(k, []string{"pickle", "archive"}) {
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

// The scanners do not follow a link, so a model behind one is not read.
func TestALinkToAModelIsNotRead(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write(t, outside, "real.pkl", "\x80\x04N.")
	write(t, outside, "pkg/x.mlmodel", "x")
	if err := os.Symlink(filepath.Join(outside, "real.pkl"), filepath.Join(root, "link.pkl")); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(filepath.Join(outside, "pkg"), filepath.Join(root, "Dir.mlpackage")); err != nil {
		t.Fatal(err)
	}
	// A link to a folder is not entered: what is in it is not listed here.
	if err := os.Symlink(outside, filepath.Join(root, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	files, _ := find(t, root, 100)
	if got := rels(files); !slices.Equal(got, []string{"Dir.mlpackage (Core ML)", "link.pkl (Python pickle)"}) {
		t.Fatalf("%q", got)
	}
	if !files[0].Link || !files[1].Link {
		t.Errorf("links: %+v", files)
	}
}

func TestAScanOfOneFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, "m.mlmodel", "x")
	write(t, root, "ok.pkl", "x")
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
