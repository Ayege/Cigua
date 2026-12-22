package domain

import (
	"strings"
	"testing"
)

var testFormats = []ModelFormat{
	{Name: "Python pickle", Extensions: []string{".pkl", ".joblib"}},
	{Name: "PyTorch", Extensions: []string{".pt", ".bin"}},
	{Name: "Core ML", Extensions: []string{".mlmodel"}, Dirs: []string{".mlpackage"}},
	{Name: "TensorFlow Lite", Extensions: []string{".tflite"}},
}

var testClaims = []ReadClaim{
	{Extensions: []string{".pkl", ".joblib", ".pt"}},
	{Extensions: []string{".bin"}, Content: []string{ContentPickle, ContentArchive}},
}

func head(s string) func() []byte { return func() []byte { return []byte(s) } }

func TestUnreadFormat(t *testing.T) {
	tests := []struct {
		name, head string
		dir        bool
		format     string
		unread     bool
	}{
		{"model.mlmodel", "", false, "Core ML", true},
		{"MODEL.MLMODEL", "", false, "Core ML", true},
		{"Face.mlpackage", "", true, "Core ML", true},
		{"model.tflite", "", false, "TensorFlow Lite", true},
		{"model.tflite.gz", "\x1f\x8b", false, "TensorFlow Lite", true},
		{"model.pkl", "", false, "Python pickle", false},
		{"model.pkl.gz", "\x1f\x8b", false, "Python pickle", false},
		{"model.PKL", "", false, "Python pickle", false},
		{"weights.bin", "\x80\x02}q\x00.", false, "PyTorch", false},
		{"weights.bin", "PK\x03\x04", false, "PyTorch", false},
		{"weights.bin", "(dp0\n", false, "PyTorch", false},
		{"weights.bin", "\x00\x01\x02\x03 raw tensor bytes", false, "PyTorch", true},
		{"weights.bin", "\x80\x09", false, "PyTorch", true},
		{"weights.bin", "", false, "PyTorch", true},
		// Only the last extension names the format, and a name that merely
		// contains one does not.
		{"model.tflite.txt", "", false, "", false},
		{"tflite", "", false, "", false},
		{"README.md", "", false, "", false},
		{"main.go", "", false, "", false},
		{"x.mlpackage", "", false, "", false}, // a file, not the folder
		{"x.mlmodel", "", true, "", false},    // a folder, not the file
	}
	for _, tc := range tests {
		format, _, unread := UnreadFormat(tc.name, tc.dir, head(tc.head), testFormats, testClaims)
		if format != tc.format || unread != tc.unread {
			t.Errorf("%q (dir %v, head %q): got %q unread %v, want %q unread %v", tc.name, tc.dir, tc.head, format, unread, tc.format, tc.unread)
		}
	}
}

// With no claim at all, every file of a known format is unread: a scan that
// has no reader says so for the pickles too.
func TestUnreadFormatWithoutClaims(t *testing.T) {
	if f, k, u := UnreadFormat("model.pkl", false, head(""), testFormats, nil); f != "Python pickle" || !u || k != nil {
		t.Errorf("got %q %v unread %v", f, k, u)
	}
}

// The head is read only when a claim needs it.
func TestUnreadFormatReadsTheHeadOnlyForAContentClaim(t *testing.T) {
	read := func() []byte { t.Error("head read"); return nil }
	UnreadFormat("model.pkl", false, read, testFormats, testClaims)
	UnreadFormat("model.tflite", false, read, testFormats, testClaims)
	UnreadFormat("notes.txt", false, read, testFormats, testClaims)
}

// A file that is read under its name only for some content says which.
func TestUnreadFormatNamesTheContentScannerReads(t *testing.T) {
	_, kinds, unread := UnreadFormat("w.bin", false, head("raw"), testFormats, testClaims)
	if !unread || strings.Join(kinds, ",") != "pickle,archive" {
		t.Errorf("kinds %v unread %v", kinds, unread)
	}
}

func TestContentKinds(t *testing.T) {
	tar := strings.Repeat("\x00", 257) + "ustar"
	for _, tc := range []struct {
		kind, head string
		want       bool
	}{
		{ContentPickle, "\x80\x05\x95", true},
		{ContentPickle, "\x80\x06", false},
		{ContentPickle, "\x80", false},
		{ContentPickle, "cos\nsystem\n", true},
		{ContentPickle, "B", false},
		{ContentArchive, "PK\x03\x04", true},
		{ContentArchive, "PK\x05\x06", true},
		{ContentArchive, tar, true},
		{ContentArchive, "\x1f\x8b\x08", true},
		{ContentArchive, "BZh9", true},
		{ContentArchive, "\xfd7zXZ\x00", true},
		{ContentArchive, "PKx", false},
		{ContentNumpy, "\x93NUMPY\x01\x00", true},
		{ContentNumpy, "NUMPY", false},
		{ContentHDF5, "\x89HDF\r\n\x1a\n", true},
		{ContentHDF5, "HDF", false},
		{"unknown", "PK\x03\x04", false},
	} {
		if got := hasContent(tc.kind, []byte(tc.head)); got != tc.want {
			t.Errorf("%s of %q: got %v", tc.kind, tc.head, got)
		}
	}
}

func TestValidateClaims(t *testing.T) {
	if err := ValidateClaims([]ReadClaim{{Extensions: []string{".pkl"}}, {Extensions: []string{".bin"}, Content: []string{ContentPickle}}}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]ReadClaim{
		"no extension":          {},
		"no dot":                {Extensions: []string{"pkl"}},
		"upper case":            {Extensions: []string{".PKL"}},
		"every file":            {Extensions: []string{"*"}},
		"a second dot":          {Extensions: []string{".tar.gz"}},
		"a path":                {Extensions: []string{"/.pkl"}},
		"an unknown content":    {Extensions: []string{".bin"}, Content: []string{"pickel"}},
		"an empty content name": {Extensions: []string{".bin"}, Content: []string{""}},
	} {
		if err := ValidateClaims([]ReadClaim{c}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
