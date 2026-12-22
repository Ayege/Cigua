package domain

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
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
	{Extensions: []string{".onnx"}},
	{Extensions: []string{".pkl", ".joblib", ".pt", ".bin"}, Content: []string{ContentPickle, ContentArchive}},
	{Content: []string{ContentPickleHeader, ContentArchive, ContentNumpy, ContentHDF5, ContentGGUF, ContentSafetensors}},
}

// memFile is a file in memory.
type memFile struct{ *bytes.Reader }

func (memFile) Close() error  { return nil }
func (m memFile) Size() int64 { return m.Reader.Size() }

func opened(s string) func() File {
	return func() File { return memFile{bytes.NewReader([]byte(s))} }
}

func TestUnreadFormat(t *testing.T) {
	tar := strings.Repeat("\x00", 257) + "ustar"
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
		{"model.pkl", "\x80\x04N.", false, "Python pickle", false},
		{"model.PKL", "\x80\x04N.", false, "Python pickle", false},
		{"weights.bin", "\x80\x02}q\x00.", false, "PyTorch", false},
		{"weights.bin", "PK\x03\x04", false, "PyTorch", false},
		{"weights.bin", "(dp0\n", false, "PyTorch", false},
		{"weights.bin", "\x00\x01\x02\x03 raw tensor bytes", false, "PyTorch", true},
		{"weights.bin", "", false, "PyTorch", true},
		// A name that is a model is read when the file starts with any
		// opcode that a pickle starts with.
		{"weights.bin", "K\x01.", false, "PyTorch", false},
		{"weights.bin", "\x80\x09", false, "PyTorch", false},
		// The name does not matter to a scanner that opens a file by what it
		// holds: a pickle, an archive, a stream, GGUF or HDF5 under any name.
		{"model.tflite", "\x80\x04N.", false, "TensorFlow Lite", false},
		{"model.tflite", "PK\x03\x04", false, "TensorFlow Lite", false},
		{"model.tflite", tar, false, "TensorFlow Lite", false},
		{"model.tflite", "GGUF\x03", false, "TensorFlow Lite", false},
		{"model.tflite", "\x89HDF\r\n\x1a\n", false, "TensorFlow Lite", false},
		{"model.tflite", "\x93NUMPY\x01\x00", false, "TensorFlow Lite", false},
		{"model.tflite", "TFL3", false, "TensorFlow Lite", true},
		// A pickle opcode starts a pickle only under the name of one.
		{"model.tflite", "K\x01.", false, "TensorFlow Lite", true},
		{"weights.bin", "GGUF\x03", false, "PyTorch", false},
		{"weights.bin", "\x89HDF\r\n\x1a\n", false, "PyTorch", false},
		{"weights.bin", "\x1f\x8b\x08", false, "PyTorch", false},
		{"weights.bin", "\xfd7zXZ\x00", false, "PyTorch", false},
		// Compressed copies: a stream is read as the model it holds, unless
		// it is a format that no claim names.
		{"model.pkl.gz", "\x1f\x8b", false, "Python pickle", false},
		{"model.tflite.gz", "\x1f\x8b", false, "TensorFlow Lite", true},
		{"model.onnx", "anything", false, "", false}, // not a format of this table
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
		format, _, _, unread := UnreadFormat(tc.name, tc.dir, opened(tc.head), testFormats, testClaims)
		if format != tc.format || unread != tc.unread {
			t.Errorf("%q (dir %v, head %q): got %q unread %v, want %q unread %v", tc.name, tc.dir, tc.head, format, unread, tc.format, tc.unread)
		}
	}
}

// A raw TensorFlow 1 checkpoint is named like a pickle and is none: a
// scanner opens a core extension only for a file that starts like one.
func TestACoreExtensionIsReadOnlyForAPickle(t *testing.T) {
	for _, name := range []string{"tf1.ckpt", "m.pt", "m.pkl", "m.joblib"} {
		f, kinds, _, unread := UnreadFormat(name, false, opened("\x00\x00\x00 raw"), testFormats, testClaims)
		if name == "tf1.ckpt" {
			continue // not a format of this table
		}
		if f == "" || !unread || strings.Join(kinds, ",") != "pickle,archive" {
			t.Errorf("%s: %q kinds %v unread %v", name, f, kinds, unread)
		}
	}
}

// What the zstd and compress tools write is read by no scanner, whatever the
// name says: the first byte of a zstd frame is a pickle opcode.
func TestZstdAndCompressAreNotOpened(t *testing.T) {
	zstd, z := "\x28\xb5\x2f\xfd\x04\x58", "\x1f\x9d\x90\x80\x04"
	for _, tc := range []struct{ name, head, packed string }{
		{"evil.pkl.zst", zstd, "zstd"},
		{"evil.bin.zst", zstd, "zstd"},
		{"evil.pkl.Z", z, "compress"},
		{"evil.pkl", zstd, "zstd"}, // renamed: the bytes decide
		{"evil.bin", z, "compress"},
		{"evil.pkl.zst", "\x00\x01 not zstd at all", "zstd"}, // the suffix is enough when nothing else reads it
		{"evil.tflite.zst", zstd, "zstd"},
	} {
		f, _, packed, unread := UnreadFormat(tc.name, false, opened(tc.head), testFormats, testClaims)
		if f == "" || !unread || packed != tc.packed {
			t.Errorf("%s: %q unread %v packed %q", tc.name, f, unread, packed)
		}
	}
	// A stream that is another kind is read as it is, and a head that only
	// starts like compress is not one.
	for _, tc := range []struct{ name, head string }{
		{"evil.pkl.zst", "\x1f\x8b\x08"},
		{"evil.bin", "\x1f\x9d\xff"},
		{"evil.bin", "\x1f\x9d"},
		{"evil.bin", "\x28\xb5\x2f"},
	} {
		_, _, packed, unread := UnreadFormat(tc.name, false, opened(tc.head), testFormats, testClaims)
		if tc.head[0] == 0x1f && tc.head[1] == 0x8b && (unread || packed != "") {
			t.Errorf("%s %q: unread %v packed %q", tc.name, tc.head, unread, packed)
		}
		if tc.head[1] == 0x9d && packed != "" {
			t.Errorf("%s %q: packed %q", tc.name, tc.head, packed)
		}
	}
}

// HDF5 is read when its signature is behind a user block, as the library
// finds it, and not when the bytes of the signature are somewhere else.
func TestHDF5BehindAUserBlock(t *testing.T) {
	sig := "\x89HDF\r\n\x1a\n"
	pad := func(n int) string { return strings.Repeat("\x00", n) }
	for _, tc := range []struct {
		head string
		read bool
	}{
		{sig, true},
		{pad(512) + sig, true},
		{pad(1024) + sig, true},
		{pad(4096) + sig + pad(10), true},
		{pad(300) + sig, false},
		{pad(512) + sig[:7], false},
	} {
		_, _, _, unread := UnreadFormat("m.h5", false, opened(tc.head), []ModelFormat{{Name: "HDF5", Extensions: []string{".h5"}}}, testClaims)
		if unread == tc.read {
			t.Errorf("signature at %d: unread %v", strings.Index(tc.head, "\x89HDF"), unread)
		}
	}
}

// The file is opened only when a claim asks for what it holds, and is closed.
func TestUnreadFormatOpensTheFileOnlyForAContentClaim(t *testing.T) {
	read := func() File { t.Error("file opened"); return nil }
	UnreadFormat("model.onnx", false, read, []ModelFormat{{Name: "ONNX", Extensions: []string{".onnx"}}}, testClaims)
	UnreadFormat("notes.txt", false, read, testFormats, testClaims)
	UnreadFormat("Face.mlpackage", true, read, testFormats, testClaims)
	UnreadFormat("model.pkl", false, read, testFormats, nil)
	closed := 0
	f := &countingFile{memFile: memFile{bytes.NewReader([]byte("PK\x03\x04"))}, closed: &closed}
	UnreadFormat("model.pkl", false, func() File { return f }, testFormats, testClaims)
	if closed != 1 {
		t.Errorf("closed %d times", closed)
	}
}

type countingFile struct {
	memFile
	closed *int
}

func (c *countingFile) Close() error { *c.closed++; return nil }

// With no claim at all, every file of a known format is unread: a scan that
// has no reader says so for the pickles too.
func TestUnreadFormatWithoutClaims(t *testing.T) {
	if f, k, _, u := UnreadFormat("model.pkl", false, opened(""), testFormats, nil); f != "Python pickle" || !u || k != nil {
		t.Errorf("got %q %v unread %v", f, k, u)
	}
}

// A file that is read under its name only for some content says which, and
// the kinds of a claim for every name are not listed.
func TestUnreadFormatNamesTheContentScannerReads(t *testing.T) {
	_, kinds, _, unread := UnreadFormat("w.bin", false, opened("\x00raw"), testFormats, testClaims)
	if !unread || strings.Join(kinds, ",") != "pickle,archive" {
		t.Errorf("kinds %v unread %v", kinds, unread)
	}
}

func TestContentKinds(t *testing.T) {
	tar := strings.Repeat("\x00", 257) + "ustar"
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	if _, err := w.Write([]byte("a stream that is long enough to be one")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	lzma := "\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x01"
	st := func(n int, body string) string {
		return string(binary.LittleEndian.AppendUint64(nil, uint64(n))) + body
	}
	for _, tc := range []struct {
		kind, head string
		want       bool
	}{
		{ContentPickle, "\x80\x05\x95", true},
		{ContentPickle, "\x80\x09", true},
		{ContentPickle, "cos\nsystem\n", true},
		{ContentPickle, "K\x01", true},
		{ContentPickle, "B", true},
		{ContentPickle, "Z", false},
		{ContentPickle, "\x00", false},
		{ContentPickleHeader, "\x80\x05\x95", true},
		{ContentPickleHeader, "\x80\x06", false},
		{ContentPickleHeader, "\x80", false},
		{ContentPickleHeader, "cos\nsystem\n", false},
		{ContentArchive, "PK\x03\x04", true},
		{ContentArchive, "PK\x05\x06", true},
		{ContentArchive, tar, true},
		{ContentArchive, "\x1f\x8b\x08", true},
		{ContentArchive, "BZh9", true},
		{ContentArchive, "\xfd7zXZ\x00", true},
		{ContentArchive, z.String(), true},
		{ContentArchive, z.String()[:12], true},
		{ContentArchive, "\x78\x9c\x00\x01\x02", false}, // the two bytes that raw numbers often hold
		{ContentArchive, "\x78\x01", false},
		{ContentArchive, lzma, true},
		{ContentArchive, "\x5d\x00\x00\x80\x00", false},
		{ContentArchive, "PKx", false},
		{ContentNumpy, "\x93NUMPY\x01\x00", true},
		{ContentNumpy, "NUMPY", false},
		{ContentHDF5, "\x89HDF\r\n\x1a\n", true},
		{ContentHDF5, "HDF", false},
		{ContentGGUF, "GGUF\x03\x00", true},
		{ContentGGUF, "GGU", false},
		{ContentSafetensors, st(20, `{"w":{"dtype":"F32"}}`), true},
		{ContentSafetensors, st(20, `{"w":{"shape":[1]}}`), false},
		{ContentSafetensors, st(1, `{"dtype"`), false},
		{ContentSafetensors, st(20, `[{"dtype":"F32"}]`), false},
		{ContentSafetensors, "{", false},
		{"unknown", "PK\x03\x04", false},
	} {
		s := &sniffer{open: opened(tc.head)}
		if got := s.has(tc.kind); got != tc.want {
			t.Errorf("%s of %q: got %v", tc.kind, tc.head, got)
		}
	}
}

func TestValidateClaims(t *testing.T) {
	if err := ValidateClaims([]ReadClaim{{Extensions: []string{".pkl"}}, {Extensions: []string{".bin"}, Content: []string{ContentPickle}}, {Content: []string{ContentArchive}}}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]ReadClaim{
		"nothing":               {},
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
