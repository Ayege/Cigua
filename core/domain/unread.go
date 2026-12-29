package domain

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
)

// ModelFormat is a kind of AI file that Cigua knows by its name
// (catalog/model-formats.yaml): the files a scan can report as not read.
type ModelFormat struct {
	Name string
	// Extensions are the last extensions of its files, with the dot and in
	// lower case. Dirs are the same for a format that is a folder (a Core ML
	// package), which is one unit.
	Extensions, Dirs []string
	// Shared says that other programs use its extension too, so a file is of
	// the format only when ModelNamed or its content says so.
	Shared bool
}

// ReadClaim is a kind of file that a scanner reads: the files with one of
// Extensions, and, when Content is set, only those whose bytes are of one of
// those kinds. A claim with no Extensions is about every name: a scanner that
// opens a file by what it holds, whatever it is called. A scanner states its
// claims in the plugins file (reads), and the reference scanners ship theirs.
type ReadClaim struct {
	Extensions []string `json:"extensions,omitempty"`
	Content    []string `json:"content,omitempty"`
}

// The kinds of content that a claim can name, each by the bytes of a file.
const (
	// ContentPickle is a first byte that a pickle can start with: any opcode
	// that takes nothing from the stack, protocol 2 header included. A
	// scanner that reads some names as pickles opens them on this.
	ContentPickle = "pickle"
	// ContentPickleHeader is a protocol 2 to 5 header, which a scanner can
	// take for a pickle under any name.
	ContentPickleHeader = "pickle-header"
	ContentArchive      = "archive" // zip, tar, gzip, zlib, bzip2, xz or LZMA
	ContentNumpy        = "numpy"   // an .npy header
	ContentHDF5         = "hdf5"    // the HDF5 signature, at the start or behind a user block
	ContentGGUF         = "gguf"    // the GGUF magic
	// ContentSafetensors is a length and then a JSON object with tensor keys.
	ContentSafetensors = "safetensors"
)

var contentKinds = []string{ContentPickle, ContentPickleHeader, ContentArchive, ContentNumpy, ContentHDF5, ContentGGUF, ContentSafetensors}

// HeadBytes is how much of a file's start the content kinds are judged on.
const HeadBytes = 512

// ValidateClaims refuses a claim that could not name a file, so that a
// mistyped one does not read as a scanner that covers everything: an
// extension is one lower-case word with a dot, never a pattern, and a claim
// with no extension must name the content it reads.
func ValidateClaims(claims []ReadClaim) error {
	for i, c := range claims {
		if len(c.Extensions) == 0 && len(c.Content) == 0 {
			return fmt.Errorf("reads[%d]: extensions or content are required", i)
		}
		for _, e := range c.Extensions {
			if len(e) < 2 || e[0] != '.' || e != strings.ToLower(e) || strings.ContainsAny(e[1:], "./\\*?[ ") {
				return fmt.Errorf("reads[%d]: extension %q must be one lower-case extension such as .pkl", i, e)
			}
		}
		for _, k := range c.Content {
			if !slices.Contains(contentKinds, k) {
				return fmt.Errorf("reads[%d]: content %q must be one of %s", i, k, strings.Join(contentKinds, ", "))
			}
		}
	}
	return nil
}

// compressed are the suffixes that name a compressed copy: model.pkl.gz is
// model.pkl. The first four are streams a scanner opens (gzip, bzip2, xz,
// LZMA); zstd and compress (.Z) are named so that a copy is judged as the
// model it holds, but no scanner opens them.
var compressed = []string{".gz", ".bz2", ".xz", ".lzma", ".zst", ".z"}

// unopened are the compressed formats that no scanner opens, by their first
// bytes. Their first byte is that of a pickle opcode, so they are told
// before any other content.
func unopened(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return "zstd"
	case len(head) > 2 && head[0] == 0x1f && head[1] == 0x9d && head[2]&0x60 == 0 && head[2]&0x1f >= 9 && head[2]&0x1f <= 16:
		return "compress"
	}
	return ""
}

// File is the content of the file being judged, which UnreadFormat asks for
// only when a claim needs it.
type File interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

// UnreadFile is a file of a known format that no scanner read.
type UnreadFile struct {
	// Rel is its path under the folder scanned, with forward slashes; empty
	// when the scan was of the file itself.
	Rel    string
	Format string
	// Kinds are the kinds of content that a scanner reads under this name,
	// when it reads the name at all and this file is none of them.
	Kinds []string
	// Packed names a compression that no scanner opens (zstd, compress), when
	// that is why the file was not read.
	Packed string
	// Link says that the file is a symbolic link, which the scanners do not
	// follow. Format is empty for a link to a folder that no scan reaches.
	Link bool
}

// UnreadFormat says which format the file called name is, when it is one of
// formats, and whether no claim reads it. dir says that name is a folder.
// open gives its content, and is called only when a claim that matches the
// name asks for what it holds. kinds are those that such claims accept,
// which the file is none of; packed is the compression that no scanner opens
// (zstd, compress) that the file is in. A name that is of no known format is
// none of the scan's business: ("", nil, "", false).
//
// A scanner opens a file by what it holds, as well as by its name, so a
// content claim without extensions applies to every format; what a name
// claims without content is read whatever the file holds, unless the name is
// of a compressed copy, which is read as the stream it is.
func UnreadFormat(name string, dir bool, open func() File, formats []ModelFormat, claims []ReadClaim) (format string, kinds []string, packed string, unread bool) {
	low := strings.ToLower(path.Base(name))
	suffixed := false
	if !dir {
		for _, c := range compressed {
			if strings.HasSuffix(low, c) {
				low, suffixed = strings.TrimSuffix(low, c), true
				packed = map[string]string{".zst": "zstd", ".z": "compress"}[c]
			}
		}
	}
	ext := path.Ext(low)
	if ext == "" || ext == low {
		return "", nil, "", false
	}
	i := slices.IndexFunc(formats, func(f ModelFormat) bool {
		return slices.Contains(map[bool][]string{false: f.Extensions, true: f.Dirs}[dir], ext)
	})
	if i < 0 {
		return "", nil, "", false
	}
	format = formats[i].Name
	if dir {
		return format, nil, "", true
	}
	named := false
	for _, c := range claims {
		if !slices.Contains(c.Extensions, ext) {
			continue
		}
		named = true
		if len(c.Content) == 0 && !suffixed {
			return format, nil, "", false
		}
	}
	var sn *sniffer
	defer func() {
		if sn != nil && sn.f != nil {
			sn.f.Close() // #nosec G104 -- read only
		}
	}()
	for _, c := range claims {
		if len(c.Content) == 0 || len(c.Extensions) > 0 && !slices.Contains(c.Extensions, ext) {
			continue
		}
		if sn == nil {
			sn = &sniffer{open: open}
		}
		if p := unopened(sn.headBytes()); p != "" {
			return format, nil, p, true
		}
		// A compressed copy of a format that no claim names holds a model of
		// that format, which no scanner reads, whatever the stream is.
		if suffixed && !named {
			continue
		}
		if slices.ContainsFunc(c.Content, sn.has) {
			return format, nil, "", false
		}
		if len(c.Extensions) > 0 {
			for _, k := range c.Content {
				if !slices.Contains(kinds, k) {
					kinds = append(kinds, k)
				}
			}
		}
	}
	return format, kinds, packed, true
}

// sniffer reads the head of the file once.
type sniffer struct {
	open func() File
	f    File
	head []byte
	done bool
}

func (s *sniffer) headBytes() []byte {
	if !s.done {
		s.done = true
		if s.open != nil {
			if s.f = s.open(); s.f != nil {
				b := make([]byte, HeadBytes)
				n, _ := s.f.ReadAt(b, 0)
				s.head = b[:n]
			}
		}
	}
	return s.head
}

// has says whether the file starts like one of the kind.
func (s *sniffer) has(kind string) bool {
	head := s.headBytes()
	switch kind {
	case ContentPickle:
		return len(head) > 0 && bytes.IndexByte(pickleStarts, head[0]) >= 0
	case ContentPickleHeader:
		return len(head) >= 2 && head[0] == 0x80 && head[1] >= 2 && head[1] <= 5
	case ContentArchive:
		return bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06")) ||
			len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")) ||
			bytes.HasPrefix(head, []byte{0x1f, 0x8b}) || bytes.HasPrefix(head, []byte("BZh")) ||
			bytes.HasPrefix(head, []byte("\xfd7zXZ\x00")) || lzmaAlone(head) || zlibStream(head)
	case ContentNumpy:
		return bytes.HasPrefix(head, []byte("\x93NUMPY"))
	case ContentHDF5:
		return s.hdf5()
	case ContentGGUF:
		return bytes.HasPrefix(head, []byte("GGUF"))
	case ContentSafetensors:
		return safetensorsHead(head)
	}
	return false
}

// pickleStarts are the opcodes that take nothing from the stack, as
// pickletools lists them (the scanner's START_OPS): the first byte of a
// pickle in any protocol.
var pickleStarts = []byte("\x28\x29\x42\x43\x46\x47\x49\x4a\x4b\x4c\x4d\x4e\x50\x53\x54\x55\x56\x58\x5d\x63\x67\x68\x6a\x70\x71\x72\x7d\x80\x82\x83\x84\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x95\x96\x97")

// hdf5 says whether the file is an HDF5 file: its signature is at the start,
// or at 512, 1024, 2048, ... behind a user block that the library skips.
func (s *sniffer) hdf5() bool {
	if s.headBytes(); s.f == nil {
		return false
	}
	sig, b := []byte("\x89HDF\r\n\x1a\n"), make([]byte, 8)
	for n := int64(0); n+8 <= s.f.Size(); n = max(n*2, 512) {
		if _, err := s.f.ReadAt(b, n); err == nil && bytes.Equal(b, sig) {
			return true
		}
	}
	return false
}

// lzmaAlone says whether head starts a stream of the LZMA-alone format: its
// properties, a dictionary size, the length, and a range coder that starts
// with a zero byte. The scanner opens the same by its first three bytes and
// by decoding them.
func lzmaAlone(head []byte) bool {
	return len(head) > 13 && head[0] == 0x5d && head[1] == 0 && head[2] == 0 && head[13] == 0
}

// zlibStream says whether head starts a zlib stream that decompresses: its
// two bytes are ones that raw numbers often hold.
func zlibStream(head []byte) bool {
	if len(head) < 2 || head[0] != 0x78 || (int(head[0])<<8|int(head[1]))%31 != 0 {
		return false
	}
	r, err := zlib.NewReader(bytes.NewReader(head))
	if err != nil {
		return false
	}
	// A head is short, but a stream can expand a thousand times: a stream
	// that still runs after a mebibyte decompresses.
	n, err := io.CopyN(io.Discard, r, 1<<20)
	return n > 0 && (err == nil || err == io.EOF || err == io.ErrUnexpectedEOF)
}

var safetensorsKeys = regexp.MustCompile(`"(?:dtype|data_offsets|__metadata__)"`)

// safetensorsHead says whether head starts like a safetensors file: a
// length the reference loader accepts, then a JSON object with tensor keys.
func safetensorsHead(head []byte) bool {
	if len(head) < 9 {
		return false
	}
	n := binary.LittleEndian.Uint64(head)
	return n >= 2 && n <= 100_000_000 && head[8] == '{' && safetensorsKeys.Match(head[8:])
}
