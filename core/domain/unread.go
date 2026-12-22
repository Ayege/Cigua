package domain

import (
	"bytes"
	"fmt"
	"path"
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
}

// ReadClaim is a kind of file that a scanner reads: the files with one of
// Extensions, and, when Content is set, only those whose first bytes are of
// one of those kinds. A scanner states its claims in the plugins file
// (reads), and the reference scanners ship theirs.
type ReadClaim struct {
	Extensions []string `json:"extensions"`
	Content    []string `json:"content,omitempty"`
}

// The kinds of content that a claim can name, each by the first bytes of a
// file.
const (
	ContentPickle  = "pickle"  // a protocol 2 to 5 header, or the first byte of a protocol 0 or 1 pickle
	ContentArchive = "archive" // zip, tar, gzip, bzip2 or xz
	ContentNumpy   = "numpy"   // an .npy header
	ContentHDF5    = "hdf5"    // the HDF5 signature
)

// HeadBytes is how much of a file's start UnreadFormat can ask for.
const HeadBytes = 512

// ValidateClaims refuses a claim that could not name a file, so that a
// mistyped one does not read as a scanner that covers everything: an
// extension is one lower-case word with a dot, never a pattern.
func ValidateClaims(claims []ReadClaim) error {
	for i, c := range claims {
		if len(c.Extensions) == 0 {
			return fmt.Errorf("reads[%d]: extensions are required", i)
		}
		for _, e := range c.Extensions {
			if len(e) < 2 || e[0] != '.' || e != strings.ToLower(e) || strings.ContainsAny(e[1:], "./\\*?[ ") {
				return fmt.Errorf("reads[%d]: extension %q must be one lower-case extension such as .pkl", i, e)
			}
		}
		for _, k := range c.Content {
			if !slices.Contains([]string{ContentPickle, ContentArchive, ContentNumpy, ContentHDF5}, k) {
				return fmt.Errorf("reads[%d]: content %q must be %s, %s, %s or %s", i, k, ContentPickle, ContentArchive, ContentNumpy, ContentHDF5)
			}
		}
	}
	return nil
}

// compressed are the suffixes a scanner reads through: model.pkl.gz is
// model.pkl.
var compressed = []string{".gz", ".bz2", ".xz", ".lzma", ".zst", ".z"}

// UnreadFile is a file of a known format that no scanner read.
type UnreadFile struct {
	// Rel is its path under the folder scanned, with forward slashes; empty
	// when the scan was of the file itself.
	Rel    string
	Format string
	// Kinds are the kinds of content that a scanner reads under this name,
	// when it reads the name at all and this file is none of them.
	Kinds []string
	// Link says that the file is a symbolic link, which the scanners do not
	// follow.
	Link bool
}

// UnreadFormat says which format the file called name is, when it is one of
// formats, and whether no claim reads it. dir says that name is a folder.
// head gives the first bytes of the file, and is called only when a claim
// that matches its extension asks for its content. kinds are those that such
// claims accept, which the file is none of. A name that is of no known format
// is none of the scan's business: ("", nil, false).
func UnreadFormat(name string, dir bool, head func() []byte, formats []ModelFormat, claims []ReadClaim) (format string, kinds []string, unread bool) {
	low := strings.ToLower(path.Base(name))
	if !dir {
		for _, c := range compressed {
			low = strings.TrimSuffix(low, c)
		}
	}
	ext := path.Ext(low)
	if ext == "" || ext == low {
		return "", nil, false
	}
	i := slices.IndexFunc(formats, func(f ModelFormat) bool {
		return slices.Contains(map[bool][]string{false: f.Extensions, true: f.Dirs}[dir], ext)
	})
	if i < 0 {
		return "", nil, false
	}
	var first []byte
	for _, c := range claims {
		if dir || !slices.Contains(c.Extensions, ext) {
			continue
		}
		if len(c.Content) == 0 {
			return formats[i].Name, nil, false
		}
		if first == nil {
			first = head()
		}
		if slices.ContainsFunc(c.Content, func(k string) bool { return hasContent(k, first) }) {
			return formats[i].Name, nil, false
		}
		for _, k := range c.Content {
			if !slices.Contains(kinds, k) {
				kinds = append(kinds, k)
			}
		}
	}
	return formats[i].Name, kinds, true
}

// hasContent says whether head starts like a file of the kind.
func hasContent(kind string, head []byte) bool {
	switch kind {
	case ContentPickle:
		if len(head) >= 2 && head[0] == 0x80 && head[1] >= 2 && head[1] <= 5 {
			return true
		}
		return len(head) > 0 && bytes.IndexByte([]byte("(c]}ISVN"), head[0]) >= 0
	case ContentArchive:
		return bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06")) ||
			len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")) ||
			bytes.HasPrefix(head, []byte{0x1f, 0x8b}) || bytes.HasPrefix(head, []byte("BZh")) ||
			bytes.HasPrefix(head, []byte("\xfd7zXZ\x00"))
	case ContentNumpy:
		return bytes.HasPrefix(head, []byte("\x93NUMPY"))
	case ContentHDF5:
		return bytes.HasPrefix(head, []byte("\x89HDF\r\n\x1a\n"))
	}
	return false
}
