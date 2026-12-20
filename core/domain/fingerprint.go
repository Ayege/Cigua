package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// Fingerprint names a finding for the baseline and for --new-since: the
// SHA-256 of the detection id, the path relative to the scanned root, the
// source and the message, as 32 hex digits (128 bits, so a collision is not a
// concern for a baseline of any size). It has no line number, so a finding
// that moves in its file stays the same finding. A scanner that rewords a
// message gives its findings new fingerprints: they count as new, which is the
// safe direction.
func Fingerprint(id DetectionID, relPath, source, message string) string {
	h := sha256.New()
	// Each field is length-prefixed, so a field cannot borrow bytes from its
	// neighbour: ("a", "bc") and ("ab", "c") differ.
	for _, s := range []string{"cigua-fingerprint/v1", string(id), relPath, source, message} {
		fmt.Fprintf(h, "%d:%s\n", len(s), s)
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// RelPath is location relative to the scanned root, with forward slashes.
// The root is the directory a scan walked, so a finding in it is named by the
// same path whatever the scan was started from; when the root is a file, the
// finding is named by the file's name. A location outside the root is kept as
// given (a registry URL, say).
func RelPath(root, location string) string {
	r, l := path.Clean(filepath.ToSlash(root)), path.Clean(filepath.ToSlash(location))
	switch {
	case l == r:
		return path.Base(l)
	case r == ".":
		return l
	case r == "/":
		return strings.TrimPrefix(l, "/")
	case strings.HasPrefix(l, r+"/"):
		return l[len(r)+1:]
	}
	return filepath.ToSlash(location)
}
