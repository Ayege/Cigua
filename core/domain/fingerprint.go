package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Fingerprint names a finding for the baseline and for --new-since: the
// SHA-256 of the detection id, the path (RepoPath), the source and the
// message, as 32 hex digits (128 bits, so a collision is not a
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
	rel, _ := relIn(root, location)
	return rel
}

// RepoPath is the name a finding's file has for the baseline, an exception
// and the fingerprint: its path under prefix, the place of the scanned root
// (or, for a file root, of the file's folder) under the top of the repository
// that holds it. With several roots, or a scan started from a subfolder, a
// name relative to each root would give services/a/AGENTS.md and
// services/b/AGENTS.md the same name, so an exception for one would cover the
// other. An empty prefix, the repository's top or no repository at all, gives
// RelPath. A location outside the root is kept as given, with no prefix.
//
// A scan of a folder above the working directory has scanners name files
// below the working directory relative to it, and the others absolutely, so a
// relative root or location is first made absolute against cwd (when cwd is
// not empty).
func RepoPath(cwd, prefix, root, location string) string {
	rel, inside := relIn(absAgainst(cwd, root), absAgainst(cwd, location))
	switch {
	case !inside:
		return filepath.ToSlash(location)
	case prefix == "":
		return rel
	}
	return path.Join(prefix, rel)
}

var driveLetter = regexp.MustCompile(`^[A-Za-z]:`)

// PlacePath names p one way, so that two spellings of a place compare equal:
// absolute (against cwd when p is relative, and against the working
// directory when cwd is empty, as filepath.Abs does), cleaned, with forward
// slashes. A URL stays as it is. A path that cannot be made absolute is
// cleaned as it is.
func PlacePath(cwd, p string) string {
	if strings.Contains(p, "://") {
		return p
	}
	if cwd == "" && !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	return path.Clean(filepath.ToSlash(absAgainst(cwd, p)))
}

// absAgainst is p made absolute against cwd when it is a relative path. A URL,
// and a path that is already absolute, stay as they are.
func absAgainst(cwd, p string) string {
	s := filepath.ToSlash(p)
	if cwd == "" || strings.Contains(s, "://") || path.IsAbs(s) || driveLetter.MatchString(s) {
		return p
	}
	return path.Join(filepath.ToSlash(cwd), s)
}

// relIn is RelPath, and whether location is the root or below it.
func relIn(root, location string) (string, bool) {
	r, l := path.Clean(filepath.ToSlash(root)), path.Clean(filepath.ToSlash(location))
	switch {
	case l == r:
		return path.Base(l), true
	case r == ".":
		return l, !path.IsAbs(l) && l != ".." && !strings.HasPrefix(l, "../")
	case r == "/":
		return strings.TrimPrefix(l, "/"), true
	case strings.HasPrefix(l, r+"/"):
		return l[len(r)+1:], true
	}
	return filepath.ToSlash(location), false
}
