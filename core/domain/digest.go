package domain

import "strings"

// ValidDigest reports whether d is "sha256:" and exactly 64 lowercase hex
// characters, the form OCI registries, image references and in-toto
// subjects use. A short or empty hex part could match something it does not
// name (B175).
func ValidDigest(d string) bool {
	algo, hexd, ok := strings.Cut(d, ":")
	if !ok || algo != "sha256" || len(hexd) != 64 {
		return false
	}
	for i := 0; i < len(hexd); i++ {
		if c := hexd[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// PinnedByDigest reports whether ref names an image or artifact by digest,
// name@sha256:<64 lowercase hex> (a tag may precede the @), with no
// whitespace.
func PinnedByDigest(ref string) bool {
	name, digest, ok := strings.Cut(ref, "@")
	return ok && name != "" && ValidDigest(digest) && !strings.ContainsAny(ref, " \t\n")
}
