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
