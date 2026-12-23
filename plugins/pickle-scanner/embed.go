// Package picklescanner carries the source of the reference pickle scanner
// (scanner.py, a Python script that uses the standard library only), so that
// a `cigua` built by `go install` can run it without a release archive: the
// CLI writes it to a cache directory, checks its SHA-256 before each run, and
// starts it as the Scanner plugin it is (ADR-0078). The scanner stays a
// separate process; the Go side never reads a model file.
package picklescanner

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

// Source is scanner.py, as built into this binary.
//
//go:embed scanner.py
var Source []byte

// SHA256 is the hex SHA-256 of Source.
func SHA256() string {
	sum := sha256.Sum256(Source)
	return hex.EncodeToString(sum[:])
}
