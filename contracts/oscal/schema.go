// Package oscal embeds the vendored NIST OSCAL JSON schema (see README.md).
package oscal

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

// AssessmentResultsSchema is the OSCAL 1.1.3 assessment-results JSON Schema.
//
//go:embed oscal_assessment-results_schema.json
var AssessmentResultsSchema []byte

// AssessmentResultsSHA256 is the pinned digest of AssessmentResultsSchema.
const AssessmentResultsSHA256 = "d9e34757f0c12aff61f52b821f0b8f83ba0ba75b3a149a202b08ba82f82bc4c3"

// Intact reports whether the embedded schema matches the pinned digest.
func Intact() bool {
	h := sha256.Sum256(AssessmentResultsSchema)
	return hex.EncodeToString(h[:]) == AssessmentResultsSHA256
}
