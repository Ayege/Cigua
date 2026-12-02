// Package fixtures embeds the conformance fixtures.
package fixtures

import _ "embed"

// Detections is detections.yaml.
//
//go:embed detections.yaml
var Detections []byte
