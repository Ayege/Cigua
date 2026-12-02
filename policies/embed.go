// Package policies embeds the Rego bundle (the single source of policy logic)
// so every binary evaluates exactly the same rules.
package policies

import "embed"

// Bundle holds policies/rego/**.rego (tests included; the OPA adapter skips *_test.rego).
//
//go:embed rego
var Bundle embed.FS
