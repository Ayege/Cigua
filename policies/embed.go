// Package policies embeds the Rego bundle (the single source of policy logic)
// so every binary evaluates exactly the same rules.
package policies

import "embed"

// Bundle holds policies/rego/**.rego (tests included; the OPA adapter skips
// *_test.rego) and policies/schemas/*.json, the input schemas the bundle is
// type-checked against.
//
//go:embed rego schemas
var Bundle embed.FS
