//go:build race

package rules

// raceBuild is set when the tests run with the race detector, which makes the rules about ten times slower.
const raceBuild = true
