//go:build race

package app

// raceBuild is set when the tests run with the race detector, which makes
// the scans about ten times slower: the timing tests shrink their inputs.
const raceBuild = true
