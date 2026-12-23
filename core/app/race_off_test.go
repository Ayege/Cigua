//go:build !race

package app

// raceBuild is set when the tests run with the race detector (race_on_test.go).
const raceBuild = false
