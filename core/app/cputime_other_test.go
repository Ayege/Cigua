//go:build !unix

package app

import (
	"testing"
	"time"
)

// cpuTime stands in for the process CPU time where getrusage does not exist
// (Windows): it is wall time, so other processes holding the CPU can slow
// one input size more than the other. CI runs the growth test on Linux.
func cpuTime(*testing.T) time.Duration { return time.Duration(time.Now().UnixNano()) }
