//go:build !unix

package app

import "time"

var testStart = time.Now()

// processorTime is the time on the wall where the system has no other clock.
func processorTime() time.Duration { return time.Since(testStart) }
