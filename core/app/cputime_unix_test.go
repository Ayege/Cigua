//go:build unix

package app

import (
	"syscall"
	"testing"
	"time"
)

// cpuTime is the CPU time the process has used. Unlike wall time it does not
// grow while other processes hold the CPU.
func cpuTime(t *testing.T) time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
