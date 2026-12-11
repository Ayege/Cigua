package main

import (
	"flag"
	"testing"
	"time"
)

// TestNonPositive (B227): the guard refuses a zero or negative bound or TTL
// and names the first such flag, whatever its type.
func TestNonPositive(t *testing.T) {
	names := []string{"ttl", "max", "bytes"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"-ttl=0s"}, "ttl"},
		{[]string{"-ttl=-1m"}, "ttl"},
		{[]string{"-max=0"}, "max"},
		{[]string{"-bytes=-1"}, "bytes"},
		{[]string{"-max=-1", "-bytes=0"}, "max"},
	} {
		fs := flag.NewFlagSet("guard", flag.ContinueOnError)
		fs.Duration("ttl", time.Hour, "")
		fs.Int("max", 10, "")
		fs.Int64("bytes", 1, "")
		if err := fs.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		if got := nonPositive(fs, names...); got != c.want {
			t.Errorf("%v: nonPositive = %q, want %q", c.args, got, c.want)
		}
	}
}
