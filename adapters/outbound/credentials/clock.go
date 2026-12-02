package credentials

import (
	"strings"
	"time"
)

// timeNow is a clock override for tests.
type timeNow = time.Time

func nowOf(f func() timeNow) time.Time {
	if f != nil {
		return f()
	}
	return time.Now()
}

func joinScopes(s []string) string { return strings.Join(s, " ") }
