//go:build aix || dragonfly || linux || openbsd || solaris

package skillsource

import (
	"io/fs"
	"syscall"
	"time"
)

// changeTime is when the file's content or its inode last changed, which
// the system sets on every write and which no ordinary user can set back.
func changeTime(fi fs.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)) //nolint:unconvert // the fields' types differ between systems
	}
	return fi.ModTime()
}
