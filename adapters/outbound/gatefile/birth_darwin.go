package gatefile

import (
	"io/fs"
	"syscall"
	"time"
)

func birth(st fs.FileInfo) time.Time {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return time.Unix(s.Birthtimespec.Sec, s.Birthtimespec.Nsec)
	}
	return st.ModTime()
}
