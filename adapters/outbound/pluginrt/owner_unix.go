//go:build !windows

package pluginrt

import (
	"io/fs"
	"os"
	"syscall"
)

// ownedByOther says whether another user owns the file.
func ownedByOther(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) != os.Geteuid()
}
