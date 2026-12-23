//go:build unix

package skillsource

import (
	"io/fs"
	"strconv"
	"syscall"
)

// identifier names files by what they are on the disk, whatever their name.
type identifier struct{}

func newIdentifier() *identifier { return &identifier{} }

// of is the file's device and inode, which every name of one file shares,
// and how many names the file has (0 when the system does not say).
func (*identifier) of(fi fs.FileInfo) (id string, names uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", 0
	}
	// The fields' types differ between systems.
	return strconv.FormatUint(uint64(st.Dev), 36) + ":" + strconv.FormatUint(uint64(st.Ino), 36), uint64(st.Nlink)
}

// listed says whether fi, the file as it is opened, is the file with id.
func listed(id string, fi fs.FileInfo) bool {
	got, _ := (*identifier)(nil).of(fi)
	return got == id
}
