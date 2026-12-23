//go:build unix

package skillsource

import (
	"io/fs"
	"os"
	"syscall"
)

// identifier names files by what they are on the disk, whatever their name.
type identifier struct{}

func newIdentifier() *identifier { return &identifier{} }

// of is the file's device and inode, which every name of one file shares,
// and how many names the file has. A file whose numbers the system does not
// give is not known (unknownFile).
func (*identifier) of(_ string, fi fs.FileInfo) (id string, names uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return unknownFile, manyNames
	}
	// The fields' types differ between systems.
	return fileID(uint64(st.Dev), uint64(st.Ino)), uint64(st.Nlink)
}

// listed says whether fi, the file as it is opened, is the file with id.
func listed(id string, _ *os.File, fi fs.FileInfo) bool {
	got, _ := (*identifier)(nil).of("", fi)
	return got == id && id != unknownFile
}
