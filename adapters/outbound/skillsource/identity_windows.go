//go:build windows

package skillsource

import (
	"io/fs"
	"os"
	"syscall"
)

// identifier names files by what they are on the disk, whatever their name.
type identifier struct{}

func newIdentifier() *identifier { return &identifier{} }

// of is the serial number of the file's volume and the file's index on it,
// which every name of one file shares, and how many names the file has. The
// file is opened for nothing but that, with no right to read it, and a link
// is not followed. A file that cannot be opened so is not known
// (unknownFile).
func (*identifier) of(p string, _ fs.FileInfo) (id string, names uint64) {
	name, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return unknownFile, manyNames
	}
	h, err := syscall.CreateFile(name, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return unknownFile, manyNames
	}
	defer syscall.CloseHandle(h) //nolint:errcheck // nothing was written
	return handleID(h)
}

func handleID(h syscall.Handle) (id string, names uint64) {
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &d); err != nil {
		return unknownFile, manyNames
	}
	return fileID(uint64(d.VolumeSerialNumber), uint64(d.FileIndexHigh)<<32|uint64(d.FileIndexLow)), uint64(d.NumberOfLinks)
}

// listed says whether fh, the file as it is opened, is the file with id.
func listed(id string, fh *os.File, _ fs.FileInfo) bool {
	got, _ := handleID(syscall.Handle(fh.Fd()))
	return got == id && id != unknownFile
}
